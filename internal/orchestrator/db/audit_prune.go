package db

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// AuditRetentionSetting names the setting with the audit retention in days.
const AuditRetentionSetting = "audit_retention_days"

// DefaultAuditRetentionDays applies while audit_retention_days is unset.
// 0 keeps every entry.
const DefaultAuditRetentionDays = 90

// auditPruneBatch bounds one DELETE so the single writer is never held long.
const auditPruneBatch = 5000

// incrementalVacuumPages is how many free pages one retention run returns to
// the file system (8 MB at the default 4 kB page size).
const incrementalVacuumPages = 2000

// AuditRetentionDays returns the configured retention in days; 0 means keep
// everything. An unset or unreadable value falls back to the default.
func (d *DB) AuditRetentionDays() int {
	v, err := d.GetSetting(AuditRetentionSetting)
	if err != nil {
		return DefaultAuditRetentionDays
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return DefaultAuditRetentionDays
	}
	return n
}

// auditKeepSQL selects the entries that outlive the retention because code
// still reads them: the newest backend_down/backend_recovered per server and
// backend (LastBackendEvent), the newest tunnel_down/tunnel_recovered per
// agent (LastAgentTunnelEvent), and the newest name-carrying entry per object,
// from which ResolveAuditEntities names deleted objects. Security events are
// never pruned: everything recorded about the admin account (setup,
// change_password, reset_password, logout_all, generate_api_key,
// revoke_api_key), every change of the retention itself, and the record of
// each pruning run, so shortening the retention cannot erase the trail.
const auditKeepSQL = `
	SELECT id FROM audit_log
		WHERE (entity_type = 'system' AND (entity_id IN ('admin', '` + auditPruneEntityID + `') OR action = 'setup'))
			OR (entity_type = 'setting' AND entity_id = '` + AuditRetentionSetting + `')
	UNION
	SELECT MAX(id) FROM audit_log
		WHERE entity_type = 'server' AND action IN ('backend_down', 'backend_recovered')
		GROUP BY entity_id, action, substr(details, 1, instr(details, ' '))
	UNION
	SELECT MAX(id) FROM audit_log
		WHERE entity_type = 'agent' AND action IN ('tunnel_down', 'tunnel_recovered')
		GROUP BY entity_id, action
	UNION
	SELECT MAX(id) FROM audit_log
		WHERE (entity_type, action) IN (VALUES
			('domain', 'create'), ('domain', 'update'), ('domain', 'dns_created'), ('domain', 'dns_updated'),
			('config_artifact', 'apply'), ('agent', 'adopt'), ('agent', 'register'),
			('server', 'create'), ('server', 'update'), ('provider', 'create'), ('provider', 'delete'),
			('zone', 'create'), ('zone', 'delete'), ('discovery_source', 'create'), ('discovery_source', 'update'))
		GROUP BY entity_type, entity_id, action
	UNION
	SELECT MAX(id) FROM audit_log WHERE entity_type = 'certificate' GROUP BY entity_id`

// PruneAuditLog deletes audit entries created before cutoff, in batches of
// auditPruneBatch, except those auditKeepSQL selects. It returns how many it
// deleted. created_at is RFC 3339 for new rows and "YYYY-MM-DD HH:MM:SS" for
// old ones; both compare correctly against an RFC 3339 cutoff at day level.
func (d *DB) PruneAuditLog(ctx context.Context, cutoff time.Time) (int, error) {
	bound := cutoff.UTC().Format(time.RFC3339)
	keep, err := d.auditKeepIDs(bound)
	if err != nil {
		return 0, err
	}
	deleted := 0
	var last int64
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		ids, err := d.oldAuditIDs(bound, last)
		if err != nil {
			return deleted, err
		}
		if len(ids) == 0 {
			return deleted, nil
		}
		last = ids[len(ids)-1]
		args := make([]any, 0, len(ids))
		for _, id := range ids {
			if !keep[id] {
				args = append(args, id)
			}
		}
		if len(args) == 0 {
			continue
		}
		res, err := d.sql.ExecContext(ctx, "DELETE FROM audit_log WHERE id IN ("+placeholders(len(args))+")", args...)
		if err != nil {
			return deleted, fmt.Errorf("pruning audit log: %w", err)
		}
		n, _ := res.RowsAffected()
		deleted += int(n)
	}
}

func (d *DB) auditKeepIDs(bound string) (map[int64]bool, error) {
	rows, err := d.read.Query(`SELECT id FROM audit_log WHERE created_at < ? AND id IN (`+auditKeepSQL+`)`, bound)
	if err != nil {
		return nil, fmt.Errorf("reading audit entries to keep: %w", err)
	}
	defer rows.Close()
	keep := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reading audit entries to keep: %w", err)
		}
		keep[id] = true
	}
	return keep, rows.Err()
}

func (d *DB) oldAuditIDs(bound string, after int64) ([]int64, error) {
	rows, err := d.read.Query(`SELECT id FROM audit_log WHERE created_at < ? AND id > ? ORDER BY id LIMIT ?`,
		bound, after, auditPruneBatch)
	if err != nil {
		return nil, fmt.Errorf("listing old audit entries: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("listing old audit entries: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RunAuditRetention prunes the audit log first after first, then every
// interval, until ctx ends. Each run reads the retention setting anew and
// gives some free pages back to the file system.
func (d *DB) RunAuditRetention(ctx context.Context, first, interval time.Duration) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.retainAuditOnce(ctx, time.Now())
		t.Reset(interval)
	}
}

func (d *DB) retainAuditOnce(ctx context.Context, now time.Time) {
	days := d.AuditRetentionDays()
	if days == 0 {
		return
	}
	start := time.Now()
	n, err := d.PruneAuditLog(ctx, now.AddDate(0, 0, -days))
	d.auditPruneRun(n, days, err)
	if err != nil {
		log.Printf("audit retention: %v (deleted %d entries)", err, n)
		return
	}
	if n > 0 {
		log.Printf("audit retention: deleted %d entries older than %d days in %s", n, days, time.Since(start).Round(time.Millisecond))
	}
	if _, err := d.sql.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", incrementalVacuumPages)); err != nil {
		log.Printf("audit retention: incremental vacuum: %v", err)
	}
}

// auditPruneEntityID and auditPruneAction mark the entry each pruning run
// that deleted something leaves behind. auditKeepSQL never prunes them.
const (
	auditPruneEntityID = "audit_log"
	auditPruneAction   = "audit_pruned"
)

// auditPruneRun records a pruning run that deleted entries, with how many.
func (d *DB) auditPruneRun(deleted, days int, runErr error) {
	if deleted == 0 {
		return
	}
	details := fmt.Sprintf("deleted %d audit entries older than %d days", deleted, days)
	if runErr != nil {
		details += " (run stopped early: " + runErr.Error() + ")"
	}
	if err := d.InsertAuditLog(&models.AuditLogEntry{
		EntityType: "system",
		EntityID:   auditPruneEntityID,
		Action:     auditPruneAction,
		Actor:      "system",
		Source:     models.AuditSourceSystem,
		Details:    details,
	}); err != nil {
		log.Printf("audit retention: recording the run: %v", err)
	}
}

// VacuumResult describes one VACUUM run. Sizes count the main database file.
type VacuumResult struct {
	Ran         bool
	BeforeBytes int64
	AfterBytes  int64
	Took        time.Duration
}

// sparseVacuumMinBytes is the file size below which a startup VACUUM is not
// worth its time.
const sparseVacuumMinBytes = 16 << 20

// VacuumIfSparse rebuilds the database when more than half of a file larger
// than 16 MB is free pages, which happens once after a large prune. The
// rebuild also switches auto_vacuum to incremental, so later retention runs
// give space back without another full VACUUM. It needs as much free disk
// space as the database for the time it runs.
func (d *DB) VacuumIfSparse() (VacuumResult, error) {
	pages, free, size, err := pageStats(d.sql)
	if err != nil {
		return VacuumResult{}, err
	}
	if pages*size <= sparseVacuumMinBytes || free*2 <= pages {
		return VacuumResult{BeforeBytes: pages * size, AfterBytes: pages * size}, nil
	}
	return vacuum(d.sql)
}

// VacuumFile runs VACUUM on the database file at path, from a separate
// process such as the "nurproxy db vacuum" command. It waits up to 30 s for a
// running orchestrator's writes.
func VacuumFile(path string) (VacuumResult, error) {
	conn, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(30000)")
	if err != nil {
		return VacuumResult{}, fmt.Errorf("opening database: %w", err)
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	return vacuum(conn)
}

func vacuum(conn *sql.DB) (VacuumResult, error) {
	pages, _, size, err := pageStats(conn)
	if err != nil {
		return VacuumResult{}, err
	}
	res := VacuumResult{Ran: true, BeforeBytes: pages * size}
	start := time.Now()
	for _, stmt := range []string{"PRAGMA auto_vacuum=INCREMENTAL", "VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"} {
		if _, err := conn.Exec(stmt); err != nil {
			return VacuumResult{}, fmt.Errorf("%s: %w", stmt, err)
		}
	}
	res.Took = time.Since(start)
	pages, _, size, err = pageStats(conn)
	if err != nil {
		return VacuumResult{}, err
	}
	res.AfterBytes = pages * size
	return res, nil
}

func pageStats(conn *sql.DB) (pages, free, size int64, err error) {
	for _, p := range []struct {
		name string
		dst  *int64
	}{{"page_count", &pages}, {"freelist_count", &free}, {"page_size", &size}} {
		if err := conn.QueryRow("PRAGMA " + p.name).Scan(p.dst); err != nil {
			return 0, 0, 0, fmt.Errorf("reading %s: %w", p.name, err)
		}
	}
	return pages, free, size, nil
}
