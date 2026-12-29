package db

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// InsertAuditLog records a new audit log entry.
func (d *DB) InsertAuditLog(entry *models.AuditLogEntry) error {
	if err := insertAuditLog(d.sql, entry); err != nil {
		return err
	}
	if d.auditNotify != nil {
		d.auditNotify(*entry)
	}
	return nil
}

func insertAuditLog(x sqlExecer, entry *models.AuditLogEntry) error {
	now := time.Now().UTC()
	entry.CreatedAt = now

	res, err := x.Exec(`
		INSERT INTO audit_log (entity_type, entity_id, action, actor, source, details, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.EntityType, entry.EntityID, entry.Action, entry.Actor, entry.Source, entry.Details,
		now.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("inserting audit log: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("getting audit log id: %w", err)
	}
	entry.ID = id
	return nil
}

// ListAuditLog returns a page of audit log entries (newest first) plus the total
// count, across all sources.
func (d *DB) ListAuditLog(limit, offset int) ([]models.AuditLogEntry, int, error) {
	return d.QueryAuditLog(AuditFilter{Limit: limit, Offset: offset})
}

// ListAuditLogFiltered is like ListAuditLog but, when source is non-empty, only
// returns entries from that source (ui/api/mcp/agent/system). The total reflects
// the same filter.
func (d *DB) ListAuditLogFiltered(source string, limit, offset int) ([]models.AuditLogEntry, int, error) {
	return d.QueryAuditLog(AuditFilter{Source: source, Limit: limit, Offset: offset})
}

// Audit severities, derived from the action (and for a few actions from the
// details) by auditSeveritySQL.
const (
	AuditSeverityInfo  = "info"
	AuditSeverityWarn  = "warn"
	AuditSeverityError = "error"
)

// auditSeveritySQL classifies an audit row. Errors are failed operations and
// outages; warnings are states that need a look but where nothing failed yet
// (drift, a failover, an agent going offline, a dropped option). It lives in
// SQL so the result filter and the pagination total agree.
const auditSeveritySQL = `(CASE
	WHEN action LIKE '%\_failed' ESCAPE '\' OR action LIKE '%\_error' ESCAPE '\'
		OR action IN ('failover_all_down', 'cert_ca_unreachable', 'cert_rate_limited', 'backend_down', 'tunnel_down')
		THEN 'error'
	WHEN action IN ('drifted', 'drift_detected', 'failover', 'option_dropped', 'unmanaged_route',
			'renew_repush_deferred', 'dns_left_changed',
			'dns_left_unknown', 'a_record_left_unknown', 'aaaa_record_left_unknown')
		OR (entity_type = 'recovery_diagnostic' AND action IN ('detected', 'reactivated'))
		OR (action = 'status_change' AND details LIKE 'marked offline%')
		OR (action = 'caddy_state' AND details = 'caddy_running=false')
		THEN 'warn'
	ELSE 'info' END)`

// AuditAccessActions are audit actions that only looked at something (a log
// tail, a discovery run whose findings are audited separately). The
// dashboard keeps them out of its default activity feed.
var AuditAccessActions = []string{"log_tail_start", "log_tail_stop", "discovery_run"}

// AuditFilter narrows QueryAuditLog. Zero values mean "no filter".
type AuditFilter struct {
	// Source is the channel (ui/api/mcp/agent/system/dryrun).
	Source string
	// EntityTypes keeps entries about these kinds of objects.
	EntityTypes []string
	// EntityID keeps entries about one object. With EntityTypes = [domain] it
	// also keeps the domain's config artifact and certificate entries and the
	// outages of its backend, so one filter shows the domain's whole history.
	EntityID string
	// Result "error" keeps everything that went wrong or needs a look
	// (severity error or warn); "ok" keeps the rest.
	Result string
	// Severities keeps only these severities (info/warn/error).
	Severities []string
	// Q matches the action, details, entity id and the resolved name of a
	// live domain, agent or server, case-insensitively. A deleted domain is
	// found by the name its own history recorded (create, DNS entries).
	Q string
	// Access "exclude" drops read-only events (AuditAccessActions: a log
	// tail opened or closed, a discovery run); "only" keeps just those.
	Access       string
	Since, Until time.Time
	Limit        int
	Offset       int
}

// QueryAuditLog returns a page of audit entries (newest first) matching f, plus
// the total number of matches. Every entry carries its derived Severity.
func (d *DB) QueryAuditLog(f AuditFilter) ([]models.AuditLogEntry, int, error) {
	var where []string
	var args []any
	add := func(clause string, a ...any) {
		where = append(where, clause)
		args = append(args, a...)
	}
	if f.Source != "" {
		add("source = ?", f.Source)
	}
	if f.EntityID != "" {
		if len(f.EntityTypes) == 1 && f.EntityTypes[0] == "domain" {
			// The domain's artifact and its certificate (keyed by host) belong
			// to its history too, and so do the outages of the backend it is
			// served from: backend_down / backend_recovered of that server
			// whose details start with "<address>:<the domain's port> ".
			add(`((entity_type = 'domain' AND entity_id = ?)
				OR (entity_type = 'config_artifact' AND entity_id = 'dom-' || ?)
				OR (entity_type = 'certificate' AND entity_id IN (
					SELECT CASE WHEN dm.subdomain = '@' THEN z.name ELSE dm.subdomain || '.' || z.name END
					FROM domains dm JOIN zones z ON z.id = dm.zone_id WHERE CAST(dm.id AS TEXT) = ?))
				OR (entity_type = 'server' AND action IN ('backend_down', 'backend_recovered') AND EXISTS (
					SELECT 1 FROM domains dm
					LEFT JOIN domain_failover df ON df.domain_id = dm.id
					JOIN servers sv ON sv.id = COALESCE(NULLIF(df.active_server_id, ''), dm.server_id)
					WHERE CAST(dm.id AS TEXT) = ? AND sv.id = audit_log.entity_id
						AND substr(audit_log.details, 1, length(sv.address) + length(dm.port) + 2)
							= sv.address || ':' || dm.port || ' ')))`,
				f.EntityID, f.EntityID, f.EntityID, f.EntityID)
		} else {
			add("entity_id = ?", f.EntityID)
			if len(f.EntityTypes) > 0 {
				add("entity_type IN ("+placeholders(len(f.EntityTypes))+")", toAny(f.EntityTypes)...)
			}
		}
	} else if len(f.EntityTypes) > 0 {
		add("entity_type IN ("+placeholders(len(f.EntityTypes))+")", toAny(f.EntityTypes)...)
	}
	switch f.Result {
	case "error":
		add(auditSeveritySQL + " IN ('error', 'warn')")
	case "ok":
		add(auditSeveritySQL + " = 'info'")
	}
	if len(f.Severities) > 0 {
		add(auditSeveritySQL+" IN ("+placeholders(len(f.Severities))+")", toAny(f.Severities)...)
	}
	switch f.Access {
	case "exclude":
		add("action NOT IN ("+placeholders(len(AuditAccessActions))+")", toAny(AuditAccessActions)...)
	case "only":
		add("action IN ("+placeholders(len(AuditAccessActions))+")", toAny(AuditAccessActions)...)
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		like := "%" + escapeLike(strings.ToLower(q)) + "%"
		add(`(LOWER(action) LIKE ? ESCAPE '\' OR LOWER(details) LIKE ? ESCAPE '\' OR LOWER(entity_id) LIKE ? ESCAPE '\'
			OR (entity_type = 'domain' AND entity_id IN (
				SELECT CAST(dm.id AS TEXT) FROM domains dm LEFT JOIN zones z ON z.id = dm.zone_id
				WHERE LOWER(dm.subdomain || '.' || COALESCE(z.name, '')) LIKE ? ESCAPE '\'))
			OR (entity_type = 'agent' AND entity_id IN (
				SELECT id FROM agents WHERE LOWER(name) LIKE ? ESCAPE '\' OR LOWER(fqdn) LIKE ? ESCAPE '\'))
			OR (entity_type = 'server' AND entity_id IN (
				SELECT id FROM servers WHERE LOWER(name) LIKE ? ESCAPE '\'))
			OR (entity_type IN ('domain', 'config_artifact') AND entity_id IN (
				SELECT h.entity_id FROM audit_log h WHERE h.entity_type = 'domain' AND LOWER(h.details) LIKE ? ESCAPE '\'
				UNION SELECT 'dom-' || h.entity_id FROM audit_log h WHERE h.entity_type = 'domain' AND LOWER(h.details) LIKE ? ESCAPE '\')))`,
			like, like, like, like, like, like, like, like, like)
	}
	// created_at is stored as UTC RFC 3339, so string order is time order.
	if !f.Since.IsZero() {
		add("created_at >= ?", f.Since.UTC().Format(time.RFC3339))
	}
	if !f.Until.IsZero() {
		add("created_at <= ?", f.Until.UTC().Format(time.RFC3339))
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}

	var total int
	if err := d.read.QueryRow("SELECT COUNT(*) FROM audit_log"+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting audit log: %w", err)
	}

	rows, err := d.read.Query(`SELECT id, entity_type, entity_id, action, actor, source, details, created_at, `+auditSeveritySQL+`
		FROM audit_log`+cond+" ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", append(args, limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("listing audit log: %w", err)
	}
	defer rows.Close()

	var entries []models.AuditLogEntry
	for rows.Next() {
		var e models.AuditLogEntry
		var createdAt string

		if err := rows.Scan(&e.ID, &e.EntityType, &e.EntityID, &e.Action, &e.Actor, &e.Source, &e.Details, &createdAt, &e.Severity); err != nil {
			return nil, 0, fmt.Errorf("scanning audit log entry: %w", err)
		}

		e.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		entries = append(entries, e)
	}

	return entries, total, rows.Err()
}

// LastBackendEvent returns the action and time of the newest backend_down or
// backend_recovered entry of a server whose details start with prefix
// ("<address>:<port> "). The action is empty when there is none.
func (d *DB) LastBackendEvent(serverID, prefix string) (action string, at time.Time, err error) {
	var createdAt string
	err = d.read.QueryRow(`SELECT action, created_at FROM audit_log
		WHERE entity_type = 'server' AND entity_id = ? AND action IN ('backend_down', 'backend_recovered')
			AND substr(details, 1, ?) = ?
		ORDER BY id DESC LIMIT 1`, serverID, len([]rune(prefix)), prefix).Scan(&action, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading last backend event: %w", err)
	}
	at, _ = time.Parse(time.RFC3339, createdAt)
	return action, at, nil
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func escapeLike(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_")
	return r.Replace(s)
}

type auditEntityKey struct{ typ, id string }

type auditEntityName struct {
	name string
	gone bool
}

// fqdnPattern finds the first host name in a details text such as
// "created CNAME app.example.com -> edge1.example.com" or "initial apply (app.example.com)".
var fqdnPattern = regexp.MustCompile(`[a-z0-9*-]+(?:\.[a-z0-9-]+)+`)

// ResolveAuditEntities fills EntityName (and EntityGone) on each entry: a
// domain's FQDN, an agent's, server's, provider's, zone's or discovery
// source's name, the domain behind a config artifact. For deleted objects the
// name is recovered from their own earlier audit entries where possible.
// Lookups are cached per call, so a page costs one query per distinct object.
func (d *DB) ResolveAuditEntities(entries []models.AuditLogEntry) {
	cache := map[auditEntityKey]auditEntityName{}
	for i := range entries {
		e := &entries[i]
		k := auditEntityKey{e.EntityType, e.EntityID}
		n, ok := cache[k]
		if !ok {
			n = d.resolveAuditEntity(k)
			cache[k] = n
		}
		e.EntityName, e.EntityGone = n.name, n.gone
	}
}

func (d *DB) resolveAuditEntity(k auditEntityKey) auditEntityName {
	one := func(q string, args ...any) (string, bool) {
		var v string
		if err := d.read.QueryRow(q, args...).Scan(&v); err != nil {
			return "", false
		}
		return v, true
	}
	switch k.typ {
	case "domain":
		return d.resolveDomainName(k.id)
	case "config_artifact":
		if strings.HasPrefix(k.id, "dom-") {
			n := d.resolveDomainName(strings.TrimPrefix(k.id, "dom-"))
			_, exists := one("SELECT id FROM config_artifacts WHERE id = ?", k.id)
			return auditEntityName{name: n.name, gone: !exists}
		}
		if p, ok := one("SELECT target_path FROM config_artifacts WHERE id = ?", k.id); ok {
			return auditEntityName{name: path.Base(p)}
		}
		return auditEntityName{gone: true}
	case "agent":
		if v, ok := one("SELECT name FROM agents WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		return auditEntityName{name: d.lastAuditDetail(k, "adopt", "register"), gone: true}
	case "server":
		if v, ok := one("SELECT name FROM servers WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		// Details read "<name> (on <agent>)" or "<name> (imported from …)".
		name := d.lastAuditDetail(k, "create", "update")
		if i := strings.Index(name, " ("); i > 0 {
			name = name[:i]
		}
		return auditEntityName{name: name, gone: true}
	case "provider":
		if v, ok := one("SELECT name FROM providers WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		// Update details list the changed fields, so only create and delete
		// carry the bare name.
		return auditEntityName{name: d.lastAuditDetail(k, "create", "delete"), gone: true}
	case "tunnel_provider":
		if v, ok := one("SELECT name FROM tunnel_providers WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		return auditEntityName{name: d.lastAuditDetail(k, "create", "delete"), gone: true}
	case "zone":
		if v, ok := one("SELECT name FROM zones WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		// Details read "<zone>" or "<zone> (with its provider)".
		name := d.lastAuditDetail(k, "create", "delete")
		if i := strings.Index(name, " ("); i > 0 {
			name = name[:i]
		}
		return auditEntityName{name: name, gone: true}
	case "discovery_source":
		if v, ok := one("SELECT name FROM discovery_sources WHERE id = ?", k.id); ok {
			return auditEntityName{name: v}
		}
		name := d.lastAuditDetail(k, "create", "update")
		if i := strings.Index(name, " ("); i > 0 {
			name = name[:i]
		}
		return auditEntityName{name: name, gone: true}
	case "certificate", "setting":
		return auditEntityName{name: k.id}
	}
	return auditEntityName{}
}

// resolveDomainName returns a domain's FQDN, or for a deleted domain the best
// name its own audit history still carries.
func (d *DB) resolveDomainName(id string) auditEntityName {
	var sub, zone string
	err := d.read.QueryRow(`SELECT dm.subdomain, COALESCE(z.name, '') FROM domains dm
		LEFT JOIN zones z ON z.id = dm.zone_id WHERE CAST(dm.id AS TEXT) = ?`, id).Scan(&sub, &zone)
	if err == nil {
		switch {
		case zone == "":
			return auditEntityName{name: sub}
		case sub == "@":
			return auditEntityName{name: zone}
		default:
			return auditEntityName{name: sub + "." + zone}
		}
	}
	rows, err := d.read.Query(`SELECT action, details FROM audit_log
		WHERE (entity_type = 'domain' AND entity_id = ? AND action IN ('dns_created', 'dns_updated', 'create', 'update'))
			OR (entity_type = 'config_artifact' AND entity_id = 'dom-' || ? AND action = 'apply')
		ORDER BY id DESC LIMIT 20`, id, id)
	if err != nil {
		return auditEntityName{gone: true}
	}
	defer rows.Close()
	sub = ""
	for rows.Next() {
		var action, details string
		if rows.Scan(&action, &details) != nil {
			continue
		}
		switch action {
		case "create", "update":
			if sub == "" {
				sub = strings.TrimSpace(details)
			}
		default:
			if m := fqdnPattern.FindString(strings.ToLower(details)); m != "" {
				return auditEntityName{name: m, gone: true}
			}
		}
	}
	return auditEntityName{name: d.hostForSubdomain(sub), gone: true}
}

// hostForSubdomain completes the bare subdomain a deleted domain's history
// kept ("app") to its host name from the certificate entries ("app.example.com"),
// for domains that never had a DNS record or applied config to take it from.
// It only does so when exactly one host matches, so a subdomain used in two
// zones keeps its bare name.
func (d *DB) hostForSubdomain(sub string) string {
	if sub == "" || strings.Contains(sub, ".") {
		return sub
	}
	rows, err := d.read.Query(`SELECT DISTINCT entity_id FROM audit_log
		WHERE entity_type = 'certificate' AND entity_id LIKE ? ESCAPE '\' LIMIT 2`, escapeLike(strings.ToLower(sub))+".%")
	if err != nil {
		return sub
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 1 && !strings.Contains(strings.TrimPrefix(hosts[0], strings.ToLower(sub)+"."), "*") {
		return hosts[0]
	}
	return sub
}

// lastAuditDetail returns the details of the newest audit entry of k with one
// of the given actions: where create/update/adopt events record the name.
func (d *DB) lastAuditDetail(k auditEntityKey, actions ...string) string {
	args := append([]any{k.typ, k.id}, toAny(actions)...)
	var v string
	_ = d.read.QueryRow(`SELECT details FROM audit_log WHERE entity_type = ? AND entity_id = ?
		AND action IN (`+placeholders(len(actions))+`) AND details != '' ORDER BY id DESC LIMIT 1`, args...).Scan(&v)
	return strings.TrimSpace(v)
}

// SetAuditNotify registers a callback invoked after every successful audit
// insert — the single choke point every subsystem's lifecycle events already
// flow through, which is what the notifier dispatcher consumes (#72). The
// callback MUST NOT block (the dispatcher's Publish is queue-append only) and
// runs on the inserting goroutine. Nil disables notification.
func (d *DB) SetAuditNotify(fn func(models.AuditLogEntry)) {
	d.auditNotify = fn
}
