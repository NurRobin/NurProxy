package db

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// AckTx is the transaction one agent apply-ACK writes in. Its methods are
// the ACK's writes; reads belong before ApplyAck, because the writer pool has
// a single connection that the transaction holds.
type AckTx struct {
	tx      *sql.Tx
	now     time.Time
	audited []models.AuditLogEntry
	// changes are reported to the change notifier once the ACK committed.
	changes []func(*DB)
}

// ApplyAck runs fn in one transaction and commits it when fn returns nil. A
// failing statement inside fn does not abort the transaction on its own; fn
// decides whether to go on.
func (d *DB) ApplyAck(fn func(*AckTx) error) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning ack: %w", err)
	}
	defer tx.Rollback()
	a := &AckTx{tx: tx, now: time.Now().UTC()}
	if err := fn(a); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing ack: %w", err)
	}
	if d.auditNotify != nil {
		for _, e := range a.audited {
			d.auditNotify(e)
		}
	}
	for _, report := range a.changes {
		report(d)
	}
	return nil
}

// Audit is InsertAuditLog inside the ACK. The notifier hears of the entry
// once the ACK committed.
func (a *AckTx) Audit(entry *models.AuditLogEntry) error {
	if err := insertAuditLog(a.tx, entry); err != nil {
		return err
	}
	a.audited = append(a.audited, *entry)
	return nil
}

// TouchAgent refreshes the agent's last_seen, like UpdateAgentHeartbeat with
// no IP.
func (a *AckTx) TouchAgent(id string) error {
	now := a.now.Format(time.RFC3339)
	if _, err := a.tx.Exec(`UPDATE agents SET last_seen = ?, updated_at = ? WHERE id = ?`, now, now, id); err != nil {
		return fmt.Errorf("updating agent heartbeat: %w", err)
	}
	return nil
}

// step runs a write of several statements under a savepoint, so a failure
// leaves none of them behind while the rest of the ACK still commits.
func (a *AckTx) step(fn func() error) error {
	if _, err := a.tx.Exec(`SAVEPOINT ack_step`); err != nil {
		return fmt.Errorf("ack savepoint: %w", err)
	}
	if err := fn(); err != nil {
		_, _ = a.tx.Exec(`ROLLBACK TO ack_step`)
		_, _ = a.tx.Exec(`RELEASE ack_step`)
		return err
	}
	if _, err := a.tx.Exec(`RELEASE ack_step`); err != nil {
		return fmt.Errorf("ack savepoint release: %w", err)
	}
	return nil
}

// CreateArtifact is CreateConfigArtifact inside the ACK.
func (a *AckTx) CreateArtifact(art *models.ConfigArtifact, actor, note string) error {
	if err := a.step(func() error { return createConfigArtifact(a.tx, art, actor, note) }); err != nil {
		return err
	}
	id := art.ID
	a.changes = append(a.changes, func(d *DB) { d.artifactChanged(id) })
	return nil
}

// ReplaceArtifactTarget is ReplaceConfigArtifactTarget inside the ACK.
func (a *AckTx) ReplaceArtifactTarget(existingID string, art *models.ConfigArtifact, actor, note string) error {
	return a.step(func() error { return replaceConfigArtifactTarget(a.tx, existingID, art, actor, note) })
}

// ArtifactMove gives a stored artifact a new target. Replaces names the
// artifact deleted for it, if one holds that target.
type ArtifactMove struct {
	ID       string
	Target   models.Target
	Replaces string
}

// MoveArtifactTargets changes the targets of stored artifacts, all or none.
// The artifacts may take over each other's targets.
func (a *AckTx) MoveArtifactTargets(moves []ArtifactMove) error {
	if len(moves) == 0 {
		return nil
	}
	now := a.now.Format(time.RFC3339)
	err := a.step(func() error {
		// Targets are unique per agent, so every artifact leaves its old
		// target before one takes its new target.
		for _, m := range moves {
			if m.Replaces != "" {
				if _, err := a.tx.Exec(`DELETE FROM config_artifacts WHERE id = ?`, m.Replaces); err != nil {
					return fmt.Errorf("deleting replaced artifact %s: %w", m.Replaces, err)
				}
			}
			if _, err := a.tx.Exec(`UPDATE config_artifacts SET target_path = 'moving:' || id WHERE id = ?`, m.ID); err != nil {
				return fmt.Errorf("releasing target of artifact %s: %w", m.ID, err)
			}
		}
		for _, m := range moves {
			if _, err := a.tx.Exec(`UPDATE config_artifacts SET target_kind = ?, target_path = ?, updated_at = ? WHERE id = ?`,
				m.Target.Kind, m.Target.Path, now, m.ID); err != nil {
				return fmt.Errorf("moving artifact %s to %s: %w", m.ID, m.Target.Path, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, m := range moves {
		a.changes = append(a.changes, func(d *DB) {
			d.artifactChanged(m.ID)
			if m.Replaces != "" {
				d.artifactChanged(m.Replaces)
			}
		})
	}
	return nil
}

// AppendArtifactVersion is AppendConfigArtifactVersion inside the ACK. It
// returns the artifact's live version afterwards.
func (a *AckTx) AppendArtifactVersion(artifactID, content string, source models.ArtifactSource, actor, note string) (int, error) {
	var live int
	err := a.step(func() error {
		res, err := appendArtifactVersion(a.tx, artifactID, content, source, actor, note, false)
		if err != nil {
			return err
		}
		live = res.live
		return nil
	})
	return live, err
}

// SetArtifactApplyState is SetConfigArtifactApplyState inside the ACK.
func (a *AckTx) SetArtifactApplyState(id string, state models.ArtifactApplyState, lastError string) error {
	if err := setConfigArtifactApplyState(a.tx, id, state, lastError); err != nil {
		return err
	}
	a.changes = append(a.changes, func(d *DB) { d.artifactChanged(id) })
	return nil
}

// RecordStandbyApply is DB.RecordStandbyApply inside the ACK.
func (a *AckTx) RecordStandbyApply(domainID int64, agentID string, ready bool, reason string) error {
	return recordStandbyApply(a.tx, domainID, agentID, ready, reason)
}

// SetDomainStatus is UpdateDomainStatus inside the ACK.
func (a *AckTx) SetDomainStatus(id int64, status models.DomainStatus, msg string) error {
	if _, err := updateDomainStatus(a.tx, id, status, msg, a.now); err != nil {
		return fmt.Errorf("updating domain status: %w", err)
	}
	a.changes = append(a.changes, func(d *DB) { d.domainChanged(id) })
	return nil
}

// MarkDomainApplied is DB.MarkDomainApplied inside the ACK, with the
// certificate check done by the caller: certMissing marks a central-TLS
// domain degraded.
func (a *AckTx) MarkDomainApplied(id int64, certMissing bool) error {
	var err error
	if certMissing {
		_, err = markDomainDegraded(a.tx, id, a.now)
	} else {
		_, err = markDomainSynced(a.tx, id, a.now)
	}
	if err != nil {
		return fmt.Errorf("marking domain %d applied: %w", id, err)
	}
	a.changes = append(a.changes, func(d *DB) { d.domainChanged(id) })
	return nil
}

// TouchDomainsSynced stamps last_synced on domains whose applied status did
// not change, without touching anything else.
func (a *AckTx) TouchDomainsSynced(ids []int64) error {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = fmt.Sprint(id)
	}
	now := a.now.Format(time.RFC3339)
	return forChunks(strs, func(ph string, args []any) error {
		if _, err := a.tx.Exec(`UPDATE domains SET last_synced = ? WHERE status != 'deleting' AND id IN (`+ph+`)`,
			append([]any{now}, args...)...); err != nil {
			return fmt.Errorf("stamping last_synced: %w", err)
		}
		return nil
	})
}

// ConfigArtifactsByID returns the stored artifacts among ids, by id, in one
// query per inChunkSize ids.
func (d *DB) ConfigArtifactsByID(ids []string) (map[string]models.ConfigArtifact, error) {
	return d.artifactsByID(ids)
}

// DomainsByID returns the domains among ids, by id.
func (d *DB) DomainsByID(ids []int64) (map[int64]models.Domain, error) {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = fmt.Sprint(id)
	}
	out := make(map[int64]models.Domain, len(ids))
	err := forChunks(strs, func(ph string, args []any) error {
		rows, err := d.read.Query("SELECT "+domainColumns+" FROM domains WHERE id IN ("+ph+")", args...)
		if err != nil {
			return fmt.Errorf("loading domains: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			dom, err := scanDomain(rows)
			if err != nil {
				return fmt.Errorf("scanning domain: %w", err)
			}
			out[dom.ID] = *dom
		}
		return rows.Err()
	})
	return out, err
}

// CertificateHostsAmong returns which of hosts have a stored certificate, without
// reading any key.
func (d *DB) CertificateHostsAmong(hosts []string) (map[string]bool, error) {
	out := make(map[string]bool, len(hosts))
	err := forChunks(hosts, func(ph string, args []any) error {
		rows, err := d.read.Query("SELECT host FROM certificates WHERE host IN ("+ph+")", args...)
		if err != nil {
			return fmt.Errorf("checking certificates: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var host string
			if err := rows.Scan(&host); err != nil {
				return err
			}
			out[host] = true
		}
		return rows.Err()
	})
	return out, err
}

// ZoneNames maps every zone id to its name.
func (d *DB) ZoneNames() (map[string]string, error) {
	zones, err := d.ListZones()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(zones))
	for _, z := range zones {
		out[z.ID] = z.Name
	}
	return out, nil
}
