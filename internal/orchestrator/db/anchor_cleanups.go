package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrAnchorStale is returned by SetAgentAnchorRecord when the agent was renamed
// or deleted while the reconciler was creating/adopting its anchor record, so
// the record no longer belongs on the agent row.
var ErrAnchorStale = errors.New("agent anchor changed while the record was being resolved")

// AgentAnchorCleanup is an agent anchor record (A or AAAA) released by a rename
// or delete, waiting for the reconciler. Owned records are deleted at the
// provider; adopted ones are only audited and dropped from the queue.
type AgentAnchorCleanup struct {
	ID         int64
	AgentID    string
	FQDN       string
	RecordType string // "A" or "AAAA"
	RecordID   string
	Owned      bool
	// Content is the address NurProxy last wrote to the record or adopted it
	// with, "" when unknown.
	Content        string
	ZoneID         string
	ProviderID     string
	ZoneExternalID string
	// Reason is "rename", "delete", "stale", AnchorReleaseTunnel or one of the
	// reasons for releasing a single family below.
	Reason    string
	Attempts  int
	LastError string
	CreatedAt time.Time
}

// AnchorRecord is an agent's anchor record of one family.
type AnchorRecord struct {
	RecordType string // "A" or "AAAA"
	RecordID   string
	Owned      bool
	ZoneID     string
	Content    string
}

// Reasons for releasing a single anchor family (ReleaseAgentAnchorRecord).
// The agent keeps its name, so nothing has to move first and all but
// AnchorReleaseZone and AnchorReleaseRetry are deleted at once.
const (
	// AnchorReleaseFamily: the operator deselected the family.
	AnchorReleaseFamily = "family"
	// AnchorReleaseAddressGone: the agent reported that it has no address of
	// the family any more.
	AnchorReleaseAddressGone = "address_gone"
	// AnchorReleaseReplaced: a record someone else created already holds the
	// agent's new address and took the place of its own record.
	AnchorReleaseReplaced = "replaced"
	// AnchorReleaseZone: the agent's name is now in another provider zone, or
	// the zone row was deleted. The old record goes once the agent has one in
	// another zone.
	AnchorReleaseZone = "zone"
	// AnchorReleaseRetry: the agent took the record back, but its address could
	// not be corrected. It waits here for the next pass to try again.
	AnchorReleaseRetry = "retry"
)

// anchorColumns maps an address record type to its agent columns.
func anchorColumns(recordType string) (idCol, ownedCol, zoneCol, contentCol string, err error) {
	switch recordType {
	case "A":
		return "dns_record_id", "dns_record_owned", "dns_record_zone_id", "dns_record_content", nil
	case "AAAA":
		return "dns_record_id6", "dns_record_owned6", "dns_record_zone_id6", "dns_record_content6", nil
	default:
		return "", "", "", "", fmt.Errorf("unsupported anchor record type %q", recordType)
	}
}

// SetAgentAnchorRecord stores the A or AAAA anchor record the reconciler just
// created (owned=true) or adopted (owned=false) for the agent, together with
// the zone it lives in and its content. It is a narrow update, so it does not clobber fields
// that concurrent heartbeats write.
//
// fqdn is the name the record was resolved for. If the agent has been renamed
// or deleted since, nothing is written to the agent row: an owned record is
// queued for cleanup instead and ErrAnchorStale is returned.
//
// Adopting a record that is still queued for cleanup (the agent was renamed
// back before the old record was deleted) takes it back out of the queue and
// keeps its original ownership, so NurProxy never deletes a record it is using
// and does not forget that it created it. A record that stays adopted is
// disowned in the queues (disownQueuedTx).
//
// The returned bool is the ownership actually stored.
func (d *DB) SetAgentAnchorRecord(agentID, fqdn, recordType, recordID, zoneID string, owned bool, content string) (bool, error) {
	idCol, ownedCol, zoneCol, contentCol, err := anchorColumns(recordType)
	if err != nil {
		return false, err
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning anchor update: %w", err)
	}
	defer tx.Rollback()

	if !owned {
		queued, err := d.queuedAnchorRecord(tx, recordType, recordID, zoneID, content)
		if err != nil {
			return false, err
		}
		if queued != nil {
			if _, err := tx.Exec(`DELETE FROM agent_anchor_cleanups WHERE id = ?`, queued.id); err != nil {
				return false, fmt.Errorf("reclaiming queued anchor record: %w", err)
			}
			owned = queuedOwnership(recordID, queued.owned, queued.content)
		}
		if !owned {
			if err := disownQueuedTx(tx, zoneID, fqdn, recordID, content); err != nil {
				return false, err
			}
		}
	}

	var currentFQDN string
	fErr := tx.QueryRow(`SELECT fqdn FROM agents WHERE id = ?`, agentID).Scan(&currentFQDN)
	if fErr != nil && !errors.Is(fErr, sql.ErrNoRows) {
		return false, fmt.Errorf("reading agent fqdn: %w", fErr)
	}
	if errors.Is(fErr, sql.ErrNoRows) || currentFQDN != fqdn {
		if owned {
			if err := queueAnchorCleanupTx(tx, AgentAnchorCleanup{
				AgentID: agentID, FQDN: fqdn, RecordType: recordType, RecordID: recordID,
				Owned: true, Content: content, ZoneID: zoneID, Reason: "stale",
			}); err != nil {
				return false, err
			}
		}
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("committing stale anchor: %w", err)
		}
		return owned, ErrAnchorStale
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.Exec(
		`UPDATE agents SET `+idCol+` = ?, `+ownedCol+` = ?, `+zoneCol+` = ?, `+contentCol+` = ?, updated_at = ? WHERE id = ?`,
		recordID, boolToInt(owned), zoneID, CanonicalRecordContent(content), now, agentID,
	); err != nil {
		return false, fmt.Errorf("updating agent %s record: %w", recordType, err)
	}
	if err := forgetAnchorSeenTx(tx, agentID, recordType); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing anchor update: %w", err)
	}
	return owned, nil
}

// queuedAnchorRecord returns the anchor cleanup row for a record seen in
// zoneID, or nil. A record set id is also looked for under other zone rows of
// the same provider zone (SameProviderZone), the zone row itself first.
func (d *DB) queuedAnchorRecord(q queryRower, recordType, recordID, zoneID, content string) (*queuedRecord, error) {
	match, args := queueMatch(recordID, content)
	rows, err := q.Query(`
		SELECT id, owned, content, zone_id, provider_id, zone_external_id FROM agent_anchor_cleanups
		WHERE `+match+` AND record_type = ? AND (zone_id = ? OR ?)
		ORDER BY zone_id != ?, id`,
		append(args, recordType, zoneID, IsRecordSetID(recordID), zoneID)...)
	if err != nil {
		return nil, fmt.Errorf("checking anchor cleanup queue: %w", err)
	}
	found, err := scanQueuedRecords(rows)
	if err != nil {
		return nil, fmt.Errorf("checking anchor cleanup queue: %w", err)
	}
	return d.firstInZone(q, found, recordID, zoneID)
}

// releaseZoneAnchorsTx queues the anchor records NurProxy created in the zone
// row zoneID, which is about to be deleted, while the provider and external
// zone can still be stored with them. An agent whose name is covered by a new
// row for the same provider zone then takes its record back. Only record set
// ids need this; any other id finds its record again without the zone row.
func releaseZoneAnchorsTx(tx *sql.Tx, zoneID string) error {
	for _, recordType := range []string{"A", "AAAA"} {
		idCol, ownedCol, zoneCol, contentCol, err := anchorColumns(recordType)
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT id, fqdn, `+idCol+`, `+contentCol+` FROM agents
			WHERE `+zoneCol+` = ? AND `+ownedCol+` = 1 AND `+idCol+` != ''`, zoneID)
		if err != nil {
			return fmt.Errorf("reading the anchors in zone %s: %w", zoneID, err)
		}
		var found []AgentAnchorCleanup
		for rows.Next() {
			c := AgentAnchorCleanup{RecordType: recordType, Owned: true, ZoneID: zoneID, Reason: AnchorReleaseZone}
			if err := rows.Scan(&c.AgentID, &c.FQDN, &c.RecordID, &c.Content); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scanning an anchor in zone %s: %w", zoneID, err)
			}
			found = append(found, c)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("reading the anchors in zone %s: %w", zoneID, err)
		}
		for _, c := range found {
			if !IsRecordSetID(c.RecordID) {
				continue
			}
			if err := queueAnchorCleanupTx(tx, c); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE agents SET `+idCol+` = '', `+ownedCol+` = 0, `+zoneCol+` = '', `+contentCol+` = '', updated_at = ? WHERE id = ?`,
				time.Now().UTC().Format(time.RFC3339), c.AgentID); err != nil {
				return fmt.Errorf("clearing agent %s record: %w", recordType, err)
			}
		}
	}
	return nil
}

// UpdateAgentAnchorRecord stores rec, the new state of the agent's stored
// record oldID after NurProxy changed its content or read its new id back.
// Unlike SetAgentAnchorRecord it never takes a record out of the cleanup queue:
// the ownership is rec's, which the caller read with oldID.
//
// When the agent no longer has oldID at fqdn (it was renamed, deleted or
// released the family meanwhile), ErrAnchorStale is returned and an owned record
// is queued with its new state; a row the release queued under the same id
// gets the new content.
func (d *DB) UpdateAgentAnchorRecord(agentID, fqdn, oldID string, rec AnchorRecord) error {
	idCol, ownedCol, zoneCol, contentCol, err := anchorColumns(rec.RecordType)
	if err != nil {
		return err
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning anchor update: %w", err)
	}
	defer tx.Rollback()
	if !rec.Owned {
		if err := disownQueuedTx(tx, rec.ZoneID, fqdn, rec.RecordID, rec.Content); err != nil {
			return err
		}
	}
	res, err := tx.Exec(
		`UPDATE agents SET `+idCol+` = ?, `+ownedCol+` = ?, `+zoneCol+` = ?, `+contentCol+` = ?, updated_at = ?
		WHERE id = ? AND fqdn = ? AND `+idCol+` = ?`,
		rec.RecordID, boolToInt(rec.Owned), rec.ZoneID, CanonicalRecordContent(rec.Content),
		time.Now().UTC().Format(time.RFC3339), agentID, fqdn, oldID)
	if err != nil {
		return fmt.Errorf("updating agent %s record: %w", rec.RecordType, err)
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if err := forgetAnchorSeenTx(tx, agentID, rec.RecordType); err != nil {
			return err
		}
	}
	if n == 0 && rec.Owned {
		if err := queueAnchorCleanupTx(tx, AgentAnchorCleanup{
			AgentID: agentID, FQDN: fqdn, RecordType: rec.RecordType, RecordID: rec.RecordID,
			Owned: true, Content: rec.Content, ZoneID: rec.ZoneID, Reason: "stale",
		}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing anchor update: %w", err)
	}
	if n == 0 {
		return ErrAnchorStale
	}
	return nil
}

// ReleaseAgentAnchorRecord moves one anchor record of the agent (A or AAAA)
// into agent_anchor_cleanups and clears its columns, because the agent no
// longer publishes that family: the operator deselected it, or the agent
// reported that the address is gone. reason is stored on the cleanup row.
//
// It only acts when the agent still has fqdn and recordID stored for the
// family, so a rename or a newer record stored meanwhile is left alone; ok
// reports whether the record was released.
func (d *DB) ReleaseAgentAnchorRecord(agentID, fqdn, recordType, recordID, reason string) (ok bool, err error) {
	idCol, ownedCol, zoneCol, contentCol, err := anchorColumns(recordType)
	if err != nil {
		return false, err
	}
	tx, err := d.sql.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning anchor release: %w", err)
	}
	defer tx.Rollback()

	var curFQDN, curID, zoneID, content string
	var owned int
	qErr := tx.QueryRow(`SELECT fqdn, `+idCol+`, `+ownedCol+`, `+zoneCol+`, `+contentCol+` FROM agents WHERE id = ?`, agentID).
		Scan(&curFQDN, &curID, &owned, &zoneID, &content)
	if errors.Is(qErr, sql.ErrNoRows) {
		return false, nil
	}
	if qErr != nil {
		return false, fmt.Errorf("reading agent %s record: %w", recordType, qErr)
	}
	if curFQDN != fqdn || curID != recordID || recordID == "" {
		return false, nil
	}
	if err := queueAnchorCleanupTx(tx, AgentAnchorCleanup{
		AgentID: agentID, FQDN: fqdn, RecordType: recordType, RecordID: recordID,
		Owned: owned != 0, Content: content, ZoneID: zoneID, Reason: reason,
	}); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE agents SET `+idCol+` = '', `+ownedCol+` = 0, `+zoneCol+` = '', `+contentCol+` = '', updated_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339), agentID); err != nil {
		return false, fmt.Errorf("clearing agent %s record: %w", recordType, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing anchor release: %w", err)
	}
	return true, nil
}

// releaseAgentAnchorsTx moves the agent's current A/AAAA anchor records into
// agent_anchor_cleanups and clears the anchor columns. Owned and adopted
// records are both queued so the reconciler can audit what it keeps as well as
// what it deletes. A missing agent row is not an error here; the caller reports
// it.
func releaseAgentAnchorsTx(tx *sql.Tx, agentID, reason string) error {
	var fqdn, id4, zone4, content4, id6, zone6, content6 string
	var owned4, owned6 int
	err := tx.QueryRow(`
		SELECT fqdn, dns_record_id, dns_record_owned, dns_record_zone_id, dns_record_content,
			dns_record_id6, dns_record_owned6, dns_record_zone_id6, dns_record_content6
		FROM agents WHERE id = ?`, agentID).
		Scan(&fqdn, &id4, &owned4, &zone4, &content4, &id6, &owned6, &zone6, &content6)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading agent anchors: %w", err)
	}
	for _, c := range []AgentAnchorCleanup{
		{RecordType: "A", RecordID: id4, Owned: owned4 != 0, ZoneID: zone4, Content: content4},
		{RecordType: "AAAA", RecordID: id6, Owned: owned6 != 0, ZoneID: zone6, Content: content6},
	} {
		if c.RecordID == "" {
			continue
		}
		c.AgentID, c.FQDN, c.Reason = agentID, fqdn, reason
		if err := queueAnchorCleanupTx(tx, c); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
		UPDATE agents SET dns_record_id = '', dns_record_owned = 0, dns_record_zone_id = '', dns_record_content = '',
			dns_record_id6 = '', dns_record_owned6 = 0, dns_record_zone_id6 = '', dns_record_content6 = ''
		WHERE id = ?`, agentID); err != nil {
		return fmt.Errorf("clearing agent anchors: %w", err)
	}
	return nil
}

// queueAnchorCleanupTx inserts one cleanup row, snapshotting the zone's
// provider and external zone id so the delete later goes to the original
// provider/zone even if the zone row changes or disappears. A record already
// queued (same zone + record id) takes the newer content, which is what the
// record holds now, but never becomes owned by it.
func queueAnchorCleanupTx(tx *sql.Tx, c AgentAnchorCleanup) error {
	if c.ZoneID != "" && c.ProviderID == "" {
		zErr := tx.QueryRow(`SELECT provider_id, external_id FROM zones WHERE id = ?`, c.ZoneID).
			Scan(&c.ProviderID, &c.ZoneExternalID)
		if zErr != nil && !errors.Is(zErr, sql.ErrNoRows) {
			return fmt.Errorf("reading zone %s for anchor cleanup: %w", c.ZoneID, zErr)
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO agent_anchor_cleanups
			(agent_id, fqdn, record_type, record_id, owned, content, zone_id, provider_id, zone_external_id, reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(zone_id, record_id) DO UPDATE SET
			content = excluded.content, owned = MIN(owned, excluded.owned)`,
		c.AgentID, c.FQDN, c.RecordType, c.RecordID, boolToInt(c.Owned), CanonicalRecordContent(c.Content),
		c.ZoneID, c.ProviderID, c.ZoneExternalID, c.Reason,
	); err != nil {
		return fmt.Errorf("queueing %s anchor cleanup for agent %s: %w", c.RecordType, c.AgentID, err)
	}
	return nil
}

// ListAgentAnchorCleanups returns every queued anchor cleanup, oldest first.
func (d *DB) ListAgentAnchorCleanups() ([]AgentAnchorCleanup, error) {
	rows, err := d.read.Query(`
		SELECT id, agent_id, fqdn, record_type, record_id, owned, content, zone_id,
			provider_id, zone_external_id, reason, attempts, last_error, created_at
		FROM agent_anchor_cleanups ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("listing anchor cleanups: %w", err)
	}
	defer rows.Close()
	var out []AgentAnchorCleanup
	for rows.Next() {
		var c AgentAnchorCleanup
		var owned int
		var createdAt string
		if err := rows.Scan(&c.ID, &c.AgentID, &c.FQDN, &c.RecordType, &c.RecordID, &owned, &c.Content,
			&c.ZoneID, &c.ProviderID, &c.ZoneExternalID, &c.Reason, &c.Attempts, &c.LastError,
			&createdAt); err != nil {
			return nil, fmt.Errorf("scanning anchor cleanup: %w", err)
		}
		c.Owned = owned != 0
		c.CreatedAt, _ = time.Parse(time.DateTime, createdAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// AgentAnchorCleanupCounts returns how many anchor cleanups are queued and how
// many of those have failed at least once.
func (d *DB) AgentAnchorCleanupCounts(ctx context.Context) (pending, failing int, err error) {
	err = d.read.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(CASE WHEN attempts > 0 THEN 1 ELSE 0 END), 0)
		FROM agent_anchor_cleanups`).Scan(&pending, &failing)
	if err != nil {
		return 0, 0, fmt.Errorf("counting anchor cleanups: %w", err)
	}
	return pending, failing, nil
}

// RemoveAgentAnchorCleanup drops a queued cleanup once it is done.
func (d *DB) RemoveAgentAnchorCleanup(id int64) error {
	if _, err := d.sql.Exec(`DELETE FROM agent_anchor_cleanups WHERE id = ?`, id); err != nil {
		return fmt.Errorf("removing anchor cleanup %d: %w", id, err)
	}
	return nil
}

// RecordAgentAnchorCleanupFailure counts a failed attempt and stores its error,
// keeping the row for the next reconcile cycle.
func (d *DB) RecordAgentAnchorCleanupFailure(id int64, msg string) error {
	if _, err := d.sql.Exec(`
		UPDATE agent_anchor_cleanups SET attempts = attempts + 1, last_error = ? WHERE id = ?`,
		msg, id); err != nil {
		return fmt.Errorf("recording anchor cleanup failure %d: %w", id, err)
	}
	return nil
}

// SetAgentAnchorCleanupRecordID stores the current id of a queued record whose
// id changed with its content. An id already queued by another row is left to
// that row.
func (d *DB) SetAgentAnchorCleanupRecordID(id int64, recordID string) error {
	if _, err := d.sql.Exec(`UPDATE OR IGNORE agent_anchor_cleanups SET record_id = ? WHERE id = ?`, recordID, id); err != nil {
		return fmt.Errorf("updating the record id of anchor cleanup %d: %w", id, err)
	}
	return nil
}
