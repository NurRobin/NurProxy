package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// AnchorReleaseTunnel is the cleanup reason of an anchor record released
// because its agent became a tunnel edge. Such a record waits like a renamed
// one: until the grace period is over and no domain record of the agent
// points at the anchor any more.
const AnchorReleaseTunnel = "tunnel"

// ErrAgentTunnelOtherProvider is returned by AssignAgentTunnel when the agent
// already has a tunnel at another tunnel access. That tunnel has to be
// removed first, so its connector token stops working.
var ErrAgentTunnelOtherProvider = errors.New("agent already has a tunnel at another tunnel access")

// AssignAgentTunnel makes the agent a tunnel edge of the tunnel access
// providerID: dns_mode becomes tunnel and, when the agent has no tunnel row
// yet, a pending one is added for the reconciler to create. A row of the same
// access is kept as it is (the tunnel already exists). Both happen in one
// transaction. It returns the row as stored.
func (d *DB) AssignAgentTunnel(agentID, providerID string) (*models.AgentTunnel, error) {
	defer d.flushCritical("agent tunnel")
	tx, err := d.sql.Begin()
	if err != nil {
		return nil, fmt.Errorf("beginning tunnel assignment: %w", err)
	}
	defer tx.Rollback()

	var existing string
	qErr := tx.QueryRow(`SELECT tunnel_provider_id FROM agent_tunnels WHERE agent_id = ?`, agentID).Scan(&existing)
	switch {
	case errors.Is(qErr, sql.ErrNoRows):
		now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
		if _, err := tx.Exec(`
			INSERT INTO agent_tunnels (agent_id, tunnel_provider_id, status, created_at)
			VALUES (?, ?, ?, ?)`, agentID, providerID, models.AgentTunnelPending, now); err != nil {
			if isForeignKeyViolation(err) {
				return nil, fmt.Errorf("assigning tunnel to agent %s: agent or tunnel access does not exist", agentID)
			}
			return nil, fmt.Errorf("inserting agent tunnel: %w", err)
		}
	case qErr != nil:
		return nil, fmt.Errorf("reading agent tunnel: %w", qErr)
	case existing != providerID:
		return nil, ErrAgentTunnelOtherProvider
	}
	res, err := tx.Exec(`UPDATE agents SET dns_mode = ?, updated_at = ? WHERE id = ?`,
		string(models.DNSModeTunnel), time.Now().UTC().Format(time.RFC3339), agentID)
	if err != nil {
		return nil, fmt.Errorf("setting agent dns mode: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("agent not found: %s", agentID)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing tunnel assignment: %w", err)
	}
	d.agentChanged(agentID)
	return d.GetAgentTunnel(agentID)
}

// SetAgentDNSMode stores only the agent's DNS mode. Leaving tunnel mode keeps
// the agent_tunnels row: the reconciler deletes the tunnel at the provider
// and then the row, and retries until that worked.
func (d *DB) SetAgentDNSMode(agentID string, mode models.DNSMode) error {
	res, err := d.sql.Exec(`UPDATE agents SET dns_mode = ?, updated_at = ? WHERE id = ?`,
		string(mode), time.Now().UTC().Format(time.RFC3339), agentID)
	if err != nil {
		return fmt.Errorf("setting agent dns mode: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent not found: %s", agentID)
	}
	d.agentChanged(agentID)
	return nil
}

// AgentFailoverDomains returns the domains that involve the agent in
// failover: domains served by one of its servers that have backups, and
// domains with a backup server on it. Ordered by ID.
func (d *DB) AgentFailoverDomains(agentID string) ([]int64, error) {
	rows, err := d.read.Query(`
		SELECT DISTINCT d.id FROM domains d
		WHERE EXISTS (SELECT 1 FROM domain_backups b JOIN servers s ON s.id = b.server_id
				WHERE b.domain_id = d.id AND s.agent_id = ?)
			OR (d.server_id IN (SELECT id FROM servers WHERE agent_id = ?)
				AND EXISTS (SELECT 1 FROM domain_backups b WHERE b.domain_id = d.id))
		ORDER BY d.id`, agentID, agentID)
	if err != nil {
		return nil, fmt.Errorf("listing failover domains of agent %s: %w", agentID, err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scanning failover domain: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// LastAgentTunnelEvent returns the action and time of the newest tunnel_down
// or tunnel_recovered entry of an agent. The action is empty when there is
// none.
func (d *DB) LastAgentTunnelEvent(agentID string) (action string, at time.Time, err error) {
	var createdAt string
	err = d.read.QueryRow(`SELECT action, created_at FROM audit_log
		WHERE entity_type = 'agent' AND entity_id = ? AND action IN ('tunnel_down', 'tunnel_recovered')
		ORDER BY id DESC LIMIT 1`, agentID).Scan(&action, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading last tunnel event: %w", err)
	}
	at, _ = time.Parse(time.RFC3339, createdAt)
	return action, at, nil
}

// RestoreTunnelAnchors puts the anchor records released when the agent
// became a tunnel edge back on the agent, for the families whose columns are
// still empty, and takes them out of the cleanup queue. An agent that leaves
// tunnel mode before the cleanup ran then keeps its records (and their
// ownership) instead of finding them as foreign records at its own name. It
// returns how many records came back.
func (d *DB) RestoreTunnelAnchors(agentID string) (int, error) {
	tx, err := d.sql.Begin()
	if err != nil {
		return 0, fmt.Errorf("beginning anchor restore: %w", err)
	}
	defer tx.Rollback()
	var fqdn, id4, id6 string
	qErr := tx.QueryRow(`SELECT fqdn, dns_record_id, dns_record_id6 FROM agents WHERE id = ?`, agentID).Scan(&fqdn, &id4, &id6)
	if errors.Is(qErr, sql.ErrNoRows) {
		return 0, nil
	}
	if qErr != nil {
		return 0, fmt.Errorf("reading agent %s: %w", agentID, qErr)
	}
	rows, err := tx.Query(`
		SELECT id, record_type, record_id, owned, zone_id, content FROM agent_anchor_cleanups
		WHERE agent_id = ? AND fqdn = ? AND reason = ? ORDER BY id DESC`, agentID, fqdn, AnchorReleaseTunnel)
	if err != nil {
		return 0, fmt.Errorf("listing tunnel anchor cleanups: %w", err)
	}
	type queued struct {
		id                                  int64
		recordType, recordID, zone, content string
		owned                               int
	}
	var found []queued
	for rows.Next() {
		var q queued
		if err := rows.Scan(&q.id, &q.recordType, &q.recordID, &q.owned, &q.zone, &q.content); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("scanning tunnel anchor cleanup: %w", err)
		}
		found = append(found, q)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	restored := 0
	taken := map[string]bool{"A": id4 != "", "AAAA": id6 != ""}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, q := range found {
		if taken[q.recordType] {
			continue
		}
		idCol, ownedCol, zoneCol, contentCol, err := anchorColumns(q.recordType)
		if err != nil {
			continue
		}
		if _, err := tx.Exec(`UPDATE agents SET `+idCol+` = ?, `+ownedCol+` = ?, `+zoneCol+` = ?, `+contentCol+` = ?, updated_at = ? WHERE id = ?`,
			q.recordID, q.owned, q.zone, q.content, now, agentID); err != nil {
			return 0, fmt.Errorf("restoring %s anchor of agent %s: %w", q.recordType, agentID, err)
		}
		if _, err := tx.Exec(`DELETE FROM agent_anchor_cleanups WHERE id = ?`, q.id); err != nil {
			return 0, fmt.Errorf("unqueueing %s anchor of agent %s: %w", q.recordType, agentID, err)
		}
		taken[q.recordType] = true
		restored++
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("committing anchor restore: %w", err)
	}
	if restored > 0 {
		d.agentChanged(agentID)
	}
	return restored, nil
}
