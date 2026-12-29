package db

import (
	"fmt"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ReplaceAgentReachability stores the result of one complete check of an
// agent. Each row carries its own vantage (the orchestrator or the peer agent
// that checked that family); every earlier row of the agent is replaced, so a
// family the agent no longer reports, or a peer that no longer checks it,
// disappears with the next check. Rows of an external check service
// (models.IsExternalVantage) are kept: they are only written on request, by
// ReplaceExternalReachability. Rows of a deleted agent are dropped by the
// foreign key; a check that finishes after the delete stores nothing.
func (d *DB) ReplaceAgentReachability(agentID string, rows []models.AgentReachability) error {
	return d.replaceReachability(agentID, `DELETE FROM agent_reachability WHERE agent_id = ? AND vantage NOT LIKE ?`,
		models.ReachVantageExternalPrefix+"%", rows)
}

// ReplaceExternalReachability stores the result of one external check of an
// agent: the rows of that vantage are replaced, all others stay.
func (d *DB) ReplaceExternalReachability(agentID, vantage string, rows []models.AgentReachability) error {
	if !models.IsExternalVantage(vantage) {
		return fmt.Errorf("storing reachability: %q is not an external vantage", vantage)
	}
	for _, r := range rows {
		if r.Vantage != vantage {
			return fmt.Errorf("storing reachability: row vantage %q, want %q", r.Vantage, vantage)
		}
	}
	return d.replaceReachability(agentID, `DELETE FROM agent_reachability WHERE agent_id = ? AND vantage = ?`, vantage, rows)
}

// DeleteExternalReachability drops an agent's rows of external check
// services, for example when the address they were about changed.
func (d *DB) DeleteExternalReachability(agentID string) error {
	if _, err := d.sql.Exec(`DELETE FROM agent_reachability WHERE agent_id = ? AND vantage LIKE ?`,
		agentID, models.ReachVantageExternalPrefix+"%"); err != nil {
		return fmt.Errorf("deleting external reachability: %w", err)
	}
	return nil
}

func (d *DB) replaceReachability(agentID, deleteQuery, arg string, rows []models.AgentReachability) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("storing reachability: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var exists int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM agents WHERE id = ?`, agentID).Scan(&exists); err != nil {
		return fmt.Errorf("storing reachability: %w", err)
	}
	if exists == 0 {
		return nil
	}
	if _, err := tx.Exec(deleteQuery, agentID, arg); err != nil {
		return fmt.Errorf("storing reachability: %w", err)
	}
	for _, r := range rows {
		if _, err := tx.Exec(`
			INSERT INTO agent_reachability (agent_id, family, port, state, cause, vantage, detail, checked_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			agentID, r.Family, r.Port, string(r.State), r.Cause, r.Vantage, r.Detail,
			r.CheckedAt.UTC().Format(time.DateTime)); err != nil {
			return fmt.Errorf("storing reachability %s/%d: %w", r.Family, r.Port, err)
		}
	}
	return tx.Commit()
}

// ListAgentReachability returns the stored checks of an agent, ordered by
// vantage, family and port.
func (d *DB) ListAgentReachability(agentID string) ([]models.AgentReachability, error) {
	rows, err := d.read.Query(`
		SELECT agent_id, family, port, state, cause, vantage, detail, checked_at
		FROM agent_reachability WHERE agent_id = ?
		ORDER BY vantage, family, port`, agentID)
	if err != nil {
		return nil, fmt.Errorf("listing reachability: %w", err)
	}
	defer rows.Close()
	out := []models.AgentReachability{}
	for rows.Next() {
		var r models.AgentReachability
		var state, checkedAt string
		if err := rows.Scan(&r.AgentID, &r.Family, &r.Port, &state, &r.Cause, &r.Vantage, &r.Detail, &checkedAt); err != nil {
			return nil, fmt.Errorf("scanning reachability: %w", err)
		}
		r.State = models.ReachState(state)
		r.CheckedAt, _ = time.Parse(time.DateTime, checkedAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastReachabilityChecks returns, per agent, when it was last checked by
// the regular checks (any vantage but an external service, which only runs on
// request). Agents never checked are missing.
func (d *DB) LastReachabilityChecks() (map[string]time.Time, error) {
	rows, err := d.read.Query(`
		SELECT agent_id, MAX(checked_at) FROM agent_reachability
		WHERE vantage NOT LIKE ?
		GROUP BY agent_id`, models.ReachVantageExternalPrefix+"%")
	if err != nil {
		return nil, fmt.Errorf("listing reachability checks: %w", err)
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, at string
		if err := rows.Scan(&id, &at); err != nil {
			return nil, fmt.Errorf("scanning reachability check: %w", err)
		}
		out[id], _ = time.Parse(time.DateTime, at)
	}
	return out, rows.Err()
}
