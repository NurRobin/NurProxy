package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// SetAgentAnchorSeen stores content, the address read at the provider at the
// agent's name fqdn, for one family. recordID and written are the agent's
// stored anchor id and content the read was made with; when the agent's name or
// anchor changed since, nothing is stored.
func (d *DB) SetAgentAnchorSeen(agentID, fqdn, recordType, recordID, written, content string) error {
	idCol, _, _, contentCol, err := anchorColumns(recordType)
	if err != nil {
		return err
	}
	if _, err := d.sql.Exec(`
		INSERT INTO agent_anchor_seen (agent_id, type, fqdn, record_id, written, content)
		SELECT id, ?, fqdn, `+idCol+`, `+contentCol+`, ? FROM agents
		WHERE id = ? AND fqdn = ? AND `+idCol+` = ? AND `+contentCol+` = ?
		ON CONFLICT (agent_id, type) DO UPDATE SET fqdn = excluded.fqdn,
			record_id = excluded.record_id, written = excluded.written, content = excluded.content`,
		recordType, CanonicalRecordContent(content), agentID, fqdn, recordID, written,
	); err != nil {
		return fmt.Errorf("storing the %s address read for agent %s: %w", recordType, agentID, err)
	}
	return nil
}

// AgentAnchorSeen returns the address stored by SetAgentAnchorSeen, or "" when
// there is none for the agent's current name and anchor.
func (d *DB) AgentAnchorSeen(agentID, recordType string) (string, error) {
	idCol, _, _, contentCol, err := anchorColumns(recordType)
	if err != nil {
		return "", err
	}
	var content string
	err = d.sql.QueryRow(`
		SELECT s.content FROM agent_anchor_seen s JOIN agents a ON a.id = s.agent_id
		WHERE s.agent_id = ? AND s.type = ? AND s.fqdn = a.fqdn
			AND s.record_id = a.`+idCol+` AND s.written = a.`+contentCol,
		agentID, recordType).Scan(&content)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("reading the %s address last read for agent %s: %w", recordType, agentID, err)
	}
	return content, nil
}

// forgetAnchorSeenTx drops that address because NurProxy stored the anchor
// anew. The same id and content may come back later, with another past.
func forgetAnchorSeenTx(tx *sql.Tx, agentID, recordType string) error {
	if _, err := tx.Exec(`DELETE FROM agent_anchor_seen WHERE agent_id = ? AND type = ?`, agentID, recordType); err != nil {
		return fmt.Errorf("dropping the %s address read for agent %s: %w", recordType, agentID, err)
	}
	return nil
}
