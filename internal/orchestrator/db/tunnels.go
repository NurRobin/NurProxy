package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ErrTunnelProviderNotFound is returned when no tunnel access has the given ID.
var ErrTunnelProviderNotFound = errors.New("tunnel provider not found")

// ErrTunnelProviderInUse is returned when a tunnel access still carries
// agent tunnels.
var ErrTunnelProviderInUse = errors.New("tunnel provider still has tunnels")

// ErrAgentTunnelNotFound is returned when an agent has no tunnel.
var ErrAgentTunnelNotFound = errors.New("agent tunnel not found")

// CreateTunnelProvider inserts a tunnel access. Config is encrypted.
func (d *DB) CreateTunnelProvider(p *models.TunnelProvider) error {
	defer d.flushCritical("tunnel provider")
	enc, err := crypto.EncryptString(d.cryptoKey, p.Config)
	if err != nil {
		return fmt.Errorf("encrypting tunnel provider config: %w", err)
	}
	p.CreatedAt = time.Now().UTC().Truncate(time.Second)
	if _, err := d.sql.Exec(`
		INSERT INTO tunnel_providers (id, type, name, config, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		p.ID, p.Type, p.Name, enc, p.CreatedAt.Format(time.RFC3339)); err != nil {
		return fmt.Errorf("inserting tunnel provider: %w", err)
	}
	return nil
}

const tunnelProviderColumns = `id, type, name, config, created_at`

func (d *DB) scanTunnelProvider(row interface{ Scan(...any) error }) (*models.TunnelProvider, error) {
	var p models.TunnelProvider
	var enc, createdAt string
	if err := row.Scan(&p.ID, &p.Type, &p.Name, &enc, &createdAt); err != nil {
		return nil, err
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	cfg, err := crypto.DecryptString(d.cryptoKey, enc)
	if err != nil {
		return nil, fmt.Errorf("decrypting tunnel provider config: %w", err)
	}
	p.Config = cfg
	return &p, nil
}

// GetTunnelProvider returns a tunnel access with its config decrypted.
func (d *DB) GetTunnelProvider(id string) (*models.TunnelProvider, error) {
	p, err := d.scanTunnelProvider(d.read.QueryRow(`SELECT `+tunnelProviderColumns+` FROM tunnel_providers WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrTunnelProviderNotFound, id)
	}
	if err != nil {
		return nil, fmt.Errorf("querying tunnel provider: %w", err)
	}
	return p, nil
}

// ListTunnelProviders returns every tunnel access, oldest first, with configs
// decrypted.
func (d *DB) ListTunnelProviders() ([]models.TunnelProvider, error) {
	rows, err := d.read.Query(`SELECT ` + tunnelProviderColumns + ` FROM tunnel_providers ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("listing tunnel providers: %w", err)
	}
	defer rows.Close()
	var out []models.TunnelProvider
	for rows.Next() {
		p, err := d.scanTunnelProvider(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning tunnel provider: %w", err)
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// UpdateTunnelProvider stores a new name and config. The type never changes.
func (d *DB) UpdateTunnelProvider(p *models.TunnelProvider) error {
	defer d.flushCritical("tunnel provider")
	enc, err := crypto.EncryptString(d.cryptoKey, p.Config)
	if err != nil {
		return fmt.Errorf("encrypting tunnel provider config: %w", err)
	}
	res, err := d.sql.Exec(`UPDATE tunnel_providers SET name = ?, config = ? WHERE id = ?`, p.Name, enc, p.ID)
	if err != nil {
		return fmt.Errorf("updating tunnel provider: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrTunnelProviderNotFound, p.ID)
	}
	return nil
}

// UpdateTunnelProviderUnused is UpdateTunnelProvider for a change that must
// not happen while the access carries agent tunnels, such as another
// account. The check and the write are one statement, so a tunnel assigned
// in between is never missed. It fails with ErrTunnelProviderInUse while
// agent tunnels use the access.
func (d *DB) UpdateTunnelProviderUnused(p *models.TunnelProvider) error {
	defer d.flushCritical("tunnel provider")
	enc, err := crypto.EncryptString(d.cryptoKey, p.Config)
	if err != nil {
		return fmt.Errorf("encrypting tunnel provider config: %w", err)
	}
	res, err := d.sql.Exec(`
		UPDATE tunnel_providers SET name = ?, config = ?
		WHERE id = ? AND NOT EXISTS (SELECT 1 FROM agent_tunnels WHERE tunnel_provider_id = ?)`,
		p.Name, enc, p.ID, p.ID)
	if err != nil {
		return fmt.Errorf("updating tunnel provider: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var one int
	switch err := d.sql.QueryRow(`SELECT 1 FROM tunnel_providers WHERE id = ?`, p.ID).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("%w: %s", ErrTunnelProviderNotFound, p.ID)
	case err != nil:
		return fmt.Errorf("reading tunnel provider: %w", err)
	}
	return fmt.Errorf("updating tunnel provider %s: %w", p.ID, ErrTunnelProviderInUse)
}

// DeleteTunnelProvider removes a tunnel access. It fails with
// ErrTunnelProviderInUse while agent tunnels still use it.
func (d *DB) DeleteTunnelProvider(id string) error {
	defer d.flushCritical("tunnel provider deletion")
	res, err := d.sql.Exec(`DELETE FROM tunnel_providers WHERE id = ?`, id)
	if err != nil {
		if isForeignKeyViolation(err) {
			return fmt.Errorf("deleting tunnel provider %s: %w", id, ErrTunnelProviderInUse)
		}
		return fmt.Errorf("deleting tunnel provider: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrTunnelProviderNotFound, id)
	}
	return nil
}

// CountAgentTunnelsByProvider returns how many agent tunnels each tunnel
// access carries, keyed by access ID.
func (d *DB) CountAgentTunnelsByProvider() (map[string]int, error) {
	rows, err := d.read.Query(`SELECT tunnel_provider_id, COUNT(*) FROM agent_tunnels GROUP BY tunnel_provider_id`)
	if err != nil {
		return nil, fmt.Errorf("counting agent tunnels: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("counting agent tunnels: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}

// UpsertAgentTunnel stores the tunnel of an agent: what the provider
// returned (external ID, target, connector token) and its status. The token
// is encrypted; an empty one is stored as empty.
func (d *DB) UpsertAgentTunnel(t *models.AgentTunnel) error {
	defer d.flushCritical("agent tunnel")
	enc := ""
	if t.Token != "" {
		var err error
		if enc, err = crypto.EncryptString(d.cryptoKey, t.Token); err != nil {
			return fmt.Errorf("encrypting tunnel token: %w", err)
		}
	}
	if t.Status == "" {
		t.Status = models.AgentTunnelPending
	}
	now := time.Now().UTC().Truncate(time.Second)
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	statusAt := ""
	if !t.StatusAt.IsZero() {
		statusAt = t.StatusAt.UTC().Format(time.RFC3339)
	}
	if _, err := d.sql.Exec(`
		INSERT INTO agent_tunnels (agent_id, tunnel_provider_id, external_id, target, token,
			status, status_detail, connections, status_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET
			tunnel_provider_id = excluded.tunnel_provider_id,
			external_id = excluded.external_id,
			target = excluded.target,
			token = excluded.token,
			status = excluded.status,
			status_detail = excluded.status_detail,
			connections = excluded.connections,
			status_at = excluded.status_at`,
		t.AgentID, t.TunnelProviderID, t.ExternalID, t.Target, enc,
		t.Status, t.StatusDetail, t.Connections, statusAt, t.CreatedAt.Format(time.RFC3339)); err != nil {
		return fmt.Errorf("storing agent tunnel: %w", err)
	}
	d.agentChanged(t.AgentID)
	return nil
}

// SetAgentTunnelStatus updates only the status columns of an agent's tunnel.
func (d *DB) SetAgentTunnelStatus(agentID, status, detail string, connections int, at time.Time) error {
	res, err := d.sql.Exec(`
		UPDATE agent_tunnels SET status = ?, status_detail = ?, connections = ?, status_at = ?
		WHERE agent_id = ?`,
		status, detail, connections, at.UTC().Format(time.RFC3339), agentID)
	if err != nil {
		return fmt.Errorf("updating agent tunnel status: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrAgentTunnelNotFound, agentID)
	}
	d.agentChanged(agentID)
	return nil
}

const agentTunnelColumns = `agent_id, tunnel_provider_id, external_id, target, token,
	status, status_detail, connections, status_at, created_at`

func (d *DB) scanAgentTunnel(row interface{ Scan(...any) error }) (*models.AgentTunnel, error) {
	var t models.AgentTunnel
	var enc, statusAt, createdAt string
	if err := row.Scan(&t.AgentID, &t.TunnelProviderID, &t.ExternalID, &t.Target, &enc,
		&t.Status, &t.StatusDetail, &t.Connections, &statusAt, &createdAt); err != nil {
		return nil, err
	}
	t.StatusAt, _ = time.Parse(time.RFC3339, statusAt)
	t.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	if enc != "" {
		tok, err := crypto.DecryptString(d.cryptoKey, enc)
		if err != nil {
			return nil, fmt.Errorf("decrypting tunnel token: %w", err)
		}
		t.Token = tok
	}
	return &t, nil
}

// GetAgentTunnel returns the tunnel of an agent with its token decrypted.
func (d *DB) GetAgentTunnel(agentID string) (*models.AgentTunnel, error) {
	t, err := d.scanAgentTunnel(d.read.QueryRow(`SELECT `+agentTunnelColumns+` FROM agent_tunnels WHERE agent_id = ?`, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrAgentTunnelNotFound, agentID)
	}
	if err != nil {
		return nil, fmt.Errorf("querying agent tunnel: %w", err)
	}
	return t, nil
}

// AgentTunnelTarget returns the DNS name domains of agentID's tunnel point at,
// "" when the agent has no tunnel. An agent that left tunnel mode keeps its
// tunnel until no domain record points at it any more.
func (d *DB) AgentTunnelTarget(agentID string) (string, error) {
	var target string
	err := d.read.QueryRow(`SELECT target FROM agent_tunnels WHERE agent_id = ?`, agentID).Scan(&target)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("querying agent tunnel target: %w", err)
	}
	return target, nil
}

// ListAgentTunnels returns every agent tunnel with tokens decrypted.
func (d *DB) ListAgentTunnels() ([]models.AgentTunnel, error) {
	rows, err := d.read.Query(`SELECT ` + agentTunnelColumns + ` FROM agent_tunnels ORDER BY agent_id`)
	if err != nil {
		return nil, fmt.Errorf("listing agent tunnels: %w", err)
	}
	defer rows.Close()
	var out []models.AgentTunnel
	for rows.Next() {
		t, err := d.scanAgentTunnel(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning agent tunnel: %w", err)
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// ListAgentTunnelStates returns the tunnels of all agents in tunnel mode with
// their id and status columns only, without the token.
func (d *DB) ListAgentTunnelStates() ([]models.AgentTunnel, error) {
	rows, err := d.read.Query(`
		SELECT t.agent_id, t.external_id, t.status, t.status_detail, t.connections
		FROM agent_tunnels t JOIN agents a ON a.id = t.agent_id
		WHERE a.dns_mode = ?`, string(models.DNSModeTunnel))
	if err != nil {
		return nil, fmt.Errorf("listing agent tunnel states: %w", err)
	}
	defer rows.Close()
	var out []models.AgentTunnel
	for rows.Next() {
		var t models.AgentTunnel
		if err := rows.Scan(&t.AgentID, &t.ExternalID, &t.Status, &t.StatusDetail, &t.Connections); err != nil {
			return nil, fmt.Errorf("scanning agent tunnel state: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ReleaseAgentTunnel is DeleteAgentTunnel for an agent that left tunnel
// mode, called after its tunnel was deleted at the provider. When the agent
// is a tunnel edge again by then (AssignAgentTunnel kept the row), the row is
// reset to pending instead, without the deleted tunnel's ID, target and
// token, so the next tunnel pass creates a new tunnel. The mode check and the
// write are one transaction, so a concurrent AssignAgentTunnel lands either
// before (reset) or after (it inserts a new pending row). kept reports the
// reset.
func (d *DB) ReleaseAgentTunnel(agentID string) (kept bool, err error) {
	defer d.flushCritical("agent tunnel release")
	tx, err := d.sql.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning tunnel release: %w", err)
	}
	defer tx.Rollback()

	var mode string
	qErr := tx.QueryRow(`SELECT dns_mode FROM agents WHERE id = ?`, agentID).Scan(&mode)
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return false, fmt.Errorf("reading agent dns mode: %w", qErr)
	}
	kept = mode == string(models.DNSModeTunnel)
	var res sql.Result
	if kept {
		res, err = tx.Exec(`
			UPDATE agent_tunnels SET external_id = '', target = '', token = '',
				status = ?, status_detail = '', connections = 0, status_at = ''
			WHERE agent_id = ?`, models.AgentTunnelPending, agentID)
	} else {
		res, err = tx.Exec(`DELETE FROM agent_tunnels WHERE agent_id = ?`, agentID)
	}
	if err != nil {
		return false, fmt.Errorf("releasing agent tunnel: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, fmt.Errorf("%w: %s", ErrAgentTunnelNotFound, agentID)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing tunnel release: %w", err)
	}
	d.agentChanged(agentID)
	return kept, nil
}

// DeleteAgentTunnel removes an agent's tunnel row. Callers delete the tunnel
// at the provider first.
func (d *DB) DeleteAgentTunnel(agentID string) error {
	defer d.flushCritical("agent tunnel deletion")
	res, err := d.sql.Exec(`DELETE FROM agent_tunnels WHERE agent_id = ?`, agentID)
	if err != nil {
		return fmt.Errorf("deleting agent tunnel: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrAgentTunnelNotFound, agentID)
	}
	d.agentChanged(agentID)
	return nil
}
