package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// CreateAgent inserts a new agent record.
func (d *DB) CreateAgent(a *models.Agent) error {
	defer d.flushCritical("agent registration")
	now := time.Now().UTC()
	a.CreatedAt = now
	a.UpdatedAt = now

	var lastSeen *string
	if a.LastSeen != nil {
		s := a.LastSeen.UTC().Format(time.RFC3339)
		lastSeen = &s
	}

	det := encodeDetection(a.ProxyDetection)
	var detectedAt *string
	if a.ProxyDetectedAt != nil {
		s := a.ProxyDetectedAt.UTC().Format(time.RFC3339)
		detectedAt = &s
	}
	caps := encodeCapabilities(a.ProxyCapabilities)
	recoveryCapability, err := encodeRecoveryCapability(a.RecoveryCapability)
	if err != nil {
		return err
	}

	_, err = d.sql.Exec(`
		INSERT INTO agents (id, name, fqdn, api_url, token_hash, dns_mode,
			ddns_interval, anchor_families, public_ip, public_ip6, dns_record_id, dns_record_id6,
			dns_record_owned, dns_record_owned6, dns_record_zone_id, dns_record_zone_id6,
			dns_record_content, dns_record_content6,
			status, last_seen, version,
			caddy_running, last_error, dns_error,
			detected_proxy_kind, detected_proxy_version, detected_binary_path,
			detected_config_dir, detected_log_paths, detected_port_conflicts,
			detected_upstreams, detected_networks, detected_certs,
			detected_installed, detected_at, detected_capabilities,
			auto_reconcile_config, safe_auto_repair_override, recovery_capability,
			created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.Name, a.FQDN, a.APIURL, a.TokenHash,
		string(a.DNSMode), a.DDNSInterval, string(anchorFamiliesOrDefault(a.AnchorFamilies)), a.PublicIP, a.PublicIP6, a.DNSRecordID, a.DNSRecordID6,
		boolToInt(a.DNSRecordOwned), boolToInt(a.DNSRecordOwned6), a.DNSRecordZoneID, a.DNSRecordZoneID6,
		CanonicalRecordContent(a.DNSRecordContent), CanonicalRecordContent(a.DNSRecordContent6),
		string(a.Status), lastSeen, a.Version,
		boolToInt(a.CaddyRunning), a.LastError, a.DNSError,
		det.kind, det.version, det.binaryPath, det.configDir,
		det.logPaths, det.portConflicts, det.upstreams, det.networks, det.certs, det.installed, detectedAt, caps,
		boolToInt(a.AutoReconcileConfig),
		nullableBoolValue(a.SafeAutoRepairOverride), recoveryCapability,
		now.Format(time.RFC3339), now.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("inserting agent: %w", err)
	}
	d.agentChanged(a.ID)
	return nil
}

// detectionCols holds a ProxyDetection flattened to its stored column values.
type detectionCols struct {
	kind          string
	version       string
	binaryPath    string
	configDir     string
	logPaths      string // JSON array
	portConflicts string // JSON array
	upstreams     string // JSON array (discovered nginx upstreams, §52)
	networks      string // JSON array (discovered host subnets, §38)
	certs         string // JSON array (discovered certificate bundles, #80)
	installed     int
}

// encodeDetection flattens a ProxyDetection into its stored column values. A nil
// detection encodes to all-empty columns (installed=0, empty JSON), so a row
// that never reported detection round-trips back to a nil ProxyDetection.
func encodeDetection(d *models.ProxyDetection) detectionCols {
	if d == nil {
		return detectionCols{}
	}
	logs := ""
	if len(d.LogPaths) > 0 {
		if b, err := json.Marshal(d.LogPaths); err == nil {
			logs = string(b)
		}
	}
	conflicts := ""
	if len(d.PortConflicts) > 0 {
		if b, err := json.Marshal(d.PortConflicts); err == nil {
			conflicts = string(b)
		}
	}
	upstreams := ""
	if len(d.DiscoveredUpstreams) > 0 {
		if b, err := json.Marshal(d.DiscoveredUpstreams); err == nil {
			upstreams = string(b)
		}
	}
	networks := ""
	if len(d.Networks) > 0 {
		if b, err := json.Marshal(d.Networks); err == nil {
			networks = string(b)
		}
	}
	certs := ""
	if len(d.DiscoveredCerts) > 0 {
		if b, err := json.Marshal(d.DiscoveredCerts); err == nil {
			certs = string(b)
		}
	}
	return detectionCols{
		kind:          d.Kind,
		version:       d.Version,
		binaryPath:    d.BinaryPath,
		configDir:     d.ConfigDir,
		logPaths:      logs,
		portConflicts: conflicts,
		upstreams:     upstreams,
		networks:      networks,
		certs:         certs,
		installed:     boolToInt(d.Installed),
	}
}

// decodeDetection rebuilds a ProxyDetection from its stored columns. It returns
// nil when no detection has ever been reported (the all-empty zero state), so
// callers can distinguish "never reported" from "reported nothing installed".
func decodeDetection(c detectionCols, detectedAt sql.NullString) (*models.ProxyDetection, *time.Time) {
	var at *time.Time
	if detectedAt.Valid && detectedAt.String != "" {
		if t, err := time.Parse(time.RFC3339, detectedAt.String); err == nil {
			at = &t
		}
	}
	// Nothing was ever reported: leave detection nil.
	if at == nil && c.installed == 0 && c.kind == "" && c.version == "" &&
		c.binaryPath == "" && c.configDir == "" && c.logPaths == "" && c.portConflicts == "" && c.upstreams == "" && c.networks == "" && c.certs == "" {
		return nil, nil
	}
	d := &models.ProxyDetection{
		Installed:  c.installed != 0,
		Kind:       c.kind,
		Version:    c.version,
		BinaryPath: c.binaryPath,
		ConfigDir:  c.configDir,
	}
	if c.logPaths != "" {
		_ = json.Unmarshal([]byte(c.logPaths), &d.LogPaths)
	}
	if c.portConflicts != "" {
		_ = json.Unmarshal([]byte(c.portConflicts), &d.PortConflicts)
	}
	if c.upstreams != "" {
		_ = json.Unmarshal([]byte(c.upstreams), &d.DiscoveredUpstreams)
	}
	if c.networks != "" {
		_ = json.Unmarshal([]byte(c.networks), &d.Networks)
	}
	if c.certs != "" {
		_ = json.Unmarshal([]byte(c.certs), &d.DiscoveredCerts)
	}
	return d, at
}

// encodeCapabilities flattens a ProxyCapabilities into the JSON stored in the
// detected_capabilities column. A nil matrix encodes to a NULL (untyped nil), so
// an agent that never reported capabilities round-trips back to a nil matrix
// (distinguishable from "reported nothing supported").
func encodeCapabilities(c *models.ProxyCapabilities) any {
	if c == nil {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	return string(b)
}

// decodeCapabilities rebuilds a ProxyCapabilities from the stored JSON. A NULL or
// empty column decodes to nil ("never reported"), letting callers distinguish it
// from a reported all-false matrix.
func decodeCapabilities(s sql.NullString) *models.ProxyCapabilities {
	if !s.Valid || s.String == "" {
		return nil
	}
	var c models.ProxyCapabilities
	if err := json.Unmarshal([]byte(s.String), &c); err != nil {
		return nil
	}
	return &c
}

func encodeRecoveryCapability(c *recoverymodel.Capability) (any, error) {
	if c == nil {
		return nil, nil
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("validating recovery capability: %w", err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("encoding recovery capability: %w", err)
	}
	return string(b), nil
}

func decodeRecoveryCapability(s sql.NullString) (*recoverymodel.Capability, error) {
	if !s.Valid || s.String == "" {
		return nil, nil
	}
	capability, err := recoverymodel.DecodeStoredCapability([]byte(s.String))
	if err != nil {
		return nil, fmt.Errorf("decoding recovery capability: %w", err)
	}
	if err := capability.Validate(); err != nil {
		return nil, fmt.Errorf("validating recovery capability: %w", err)
	}
	return capability, nil
}

func nullableBoolValue(value *bool) any {
	if value == nil {
		return nil
	}
	return boolToInt(*value)
}

// encodePermissions flattens the agent's §12 permission self-test to a JSON
// string column value, or nil (SQL NULL) when there is nothing to store (built-in
// mode). decodePermissions is its inverse.
func encodePermissions(p *models.ProxyPermissions) any {
	if p == nil {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil
	}
	return string(b)
}
func decodePermissions(s sql.NullString) *models.ProxyPermissions {
	if !s.Valid || s.String == "" {
		return nil
	}
	var p models.ProxyPermissions
	if err := json.Unmarshal([]byte(s.String), &p); err != nil {
		return nil
	}
	return &p
}

// scanAgent reads a single agent row from a *sql.Row or *sql.Rows scanner.
func scanAgent(sc interface {
	Scan(dest ...any) error
}) (*models.Agent, error) {
	var a models.Agent
	var lastSeen sql.NullString
	var createdAt, updatedAt string
	var caddyRunning int
	var det detectionCols
	var detectedAt sql.NullString
	var capabilities sql.NullString
	var autoReconcile int
	var permissions sql.NullString
	var safeAutoRepairOverride sql.NullInt64
	var recoveryCapability sql.NullString
	var owned, owned6 int

	err := sc.Scan(
		&a.ID, &a.Name, &a.FQDN, &a.APIURL, &a.TokenHash,
		&a.DNSMode, &a.DDNSInterval, &a.AnchorFamilies, &a.PublicIP, &a.PublicIP6, &a.DNSRecordID, &a.DNSRecordID6,
		&owned, &owned6, &a.DNSRecordZoneID, &a.DNSRecordZoneID6,
		&a.DNSRecordContent, &a.DNSRecordContent6,
		&a.Status, &lastSeen, &a.Version, &caddyRunning, &a.LastError,
		&a.DNSError,
		&det.kind, &det.version, &det.binaryPath, &det.configDir,
		&det.logPaths, &det.portConflicts, &det.upstreams, &det.networks, &det.certs, &det.installed, &detectedAt,
		&capabilities,
		&autoReconcile,
		&safeAutoRepairOverride, &recoveryCapability,
		&a.ProxyMode, &permissions,
		&a.CertDir, &a.Instance,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return nil, err
	}
	a.CaddyRunning = caddyRunning != 0
	a.DNSRecordOwned = owned != 0
	a.DNSRecordOwned6 = owned6 != 0
	a.AutoReconcileConfig = autoReconcile != 0
	a.ProxyDetection, a.ProxyDetectedAt = decodeDetection(det, detectedAt)
	a.ProxyCapabilities = decodeCapabilities(capabilities)
	a.ProxyPermissions = decodePermissions(permissions)
	if safeAutoRepairOverride.Valid {
		if safeAutoRepairOverride.Int64 != 0 && safeAutoRepairOverride.Int64 != 1 {
			return nil, fmt.Errorf("invalid stored safe auto-repair override %d", safeAutoRepairOverride.Int64)
		}
		enabled := safeAutoRepairOverride.Int64 != 0
		a.SafeAutoRepairOverride = &enabled
	}
	var decodeErr error
	a.RecoveryCapability, decodeErr = decodeRecoveryCapability(recoveryCapability)
	if decodeErr != nil {
		return nil, decodeErr
	}

	a.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	a.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
	if lastSeen.Valid {
		t, _ := time.Parse(time.RFC3339, lastSeen.String)
		a.LastSeen = &t
	}

	return &a, nil
}

const agentColumns = `id, name, fqdn, api_url, token_hash, dns_mode,
	ddns_interval, anchor_families, public_ip, public_ip6, dns_record_id, dns_record_id6,
	dns_record_owned, dns_record_owned6, dns_record_zone_id, dns_record_zone_id6,
	dns_record_content, dns_record_content6,
	status, last_seen, version,
	caddy_running, last_error, dns_error,
	detected_proxy_kind, detected_proxy_version, detected_binary_path,
	detected_config_dir, detected_log_paths, detected_port_conflicts,
	detected_upstreams, detected_networks, detected_certs,
	detected_installed, detected_at, detected_capabilities,
	auto_reconcile_config, safe_auto_repair_override, recovery_capability,
	proxy_mode, proxy_permissions,
	cert_dir, instance,
	created_at, updated_at`

// anchorFamiliesOrDefault stores an unset choice as "both".
func anchorFamiliesOrDefault(f models.AnchorFamilies) models.AnchorFamilies {
	if f == "" {
		return models.AnchorFamiliesBoth
	}
	return f
}

// boolToInt maps a bool to SQLite's integer boolean representation.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// GetAgent retrieves an agent by ID.
func (d *DB) GetAgent(id string) (*models.Agent, error) {
	global, err := d.safeAutoRepairSetting()
	if err != nil {
		return nil, err
	}
	row := d.read.QueryRow(
		"SELECT "+agentColumns+" FROM agents WHERE id = ?", id)

	a, err := scanAgent(row)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("agent not found: %s", id)
	}
	if err != nil {
		return nil, fmt.Errorf("querying agent: %w", err)
	}
	a.SafeAutoRepairEffective = EffectiveSafeAutoRepair(global, a.SafeAutoRepairOverride)
	return a, nil
}

// GetAgentByFQDN retrieves an agent by its unique FQDN.
func (d *DB) GetAgentByFQDN(fqdn string) (*models.Agent, error) {
	global, err := d.safeAutoRepairSetting()
	if err != nil {
		return nil, err
	}
	row := d.read.QueryRow(
		"SELECT "+agentColumns+" FROM agents WHERE fqdn = ?", fqdn)

	a, err := scanAgent(row)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("agent not found with fqdn: %s", fqdn)
	}
	if err != nil {
		return nil, fmt.Errorf("querying agent by fqdn: %w", err)
	}
	a.SafeAutoRepairEffective = EffectiveSafeAutoRepair(global, a.SafeAutoRepairOverride)
	return a, nil
}

// ListAgents returns all agents ordered by creation time.
func (d *DB) ListAgents() ([]models.Agent, error) {
	return d.listAgents(agentColumns)
}

func (d *DB) listAgents(columns string) ([]models.Agent, error) {
	global, err := d.safeAutoRepairSetting()
	if err != nil {
		return nil, err
	}
	rows, err := d.read.Query(
		"SELECT " + columns + " FROM agents ORDER BY created_at")
	if err != nil {
		return nil, fmt.Errorf("listing agents: %w", err)
	}
	defer rows.Close()

	var agents []models.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning agent: %w", err)
		}
		a.SafeAutoRepairEffective = EffectiveSafeAutoRepair(global, a.SafeAutoRepairOverride)
		agents = append(agents, *a)
	}
	return agents, rows.Err()
}

// agentColumnsBrief is agentColumns with the detection lists (log paths, port
// conflicts, upstreams, networks, certificates) read as empty, so scanning a
// row does not decode them.
const agentColumnsBrief = `id, name, fqdn, api_url, token_hash, dns_mode,
	ddns_interval, anchor_families, public_ip, public_ip6, dns_record_id, dns_record_id6,
	dns_record_owned, dns_record_owned6, dns_record_zone_id, dns_record_zone_id6,
	dns_record_content, dns_record_content6,
	status, last_seen, version,
	caddy_running, last_error, dns_error,
	detected_proxy_kind, detected_proxy_version, detected_binary_path,
	detected_config_dir, '', '',
	'', '', '',
	detected_installed, detected_at, detected_capabilities,
	auto_reconcile_config, safe_auto_repair_override, recovery_capability,
	proxy_mode, proxy_permissions,
	cert_dir, instance,
	created_at, updated_at`

// ListAgentsBrief is ListAgents without the detection lists
// (ProxyDetection.LogPaths, PortConflicts, DiscoveredUpstreams, Networks and
// DiscoveredCerts stay empty). The proxy kind, version and capabilities are
// there, so it serves every caller that does not show or match discovered
// host details.
func (d *DB) ListAgentsBrief() ([]models.Agent, error) {
	return d.listAgents(agentColumnsBrief)
}

// UpdateAgent updates all mutable fields of an existing agent.
//
// The anchor DNS columns (record ids, ownership, zone) are NOT written from the
// struct: the reconciler owns them through SetAgentAnchorRecord, and a full-row
// write from a stale snapshot would silently drop a record id it just stored.
// When the FQDN changes, the anchors at the old name are released into
// agent_anchor_cleanups (owned ones get deleted at the provider by the
// reconciler, adopted ones are left alone) and the anchor columns are cleared so
// the reconciler builds fresh records at the new name. Both happen in the same
// transaction as the FQDN change.
func (d *DB) UpdateAgent(a *models.Agent) error {
	defer d.flushCritical("agent")
	a.UpdatedAt = time.Now().UTC()

	var lastSeen *string
	if a.LastSeen != nil {
		s := a.LastSeen.UTC().Format(time.RFC3339)
		lastSeen = &s
	}

	det := encodeDetection(a.ProxyDetection)
	var detectedAt *string
	if a.ProxyDetectedAt != nil {
		s := a.ProxyDetectedAt.UTC().Format(time.RFC3339)
		detectedAt = &s
	}
	caps := encodeCapabilities(a.ProxyCapabilities)

	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning agent update: %w", err)
	}
	defer tx.Rollback()

	var currentFQDN string
	if err := tx.QueryRow(`SELECT fqdn FROM agents WHERE id = ?`, a.ID).Scan(&currentFQDN); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("agent not found: %s", a.ID)
		}
		return fmt.Errorf("reading agent fqdn: %w", err)
	}
	renamed := currentFQDN != a.FQDN
	if renamed {
		if err := releaseAgentAnchorsTx(tx, a.ID, "rename"); err != nil {
			return err
		}
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET name = ?, fqdn = ?, api_url = ?, token_hash = ?,
			dns_mode = ?, ddns_interval = ?, anchor_families = ?, public_ip = ?, public_ip6 = ?,
			status = ?, last_seen = ?, version = ?, caddy_running = ?,
			last_error = ?, dns_error = ?,
			detected_proxy_kind = ?, detected_proxy_version = ?,
			detected_binary_path = ?, detected_config_dir = ?,
			detected_log_paths = ?, detected_port_conflicts = ?,
			detected_upstreams = ?, detected_networks = ?, detected_certs = ?,
			detected_installed = ?, detected_at = ?, detected_capabilities = ?,
			auto_reconcile_config = ?,
			updated_at = ?
		WHERE id = ?`,
		a.Name, a.FQDN, a.APIURL, a.TokenHash,
		string(a.DNSMode), a.DDNSInterval, string(anchorFamiliesOrDefault(a.AnchorFamilies)), a.PublicIP, a.PublicIP6,
		string(a.Status), lastSeen, a.Version, boolToInt(a.CaddyRunning),
		a.LastError, a.DNSError,
		det.kind, det.version, det.binaryPath, det.configDir,
		det.logPaths, det.portConflicts, det.upstreams, det.networks, det.certs, det.installed, detectedAt, caps,
		boolToInt(a.AutoReconcileConfig),
		a.UpdatedAt.Format(time.RFC3339),
		a.ID,
	)
	if err != nil {
		return fmt.Errorf("updating agent: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", a.ID)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing agent update: %w", err)
	}

	d.agentChanged(a.ID)
	// Reflect what is now stored, so a caller that keeps using the struct does
	// not carry anchor ids the database no longer has.
	if renamed {
		a.DNSRecordID, a.DNSRecordID6 = "", ""
		a.DNSRecordOwned, a.DNSRecordOwned6 = false, false
		a.DNSRecordZoneID, a.DNSRecordZoneID6 = "", ""
		a.DNSRecordContent, a.DNSRecordContent6 = "", ""
	}
	return nil
}

// DeleteAgent removes an agent and its servers. Domains are never removed
// here: while any server of the agent still has one, the RESTRICT foreign key
// fails the delete with ErrParentInUse and nothing changes. The agent's
// anchor records are released into agent_anchor_cleanups in the same
// transaction, so the reconciler deletes the owned ones at the provider after
// the row is gone.
func (d *DB) DeleteAgent(id string) error {
	defer d.flushCritical("agent deletion")
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning agent deletion: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM recovery_operations WHERE agent_id = ?", id); err != nil {
		return fmt.Errorf("deleting agent recovery operations: %w", err)
	}
	if _, err := tx.Exec("DELETE FROM recovery_diagnostics WHERE agent_id = ?", id); err != nil {
		return fmt.Errorf("deleting agent recovery diagnostics: %w", err)
	}
	if err := releaseAgentAnchorsTx(tx, id, "delete"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM servers WHERE agent_id = ?", id); err != nil {
		return parentDeleteError("agent servers", id, err)
	}
	res, err := tx.Exec("DELETE FROM agents WHERE id = ?", id)
	if err != nil {
		return parentDeleteError("agent", id, err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing agent deletion: %w", err)
	}
	d.agentChanged(id)
	return nil
}

// UpdateAgentStatus sets the status field and touches updated_at.
func (d *DB) UpdateAgentStatus(id string, status models.AgentStatus) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET status = ?, updated_at = ? WHERE id = ?`,
		string(status), now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent status: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	d.agentChanged(id)
	return nil
}

// UpdateAgentHeartbeat updates the last_seen timestamp and public IP. A blank
// IP leaves the stored value untouched (so a transient detection failure on the
// agent doesn't erase a known-good address).
func (d *DB) UpdateAgentHeartbeat(id string, ip string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents
		SET last_seen = ?, public_ip = CASE WHEN ? != '' THEN ? ELSE public_ip END,
			updated_at = ?
		WHERE id = ?`,
		now, ip, ip, now, id,
	)
	if err != nil {
		d.heartbeatFailures.Add(1)
		return fmt.Errorf("updating agent heartbeat: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// UpdateAgentHealth records a full heartbeat from the agent: it refreshes
// last_seen, the public IPv4/IPv6, and the agent's self-reported Caddy state,
// last error, and current live proxy mode (§19). It is a narrow update so it
// doesn't clobber fields (name, fqdn, zones, dns_record_id) owned by the
// orchestrator. A blank ip/ip6 is ignored (so a transient detection failure
// doesn't erase a known-good address); a blank proxyMode leaves the stored mode
// untouched (so an older agent that doesn't report it doesn't reset to built-in).
func (d *DB) UpdateAgentHealth(id, ip, ip6, lastError string, caddyRunning bool, proxyMode string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents
		SET last_seen = ?, public_ip = CASE WHEN ? != '' THEN ? ELSE public_ip END,
			public_ip6 = CASE WHEN ? != '' THEN ? ELSE public_ip6 END,
			caddy_running = ?, last_error = ?,
			proxy_mode = CASE WHEN ? != '' THEN ? ELSE proxy_mode END,
			updated_at = ?
		WHERE id = ?`,
		now, ip, ip, ip6, ip6, boolToInt(caddyRunning), lastError, proxyMode, proxyMode, now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent health: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// UpdateAgentDetection records the agent's read-only Phase-0 proxy detection
// (§13.0, §2.1, §9): installed proxy kind + version, config dir / binary / log
// paths, and the :80/:443 bind-conflict holders. It is a narrow update (touches
// only the detected_* columns + updated_at) so it never clobbers operator-owned
// fields (name, fqdn, zones) or the agent's own liveness/health self-report. A
// nil detection clears the stored values. detected_at is stamped to now so the
// dashboard can show staleness.
func (d *DB) UpdateAgentDetection(id string, det *models.ProxyDetection) error {
	now := time.Now().UTC().Format(time.RFC3339)
	c := encodeDetection(det)
	res, err := d.sql.Exec(`
		UPDATE agents
		SET detected_proxy_kind = ?, detected_proxy_version = ?,
			detected_binary_path = ?, detected_config_dir = ?,
			detected_log_paths = ?, detected_port_conflicts = ?,
			detected_upstreams = ?, detected_networks = ?, detected_certs = ?,
			detected_installed = ?, detected_at = ?, updated_at = ?
		WHERE id = ?`,
		c.kind, c.version, c.binaryPath, c.configDir,
		c.logPaths, c.portConflicts, c.upstreams, c.networks, c.certs, c.installed, now, now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent detection: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// UpdateAgentCapabilities records the agent's reported capability matrix (§8) for
// its selected backend, including module-probed options (e.g. caddy-ratelimit).
// It is a narrow update (touches only detected_capabilities + updated_at) so it
// never clobbers operator-owned fields or the agent's liveness/health self-report
// written by the same heartbeat. A nil matrix clears the stored value.
func (d *DB) UpdateAgentCapabilities(id string, caps *models.ProxyCapabilities) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET detected_capabilities = ?, updated_at = ? WHERE id = ?`,
		encodeCapabilities(caps), now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent capabilities: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// UpdateAgentPermissions records the agent's §12 permission self-test (config-dir
// writable? service reloadable? + remediation) reported each heartbeat in
// existing mode. It is a narrow update (touches only proxy_permissions +
// updated_at) so it never clobbers operator-owned fields or the liveness/health
// self-report written by the same beat. A nil report stores SQL NULL, which is
// the correct "no permission state" for built-in mode.
func (d *DB) UpdateAgentPermissions(id string, perms *models.ProxyPermissions) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET proxy_permissions = ?, updated_at = ? WHERE id = ?`,
		encodePermissions(perms), now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent permissions: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// SetAgentAutoReconcileConfig toggles the opt-in per-agent "auto-reconcile
// config" policy (§11). When enabled the reconciler re-applies generated
// artifacts over on-disk drift instead of flagging it for review (hands-off
// mode). It is a narrow update so it never clobbers the agent's liveness/health
// self-report. DNS reconciliation is unaffected (always automatic).
func (d *DB) SetAgentAutoReconcileConfig(id string, enabled bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET auto_reconcile_config = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled), now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent auto-reconcile policy: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	d.agentChanged(id)
	return nil
}

func (d *DB) SetAgentSafeAutoRepairOverride(id string, enabled *bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET safe_auto_repair_override = ?, updated_at = ? WHERE id = ?`,
		nullableBoolValue(enabled), now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent safe auto-repair override: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

func (d *DB) UpdateAgentRecoveryCapability(id string, capability *recoverymodel.Capability) error {
	encoded, err := encodeRecoveryCapability(capability)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET recovery_capability = ?, updated_at = ? WHERE id = ?`,
		encoded, now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent recovery capability: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

func EffectiveSafeAutoRepair(global string, override *bool) bool {
	if global != "true" && global != "false" {
		return false
	}
	if override != nil {
		return *override
	}
	return global == "true"
}

func (d *DB) safeAutoRepairSetting() (string, error) {
	var value string
	err := d.read.QueryRow(`SELECT value FROM settings WHERE key = 'safe_auto_repair'`).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading safe auto-repair setting: %w", err)
	}
	return value, nil
}

// UpdateAgentVersion sets only the reported agent version, so the heartbeat
// never writes back a stale copy of the rest of the row (which could revert a
// concurrent FQDN change).
func (d *DB) UpdateAgentVersion(id, version string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`UPDATE agents SET version = ?, updated_at = ? WHERE id = ?`, version, now, id)
	if err != nil {
		return fmt.Errorf("updating agent version: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// SetAgentDNSError records an orchestrator-side DNS/config error about an agent
// (e.g. its FQDN is outside every assigned zone). Passing an empty string
// clears it. It touches only dns_error (not last_seen or last_error), so it
// won't affect liveness or stomp the agent's own self-report.
func (d *DB) SetAgentDNSError(id, dnsError string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := d.sql.Exec(`
		UPDATE agents SET dns_error = ?, updated_at = ? WHERE id = ?`,
		dnsError, now, id,
	)
	if err != nil {
		return fmt.Errorf("updating agent dns error: %w", err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// SetAgentToken stores the agent's plaintext token encrypted with the master
// key (AES-256-GCM, like provider configs and cert keys). The plaintext is what
// the orchestrator must present on inbound agent-API calls; only its hash would
// be pass-equivalent and defeat hashing entirely. Narrow UPDATE: token_enc only.
func (d *DB) SetAgentToken(id, token string) error {
	defer d.flushCritical("agent token")
	enc, err := crypto.EncryptString(d.cryptoKey, token)
	if err != nil {
		return fmt.Errorf("encrypting agent token: %w", err)
	}
	res, err := d.sql.Exec(`UPDATE agents SET token_enc = ? WHERE id = ?`, enc, id)
	if err != nil {
		return fmt.Errorf("storing agent token: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", id)
	}
	return nil
}

// GetAgentToken returns the agent's decrypted plaintext token, or "" when none
// is stored yet (a pre-migration row that has not heartbeated since). Callers
// needing inbound access must treat "" as "credentials unavailable".
func (d *DB) GetAgentToken(id string) (string, error) {
	var enc string
	err := d.read.QueryRow(`SELECT token_enc FROM agents WHERE id = ?`, id).Scan(&enc)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("agent not found: %s", id)
	}
	if err != nil {
		return "", fmt.Errorf("reading agent token: %w", err)
	}
	if enc == "" {
		return "", nil
	}
	token, err := crypto.DecryptString(d.cryptoKey, enc)
	if err != nil {
		return "", fmt.Errorf("decrypting agent token: %w", err)
	}
	return token, nil
}

// ListPendingAgents returns all agents with status "pending".
func (d *DB) ListPendingAgents() ([]models.Agent, error) {
	global, err := d.safeAutoRepairSetting()
	if err != nil {
		return nil, err
	}
	rows, err := d.read.Query(
		"SELECT "+agentColumns+" FROM agents WHERE status = ? ORDER BY created_at",
		string(models.AgentStatusPending))
	if err != nil {
		return nil, fmt.Errorf("listing pending agents: %w", err)
	}
	defer rows.Close()

	var agents []models.Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, fmt.Errorf("scanning agent: %w", err)
		}
		a.SafeAutoRepairEffective = EffectiveSafeAutoRepair(global, a.SafeAutoRepairOverride)
		agents = append(agents, *a)
	}
	return agents, rows.Err()
}
