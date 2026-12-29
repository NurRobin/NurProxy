package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// HeartbeatUpdate is what one agent heartbeat stores. A nil pointer leaves
// the stored value as it is, except Permissions, which the agent reports on
// every beat (nil clears it).
type HeartbeatUpdate struct {
	PublicIP, PublicIP6 string // "" keeps the stored address
	// ClearPublicIP and ClearPublicIP6 forget the stored address of a family
	// the agent keeps reporting as gone. A reported address wins.
	ClearPublicIP, ClearPublicIP6 bool
	CaddyRunning                  bool
	LastError                     string
	ProxyMode                     string // "" keeps the stored mode
	Detection                     *models.ProxyDetection
	Capabilities                  *models.ProxyCapabilities
	Permissions                   *models.ProxyPermissions
	RecoveryCapability            *recoverymodel.Capability
	Version                       string // "" keeps the stored version
	SelfUpdate                    *models.SelfUpdateStatus
	// CertDir and Instance are stored as reported, already validated by the
	// caller: an agent that stops sending them (a downgrade) clears them, so
	// the defaults apply again.
	CertDir, Instance string
}

// ErrInvalidRecoveryCapability rejects a heartbeat whose recovery capability
// does not encode; nothing of that heartbeat is stored.
var ErrInvalidRecoveryCapability = fmt.Errorf("invalid recovery capability")

// ApplyHeartbeat stores one heartbeat of the agent prev describes in one
// transaction: last_seen always, the other columns only where they differ
// from prev, and an offline agent goes back to adopted. It returns the agent
// as stored afterwards.
func (d *DB) ApplyHeartbeat(prev *models.Agent, u HeartbeatUpdate) (*models.Agent, error) {
	recovery, err := encodeRecoveryCapability(u.RecoveryCapability)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRecoveryCapability, err)
	}
	now := time.Now().UTC()
	stamp := now.Format(time.RFC3339)
	next := *prev
	next.LastSeen = &now

	var sets []string
	var args []any
	set := func(col string, v any) {
		sets = append(sets, col+" = ?")
		args = append(args, v)
	}
	set("last_seen", stamp)
	// Stamps alone (last_seen, detected_at, updated_at) are no change the
	// dashboard has to hear of.
	stamps := 1
	if u.PublicIP != "" && u.PublicIP != prev.PublicIP {
		set("public_ip", u.PublicIP)
		next.PublicIP = u.PublicIP
	}
	if u.PublicIP6 != "" && u.PublicIP6 != prev.PublicIP6 {
		set("public_ip6", u.PublicIP6)
		next.PublicIP6 = u.PublicIP6
	}
	if u.ClearPublicIP && u.PublicIP == "" && prev.PublicIP != "" {
		set("public_ip", "")
		next.PublicIP = ""
	}
	if u.ClearPublicIP6 && u.PublicIP6 == "" && prev.PublicIP6 != "" {
		set("public_ip6", "")
		next.PublicIP6 = ""
	}
	if u.CaddyRunning != prev.CaddyRunning {
		set("caddy_running", boolToInt(u.CaddyRunning))
		next.CaddyRunning = u.CaddyRunning
	}
	if u.LastError != prev.LastError {
		set("last_error", u.LastError)
		next.LastError = u.LastError
	}
	if u.ProxyMode != "" && u.ProxyMode != prev.ProxyMode {
		set("proxy_mode", u.ProxyMode)
		next.ProxyMode = u.ProxyMode
	}
	if u.Detection != nil {
		// detected_at is stamped on every report: the dashboard shows how fresh
		// the detection is.
		set("detected_at", stamp)
		stamps++
		next.ProxyDetectedAt = &now
		if c := encodeDetection(u.Detection); c != encodeDetection(prev.ProxyDetection) {
			set("detected_proxy_kind", c.kind)
			set("detected_proxy_version", c.version)
			set("detected_binary_path", c.binaryPath)
			set("detected_config_dir", c.configDir)
			set("detected_log_paths", c.logPaths)
			set("detected_port_conflicts", c.portConflicts)
			set("detected_upstreams", c.upstreams)
			set("detected_networks", c.networks)
			set("detected_certs", c.certs)
			set("detected_installed", c.installed)
			next.ProxyDetection = u.Detection
		}
	}
	if u.Capabilities != nil {
		if v := encodeCapabilities(u.Capabilities); v != encodeCapabilities(prev.ProxyCapabilities) {
			set("detected_capabilities", v)
			next.ProxyCapabilities = u.Capabilities
		}
	}
	if v := encodePermissions(u.Permissions); v != encodePermissions(prev.ProxyPermissions) {
		set("proxy_permissions", v)
		next.ProxyPermissions = u.Permissions
	}
	if u.RecoveryCapability != nil {
		if old, _ := encodeRecoveryCapability(prev.RecoveryCapability); !reflect.DeepEqual(recovery, old) {
			set("recovery_capability", recovery)
			next.RecoveryCapability = u.RecoveryCapability
		}
	}
	if u.Version != "" && u.Version != prev.Version {
		set("version", u.Version)
		next.Version = u.Version
	}
	if u.CertDir != prev.CertDir {
		set("cert_dir", u.CertDir)
		next.CertDir = u.CertDir
	}
	if u.Instance != prev.Instance {
		set("instance", u.Instance)
		next.Instance = u.Instance
	}
	if prev.Status == models.AgentStatusOffline {
		set("status", string(models.AgentStatusAdopted))
		next.Status = models.AgentStatusAdopted
	}
	changed := len(sets) > stamps
	set("updated_at", stamp)
	next.UpdatedAt, _ = time.Parse(time.RFC3339, stamp)

	stored := false
	defer func() {
		if !stored {
			d.heartbeatFailures.Add(1)
		}
	}()
	tx, err := d.sql.Begin()
	if err != nil {
		return nil, fmt.Errorf("beginning heartbeat: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE agents SET "+strings.Join(sets, ", ")+" WHERE id = ?", append(args, prev.ID)...)
	if err != nil {
		return nil, fmt.Errorf("storing heartbeat: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		stored = true // nothing to store: the agent was deleted meanwhile
		return nil, fmt.Errorf("agent not found: %s", prev.ID)
	}
	if u.SelfUpdate != nil {
		data, err := json.Marshal(u.SelfUpdate)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO agent_self_update (agent_id, capability, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(agent_id) DO UPDATE SET capability = excluded.capability, updated_at = excluded.updated_at
			WHERE agent_self_update.capability IS NOT excluded.capability`,
			prev.ID, string(data), stamp); err != nil {
			return nil, fmt.Errorf("storing agent self-update capability: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing heartbeat: %w", err)
	}
	stored = true
	if changed {
		d.agentChanged(prev.ID)
	}
	return &next, nil
}

// HeartbeatFailures is how many heartbeats could not be stored since the
// database was opened, for example because the disk is full. While that goes
// on, last_seen gets old although the agents report.
func (d *DB) HeartbeatFailures() uint64 { return d.heartbeatFailures.Load() }

// ArtifactDriftState is what the drift check of a heartbeat compares a
// reported checksum against.
type ArtifactDriftState struct {
	Checksum     string
	Drifted      bool
	ApplyState   models.ArtifactApplyState
	DriftContent string
}

// NeedsReconcile reports whether ReconcileArtifactChecksum would change
// anything for this on-disk report.
func (s ArtifactDriftState) NeedsReconcile(onDiskChecksum, onDiskContent string) bool {
	if s.ApplyState == models.ArtifactStateApplyFailed || s.ApplyState == models.ArtifactStateApplying {
		return false
	}
	matches := onDiskChecksum == s.Checksum
	switch {
	case matches:
		return s.Drifted
	case !s.Drifted:
		return true
	default:
		return onDiskContent != "" && onDiskContent != s.DriftContent
	}
}

// ArtifactDriftStates returns the drift state of every artifact of agentID,
// by id, in one query.
func (d *DB) ArtifactDriftStates(agentID string) (map[string]ArtifactDriftState, error) {
	rows, err := d.read.Query(`SELECT id, checksum, drifted, apply_state, drift_content FROM config_artifacts WHERE agent_id = ?`, agentID)
	if err != nil {
		return nil, fmt.Errorf("loading artifact checksums: %w", err)
	}
	defer rows.Close()
	out := map[string]ArtifactDriftState{}
	for rows.Next() {
		var id string
		var st ArtifactDriftState
		var drifted int
		if err := rows.Scan(&id, &st.Checksum, &drifted, &st.ApplyState, &st.DriftContent); err != nil {
			return nil, fmt.Errorf("scanning artifact checksum: %w", err)
		}
		st.Drifted = drifted != 0
		out[id] = st
	}
	return out, rows.Err()
}
