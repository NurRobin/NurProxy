package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/dnsname"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/ratelimit"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// registerLimiter blunts abuse of the unauthenticated /agents/register endpoint:
// too many register attempts from one IP within the window trip a temporary
// lockout, so an attacker can't hammer the endpoint (each attempt runs a linear
// token-hash scan via CreateAgent's uniqueness check and writes a pending row).
// It lives at package scope because the endpoint's handler is the only caller
// and the Server's constructor (server.go) is owned by another unit; keying on
// the peer IP makes a single shared limiter correct regardless of Server count.
//
// 10 attempts per IP within 15 min → locked out for 15 min. A legitimate agent
// registers once (and retries a handful of times at most), so this is generous
// for real adoption while still capping a flood.
var registerLimiter = ratelimit.New(10, 15*time.Minute, 15*time.Minute)

// maxProxyDetectionEntries bounds each variable-length slice the agent supplies
// in its register payload's ProxyDetection. The body is already capped at a few
// MiB (readJSON), but that still permits tens of thousands of tiny entries; this
// caps what a single registration can persist into the agent row. Far above any
// real host's interface/log/upstream/conflict count.
const maxProxyDetectionEntries = 256

// detectionTooLarge reports whether any list in a reported detection exceeds
// maxProxyDetectionEntries.
func detectionTooLarge(d *models.ProxyDetection) bool {
	return len(d.LogPaths) > maxProxyDetectionEntries ||
		len(d.PortConflicts) > maxProxyDetectionEntries ||
		len(d.DiscoveredUpstreams) > maxProxyDetectionEntries ||
		len(d.Networks) > maxProxyDetectionEntries ||
		len(d.DiscoveredCerts) > maxProxyDetectionEntries
}

// maxRegisterBody bounds a registration: the endpoint is open, and what it
// takes is stored until an operator rejects the agent.
const maxRegisterBody = 1 << 20

// maxAgentVersion and maxAgentText bound, in characters, the version and the
// error and warning texts an agent reports. They are stored, audited and sent
// with every agent or domain list.
const (
	maxAgentVersion = 128
	maxAgentText    = 4096
)

// GET /api/v1/agents
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.db.ListAgents()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	if agents == nil {
		agents = []models.Agent{}
	}
	s.attachUpgradeInfo(agents)
	s.attachLive(agents)
	s.offlineStarts.attach(agents, time.Now())

	// Build response with zones included
	type agentResponse struct {
		models.Agent
		Zones []models.Zone `json:"zones"`
		// OpenIssues counts unresolved error/critical recovery diagnostics, so the
		// list can color an agent that is online but has something broken.
		OpenIssues int              `json:"open_issues"`
		Connection *agentConnection `json:"connection,omitempty"`
		// Tunnel is set for a tunnel edge.
		Tunnel *agentTunnelState `json:"tunnel,omitempty"`
		// ConfigTooLarge is set while the agent's desired state is longer than
		// it reads: it keeps what it runs and gets no change.
		ConfigTooLarge *agenthub.Oversize `json:"config_too_large,omitempty"`
	}
	tunnels := s.tunnelStates()
	resp := make([]agentResponse, len(agents))
	for i, a := range agents {
		zones, err := s.db.ListAgentZones(a.ID)
		if err != nil {
			zones = []models.Zone{}
		}
		if zones == nil {
			zones = []models.Zone{}
		}
		a.VersionStatus = s.agentVersionStatus(a.Version)
		resp[i] = agentResponse{
			Agent:      a,
			Zones:      zones,
			OpenIssues: s.openIssueCount(a.ID),
			Connection: s.connectionOf(a),
			Tunnel:     tunnels[a.ID],
		}
		if s.hub != nil {
			if o, over := s.hub.Oversized(a.ID); over {
				resp[i].ConfigTooLarge = &o
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// openIssueCount returns how many unresolved diagnostics of an agent are
// error or critical. Warnings and info do not count: they never mean that
// something is not served. A lookup failure counts as zero.
func (s *Server) openIssueCount(agentID string) int {
	diags, err := s.db.ListDiagnostics(agentID, false)
	if err != nil {
		return 0
	}
	n := 0
	for _, d := range diags {
		if d.Severity == recoverymodel.SeverityError || d.Severity == recoverymodel.SeverityCritical {
			n++
		}
	}
	return n
}

// POST /api/v1/agents/register — called BY the agent during adoption.
// No auth required (agent doesn't have a token yet — it's registering one).
func (s *Server) handleRegisterAgent(w http.ResponseWriter, r *http.Request) {
	// Per-IP rate limit: this endpoint is unauthenticated and does real work per
	// call (a uniqueness scan + a pending-row insert), so cap how fast one peer
	// can hit it. Each attempt consumes budget (there is no credential to verify
	// and clear on), so N attempts from one IP trip the lockout.
	ip := limiterKey(r)
	if ok, retryAfter := registerLimiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many registration attempts; try again later")
		return
	}
	registerLimiter.Fail(ip)

	var req struct {
		ID                string                    `json:"id"`
		FQDN              string                    `json:"fqdn"`
		Token             string                    `json:"token"`
		APIURL            string                    `json:"api_url"`
		PublicIP          string                    `json:"public_ip"`
		PublicIP6         string                    `json:"public_ip6"`
		Version           string                    `json:"version"`
		ProxyDetection    *models.ProxyDetection    `json:"proxy_detection"`
		ProxyCapabilities *models.ProxyCapabilities `json:"proxy_capabilities"`
	}
	if err := readJSONLimit(r, &req, maxRegisterBody); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Version = truncateRunes(req.Version, maxAgentVersion)

	if req.ID == "" || req.FQDN == "" || req.Token == "" {
		writeError(w, http.StatusBadRequest, "id, fqdn, and token are required")
		return
	}

	// Validate the FQDN at the boundary so a malformed anchor name is rejected
	// here rather than failing later at the DNS provider or in route rendering.
	req.FQDN = strings.TrimSpace(strings.ToLower(req.FQDN))
	if err := dnsname.ValidateSubdomain(req.FQDN); err != nil {
		writeError(w, http.StatusBadRequest, "invalid FQDN: "+err.Error())
		return
	}

	// Bound the variable-length detection slices a single registration can
	// persist (the body cap still permits many tiny entries).
	if d := req.ProxyDetection; d != nil {
		if detectionTooLarge(d) {
			writeError(w, http.StatusBadRequest, "proxy_detection has too many entries")
			return
		}
		if dropped := scrubDetectionPaths(d); len(dropped) > 0 {
			log.Printf("agent %s reported implausible detection paths; dropped %s", req.FQDN, strings.Join(dropped, ", "))
		}
	}

	// Check for duplicate FQDN
	if existing, err := s.db.GetAgentByFQDN(req.FQDN); err == nil && existing != nil {
		writeError(w, http.StatusConflict, "agent with this FQDN already registered")
		return
	}
	if ferr := s.anchorNameTaken(req.FQDN); ferr != nil {
		writeError(w, ferr.code, ferr.msg)
		return
	}
	req.PublicIP, req.PublicIP6 = s.reportedAddresses(req.FQDN, false, req.PublicIP, req.PublicIP6)

	// Hash the token before storing
	tokenHash := auth.HashToken(req.Token)

	agent := &models.Agent{
		ID:        req.ID,
		Name:      req.FQDN, // default name to FQDN until adoption
		FQDN:      req.FQDN,
		APIURL:    req.APIURL,
		TokenHash: tokenHash,
		PublicIP:  req.PublicIP,
		PublicIP6: req.PublicIP6,
		Status:    models.AgentStatusPending,
		Version:   req.Version,
		// Assume healthy until the agent reports otherwise via heartbeat, so a
		// freshly registered agent doesn't surface a spurious "Caddy down" error.
		CaddyRunning: true,
		// Phase-0 read-only detection (§13.0/§2.1/§9), carried on the agent's
		// outbound register payload. Stored as-is; refreshed by heartbeats.
		ProxyDetection: req.ProxyDetection,
		// Capability matrix (§8) for the agent's selected backend, including
		// module-probed options. Stored as-is; refreshed by heartbeats.
		ProxyCapabilities: req.ProxyCapabilities,
	}
	if req.ProxyDetection != nil {
		now := time.Now().UTC()
		agent.ProxyDetectedAt = &now
	}

	if err := s.db.CreateAgent(agent); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeError(w, http.StatusConflict, "agent already registered")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to register agent")
		return
	}

	// Also keep the token encrypted at rest (master key), so the reconciler's
	// inbound fallback can present the plaintext to the agent — the stored hash
	// alone must never be a usable credential. Best-effort: a failure here only
	// delays inbound access until the heartbeat backfill.
	if err := s.db.SetAgentToken(agent.ID, req.Token); err != nil {
		log.Printf("register: failed to store encrypted token for agent %s: %v", agent.ID, err)
	}

	s.auditAs(r, models.AuditSourceAgent, "agent", agent.ID, "register", agent.FQDN)

	writeJSON(w, http.StatusCreated, map[string]string{
		"id":     agent.ID,
		"status": string(agent.Status),
	})
}

// PUT /api/v1/agents/{id}/adopt
func (s *Server) handleAdoptAgent(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	if agent.Status != models.AgentStatusPending {
		writeError(w, http.StatusBadRequest, "agent is not in pending state")
		return
	}

	var req struct {
		Name         string         `json:"name"`
		FQDN         string         `json:"fqdn"`
		ZoneIDs      []string       `json:"zone_ids"`
		DNSMode      models.DNSMode `json:"dns_mode"`
		DDNSInterval int            `json:"ddns_interval"`
		// AnchorFamilies is optional; an older client leaves it out and the
		// agent keeps "both".
		AnchorFamilies models.AnchorFamilies `json:"anchor_families"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != "" {
		agent.Name = req.Name
	}
	if err := s.applyFQDNChange(agent, req.FQDN); err != nil {
		writeError(w, err.code, err.msg)
		return
	}
	// The name it registered with may have become an apex domain's since.
	if err := s.anchorNameTaken(agent.FQDN); err != nil {
		writeError(w, err.code, err.msg)
		return
	}
	if req.DNSMode != "" {
		if refuseTunnelModeChange(w, agent.DNSMode, req.DNSMode) {
			return
		}
		agent.DNSMode = req.DNSMode
	}
	if req.DDNSInterval > 0 {
		agent.DDNSInterval = req.DDNSInterval
	}
	if req.AnchorFamilies != "" {
		if !req.AnchorFamilies.Valid() {
			writeError(w, http.StatusBadRequest, errAnchorFamilies)
			return
		}
		agent.AnchorFamilies = req.AnchorFamilies
	}
	agent.Status = models.AgentStatusAdopted

	if err := s.db.UpdateAgent(agent); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to adopt agent")
		return
	}

	if len(req.ZoneIDs) > 0 {
		if err := s.db.SetAgentZones(id, req.ZoneIDs); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to set agent zones")
			return
		}
	}

	s.adoptionWaits.wake(id)
	s.audit(r, "agent", id, "adopt", agent.Name)
	s.requestReachCheck(id, 10*time.Second)

	writeJSON(w, http.StatusOK, agent)
}

// PUT /api/v1/agents/{id}/reject
func (s *Server) handleRejectAgent(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	if agent.Status != models.AgentStatusPending {
		writeError(w, http.StatusBadRequest, "agent is not in pending state")
		return
	}

	if err := s.db.DeleteAgent(id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reject agent")
		return
	}

	s.badAddresses.forget(id)
	s.adoptionWaits.wake(id)
	s.audit(r, "agent", id, "reject", agent.FQDN)

	writeJSON(w, http.StatusOK, map[string]string{"message": "agent rejected"})
}

// PUT /api/v1/agents/{id}
func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	var req struct {
		Name           *string                `json:"name"`
		FQDN           *string                `json:"fqdn"`
		ZoneIDs        *[]string              `json:"zone_ids"`
		DNSMode        *models.DNSMode        `json:"dns_mode"`
		DDNSInterval   *int                   `json:"ddns_interval"`
		AnchorFamilies *models.AnchorFamilies `json:"anchor_families"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != nil {
		agent.Name = *req.Name
	}
	if req.FQDN != nil {
		if err := s.applyFQDNChange(agent, *req.FQDN); err != nil {
			writeError(w, err.code, err.msg)
			return
		}
	}
	if req.DNSMode != nil {
		if refuseTunnelModeChange(w, agent.DNSMode, *req.DNSMode) {
			return
		}
		agent.DNSMode = *req.DNSMode
	}
	if req.DDNSInterval != nil {
		agent.DDNSInterval = *req.DDNSInterval
	}
	familiesChanged := false
	if req.AnchorFamilies != nil {
		if !req.AnchorFamilies.Valid() {
			writeError(w, http.StatusBadRequest, errAnchorFamilies)
			return
		}
		familiesChanged = *req.AnchorFamilies != agent.AnchorFamilies
		agent.AnchorFamilies = *req.AnchorFamilies
	}

	if err := s.db.UpdateAgent(agent); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update agent")
		return
	}
	if familiesChanged {
		s.audit(r, "agent", id, "anchor_families", "anchor_families="+string(agent.AnchorFamilies))
		s.triggerAgentDNS(id)
	}

	if req.ZoneIDs != nil {
		if err := s.db.SetAgentZones(id, *req.ZoneIDs); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to set agent zones")
			return
		}
	}

	s.audit(r, "agent", id, "update", agent.Name)

	writeJSON(w, http.StatusOK, agent)
}

// DELETE /api/v1/agents/{id}
func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	// Refuse while domains still reference this agent's servers; they must be
	// torn down through the reconciler first (see guardChildDomains).
	if cascadeRequested(r) {
		s.cascadeDeleteParent(w, r, "agent", id, db.DomainFilter{AgentID: id})
		return
	}
	if s.guardChildDomains(w, "agent", db.DomainFilter{AgentID: id}) {
		return
	}
	// The tunnel goes first: its row restricts the agent delete, and a
	// tunnel left at the provider keeps its connector token working.
	if !s.removeTunnelBeforeAgentDelete(w, id) {
		return
	}

	if err := s.db.DeleteAgent(id); err != nil {
		writeParentDeleteError(w, "agent", err)
		return
	}

	s.live.forget(id)
	s.tunnelWatch.forget(id)
	if s.tunnels != nil {
		s.tunnels.ForgetTunnelAgent(id)
	}
	s.backends.forget(id)
	s.ipGone.forget(id)
	s.badAddresses.forget(id)
	s.offlineStarts.forget(id)
	s.adoptionWaits.wake(id)
	s.audit(r, "agent", id, "delete", "")

	writeJSON(w, http.StatusOK, map[string]string{"message": "agent deleted"})
}

// GET /api/v1/agents/{id}/status
//
// With ?wait=<s> (at most 25) a pending agent's request is held until the
// operator adopts, rejects or deletes it, or the wait runs out, and then
// answers with the state at that moment. An orchestrator without this answers
// right away; the agent notices that and falls back to polling.
func (s *Server) handleAgentStatus(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if callerID, _ := r.Context().Value(ctxAgentID).(string); callerID != id {
		writeError(w, http.StatusForbidden, "agent can only read its own status")
		return
	}

	// Subscribe before reading, so an adoption between the read and the wait
	// still wakes this request.
	if wait := statusWait(r); wait > 0 {
		woken, release := s.adoptionWaits.subscribe(id)
		defer release()
		agent, err := s.db.GetAgent(id)
		if err == nil && agent.Status == models.AgentStatusPending {
			timer := time.NewTimer(wait)
			select {
			case <-woken:
			case <-timer.C:
			case <-r.Context().Done():
			}
			timer.Stop()
		}
	}

	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":                 agent.ID,
		"status":             agent.Status,
		"last_seen":          agent.LastSeen,
		"public_ip":          agent.PublicIP,
		"version":            agent.Version,
		"version_status":     s.agentVersionStatus(agent.Version),
		"caddy_running":      agent.CaddyRunning,
		"proxy_mode":         agent.ProxyMode,
		"last_error":         agent.LastError,
		"proxy_detection":    agent.ProxyDetection,
		"proxy_detected_at":  agent.ProxyDetectedAt,
		"proxy_capabilities": agent.ProxyCapabilities,
		"proxy_permissions":  agent.ProxyPermissions,
	})
}

// fqdnError carries an HTTP status + message out of applyFQDNChange.
type fqdnError struct {
	code int
	msg  string
}

func (e *fqdnError) Error() string { return e.msg }

// applyFQDNChange validates and applies an FQDN (anchor hostname) override onto
// the agent in place. A blank fqdn or one equal to the current value is a no-op.
// When the anchor actually moves, it clears the A- and AAAA-record ids on the
// struct (so the reconciler recreates both at the new name) and any stale
// dns_error. The old records themselves are released by db.UpdateAgent, which
// queues them for the reconciler to delete if NurProxy created them.
func (s *Server) applyFQDNChange(agent *models.Agent, fqdn string) *fqdnError {
	fqdn = strings.TrimSpace(strings.ToLower(fqdn))
	if fqdn == "" || fqdn == agent.FQDN {
		return nil
	}
	if !validFQDN(fqdn) {
		return &fqdnError{http.StatusBadRequest, "invalid FQDN: must be a hostname like edge1.example.com"}
	}
	if existing, err := s.db.GetAgentByFQDN(fqdn); err == nil && existing != nil && existing.ID != agent.ID {
		return &fqdnError{http.StatusConflict, "another agent already uses this FQDN"}
	}
	if err := s.anchorNameTaken(fqdn); err != nil {
		return err
	}
	agent.FQDN = fqdn
	agent.DNSRecordID = ""  // anchor moved — recreate the A record at the new name
	agent.DNSRecordID6 = "" // and the AAAA record
	agent.DNSError = ""     // clear any stale "FQDN outside zone" error
	return nil
}

// validFQDN reports whether s is a syntactically valid multi-label DNS hostname
// (e.g. edge1.example.com). It is deliberately permissive but rejects schemes,
// ports, whitespace, single-label names, and malformed labels.
func validFQDN(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false // require at least one dot, so it lives inside a zone
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			isLetter := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLetter && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}

// maxAgentCertDirLen bounds the reported cert dir; real ones are far shorter.
const maxAgentCertDirLen = 512

// reportedCertDir returns the cert dir an agent reported, cleaned, or "" when
// it is not a plausible absolute path. It is only ever shown (cert-only paths,
// the config preview), never used to write anything, but it lands in rendered
// config text, so anything beyond a plain path is refused.
func reportedCertDir(dir string) string {
	if dir == "" || len(dir) > maxAgentCertDirLen || !strings.HasPrefix(dir, "/") {
		return ""
	}
	for i := 0; i < len(dir); i++ {
		c := dir[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/', c == '.', c == '_', c == '-', c == '+', c == '@', c == ':', c == '~':
		default:
			return ""
		}
	}
	return path.Clean(dir)
}

// reportedInstance returns the instance name an agent reported, or "" for
// the default instance and for any name instance.Validate refuses. Code later
// builds unit names and commands from the stored name, so nothing else may
// reach the database.
func reportedInstance(name string) string {
	if instance.IsDefault(name) || instance.Validate(name) != nil {
		return ""
	}
	return name
}

// POST /api/v1/agents/{id}/heartbeat — called BY the agent.
func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	// Verify the calling agent matches the target ID
	callerID, _ := r.Context().Value(ctxAgentID).(string)
	if callerID != id {
		writeError(w, http.StatusForbidden, "agent can only heartbeat for itself")
		return
	}

	var req struct {
		PublicIP  string `json:"public_ip"`
		PublicIP6 string `json:"public_ip6"`
		Version   string `json:"version"`
		// CaddyRunning and LastError are the agent's self-report. CaddyRunning is
		// a pointer so an older agent that omits it doesn't get read as "down".
		CaddyRunning *bool  `json:"caddy_running"`
		LastError    string `json:"last_error"`
		// ProxyMode is the agent's CURRENT live reverse-proxy mode ("built-in" |
		// "existing"), re-reported each beat (§19) so the dashboard reflects a
		// hot-switch. Empty leaves the stored mode untouched (older agent).
		ProxyMode string `json:"proxy_mode"`
		// ProxyDetection is the agent's read-only Phase-0 detection, re-reported on
		// each beat (§13.0/§2.1/§9). Stored on the agent row; nil leaves it as-is.
		ProxyDetection *models.ProxyDetection `json:"proxy_detection"`
		// ProxyCapabilities is the agent's capability matrix (§8) for its selected
		// backend, re-reported each beat. Stored on the agent row; nil leaves it
		// as-is (so a transient probe failure doesn't erase a known-good matrix).
		ProxyCapabilities *models.ProxyCapabilities `json:"proxy_capabilities"`
		// ProxyPermissions is the agent's §12 permission self-test (config writable?
		// service reloadable? + remediation), re-probed each beat in existing mode.
		// Stored on the agent row; built-in mode reports nil and we clear the column.
		ProxyPermissions *models.ProxyPermissions `json:"proxy_permissions"`
		// ArtifactChecksums is the agent's per-beat report of each managed
		// artifact's on-disk/live checksum (§11). The orchestrator compares each
		// against the accepted state and flags drift (on-disk != accepted), never
		// overwriting while unresolved. Empty/omitted leaves drift state untouched.
		ArtifactChecksums  []proxymodel.ArtifactChecksum `json:"artifact_checksums"`
		RecoveryCapability *recoverymodel.Capability     `json:"recovery_capability"`
		// SelfUpdate is the agent's verdict on whether it can self-update (#73).
		// Nil (older agent) leaves the stored report as it is.
		SelfUpdate *models.SelfUpdateStatus `json:"self_update"`
		// BackendProbes are the agent's checks of the backends named in the
		// last heartbeat answer. Nil (older agent, or not asked yet) means
		// unknown; an empty list means there was nothing to check.
		BackendProbes *[]models.BackendProbe `json:"backend_probes"`
		// ProxyRetry is set while the built-in proxy is down and the agent
		// keeps trying to start it.
		ProxyRetry *models.ProxyRetry `json:"proxy_retry"`
		// Features are the models.AgentFeature* the agent supports.
		Features []string `json:"features"`
		// AppliedRevision, Resync and ResyncReason report which desired state
		// the agent applied last and whether it asks for a full push
		// (models.AgentFeatureDesiredRevision). An older agent sends none.
		AppliedRevision string `json:"applied_revision"`
		Resync          bool   `json:"resync"`
		ResyncReason    string `json:"resync_reason"`
		// Stream is the agent's view of its event stream. An older agent
		// sends none and its streams are left as they are.
		Stream *models.AgentStreamReport `json:"stream"`
		// IPState is the outcome of the agent's address lookups. An older
		// agent sends none and its stored addresses are never forgotten.
		IPState *models.PublicIPState `json:"ip_state"`
		// OfflineStart: the agent started from its stored state while this
		// orchestrator was unreachable. Sent until a beat carrying it is
		// accepted; an older agent never sends it.
		OfflineStart *models.OfflineStart `json:"offline_start"`
		// Tunnel is the agent's tunnel connector report; absent when no
		// connector runs (models.TunnelReport).
		Tunnel *models.TunnelReport `json:"tunnel"`
		// CertDir is where the agent's proxy loads pushed certificates from;
		// Instance is its instance name ("" = default). An older agent sends
		// neither and the defaults apply.
		CertDir  string `json:"cert_dir"`
		Instance string `json:"instance"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Version = truncateRunes(req.Version, maxAgentVersion)
	req.LastError = truncateRunes(req.LastError, maxAgentText)

	// Snapshot the prior state so we can detect and audit transitions.
	prev, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if prev.Status == models.AgentStatusPending {
		s.pendingHeartbeat(w, prev, req.PublicIP, req.PublicIP6, req.Version)
		return
	}
	s.logUnknownRecoveryActions(id, req.RecoveryCapability)

	caddyRunning := prev.CaddyRunning
	if req.CaddyRunning != nil {
		caddyRunning = *req.CaddyRunning
	}

	// The beat's self-report, detection (§13.0), capability matrix (§8),
	// permission self-test (§12) and recovery capability are stored together in
	// one transaction, each only when it changed. Detection and capabilities
	// left out (nil) keep the stored copy, so a transient probe failure doesn't
	// erase a known-good value; permissions are stored as reported (nil clears
	// them: built-in mode has no permission state). A heartbeat is proof of
	// life: an agent marked offline is back. Adoption itself is owned by the
	// operator, so only the offline<->adopted axis flips here.
	// A refused address counts as not reported: the stored one stays.
	req.PublicIP, req.PublicIP6 = s.reportedAddresses(id, true, req.PublicIP, req.PublicIP6)
	update := db.HeartbeatUpdate{
		PublicIP: req.PublicIP, PublicIP6: req.PublicIP6,
		CaddyRunning: caddyRunning, LastError: req.LastError, ProxyMode: req.ProxyMode,
		Capabilities: req.ProxyCapabilities, Permissions: req.ProxyPermissions,
		RecoveryCapability: req.RecoveryCapability, Version: req.Version, SelfUpdate: req.SelfUpdate,
		CertDir: reportedCertDir(req.CertDir), Instance: reportedInstance(req.Instance),
	}
	if req.CertDir != "" && update.CertDir == "" && prev.CertDir != "" {
		log.Printf("agent %s reported an implausible cert dir; showing the default again", id)
	}
	if req.Instance != "" && update.Instance == "" && prev.Instance != "" {
		log.Printf("agent %s reported an invalid instance name; dropping it", id)
	}
	update.ClearPublicIP, update.ClearPublicIP6 = s.ipGone.observe(id, req.IPState)
	if req.ProxyDetection != nil && detectionTooLarge(req.ProxyDetection) {
		log.Printf("agent %s reported a detection with too many entries; ignoring it", id)
	} else {
		if dropped := scrubDetectionPaths(req.ProxyDetection); len(dropped) > 0 {
			log.Printf("agent %s reported implausible detection paths; dropped %s", id, strings.Join(dropped, ", "))
		}
		update.Detection = req.ProxyDetection
	}
	agent, err := s.db.ApplyHeartbeat(prev, update)
	if errors.Is(err, db.ErrInvalidRecoveryCapability) {
		writeError(w, http.StatusBadRequest, "invalid recovery capability")
		return
	}
	if err != nil {
		log.Printf("heartbeat: agent %s: %v", id, err)
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if prev.Status == models.AgentStatusOffline {
		s.audit(r, "agent", id, "status_change", "agent came back online (heartbeat)")
	}
	s.noteReachPeer(id, r)
	s.noteOfflineStart(r, id, req.OfflineStart, time.Now())
	if agent.PublicIP != prev.PublicIP || agent.PublicIP6 != prev.PublicIP6 {
		s.triggerAgentDNS(id)
		// An external check was about the old address.
		if err := s.db.DeleteExternalReachability(id); err != nil {
			log.Printf("heartbeat: agent %s: %v", id, err)
		}
		// A few seconds' delay: the beat that carries the new address is
		// followed by the agent's stream (re)connect.
		s.requestReachCheck(id, 5*time.Second)
	}

	// Audit the built-in proxy stopping and starting. An agent that runs an
	// existing proxy has its built-in one off on purpose (and reports that
	// when it switches over), so there the flag is not a health state.
	proxyMode := req.ProxyMode
	if proxyMode == "" {
		proxyMode = prev.ProxyMode
	}
	if req.CaddyRunning != nil && prev.CaddyRunning != caddyRunning && proxyMode != "existing" {
		s.audit(r, "agent", id, "caddy_state", fmt.Sprintf("caddy_running=%t", caddyRunning))
	}
	// NOTE: a recurring agent health error (e.g. an existing-mode reload-permission
	// denial re-probed every beat) is live telemetry, not an audit event — it is
	// surfaced as current state via the agent's last_error + proxy_permissions, and
	// auditing it on every beat just spams the timeline. So we deliberately do NOT
	// audit agent_error here; the audit log records actions and real transitions
	// (adopt/reject/update/delete, online/offline, caddy_state, proxy_mode switch).
	// Audit a live proxy-mode change (e.g. a §19 hot-switch to existing nginx) so
	// operators see the backend flip in the timeline. Only when the agent actually
	// reported a mode and it differs from what we had.
	if req.ProxyMode != "" && prev.ProxyMode != req.ProxyMode {
		s.audit(r, "agent", id, "proxy_mode", fmt.Sprintf("proxy_mode=%s", req.ProxyMode))
	}

	// An unfinished upgrade is complete once the agent runs the target version.
	s.upgrades.observeVersion(id, req.Version, func(action, details string) {
		s.audit(r, "agent", id, action, details)
	})

	// Drift detection (§11): compare each reported on-disk checksum against the
	// accepted state. A divergence flags the artifact for review (never
	// overwriting the stored/accepted content); a match clears any prior drift.
	s.reconcileArtifactChecksums(r, id, req.ArtifactChecksums)

	// Backend checks and the proxy's restart state are kept in memory: they
	// describe the last minute and mean nothing after a restart.
	s.live.record(id, time.Now(), req.BackendProbes, req.ProxyRetry, req.Features)
	// Only an agent that announces the instance report and sent a valid name
	// tells the default instance apart from "not reported": the dashboard
	// hands the default agent's group only to the former.
	s.live.noteInstance(id, slices.Contains(req.Features, models.AgentFeatureInstance) && instance.Validate(req.Instance) == nil)
	if t, ok := s.pusher.(routeSyncTracker); ok {
		t.NoteAgentSync(id, models.AgentSyncReport{
			Features: req.Features, AppliedRevision: req.AppliedRevision,
			Resync: req.Resync, ResyncReason: truncateRunes(req.ResyncReason, 512),
		})
	}

	// The backends this agent should check from its host, and what its
	// checks of them say about outages.
	pairs, err := s.backendPairs(id)
	if err != nil {
		log.Printf("heartbeat: backend checks for agent %s: %v", id, err)
	} else {
		if prev.Status == models.AgentStatusOffline {
			s.backends.forget(id)
		}
		s.watchBackends(r, agent, pairs, req.BackendProbes)
	}
	s.noteTunnelReport(r, agent, req.Features, req.Tunnel)

	resp := map[string]interface{}{
		"status":                     agent.Status,
		"last_seen":                  agent.LastSeen,
		"safe_auto_repair_effective": agent.SafeAutoRepairEffective,
		// An agent that predates backend checks ignores the field.
		"probe_targets": probeTargets(pairs),
		// Stream events this orchestrator sends; an older agent ignores it.
		"features": models.OrchestratorFeatures(),
	}
	if secs := s.ddnsAddressCheck(r, agent, req.Features); secs > 0 {
		// An older agent ignores it.
		resp["ip_refresh_seconds"] = secs
	}
	if s.checkStreamReport(id, req.Stream) {
		// Only sent when set; an older agent ignores it anyway.
		resp["stream_reconnect"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// pendingHeartbeat takes the heartbeat of an agent nobody approved yet. Anyone
// can register one, so it keeps only the addresses and the version (an agent
// whose lookup outlasts the registration reports them this way) and writes
// nothing to the activity log, which also feeds the notifications.
func (s *Server) pendingHeartbeat(w http.ResponseWriter, prev *models.Agent, ip4, ip6, version string) {
	ip4, ip6 = s.reportedAddresses(prev.ID, false, ip4, ip6)
	agent, err := s.db.ApplyHeartbeat(prev, db.HeartbeatUpdate{
		PublicIP: ip4, PublicIP6: ip6, Version: version,
		CaddyRunning: prev.CaddyRunning, LastError: prev.LastError, Permissions: prev.ProxyPermissions,
		CertDir: prev.CertDir, Instance: prev.Instance,
	})
	if err != nil {
		log.Printf("heartbeat: agent %s: %v", prev.ID, err)
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                     agent.Status,
		"last_seen":                  agent.LastSeen,
		"safe_auto_repair_effective": agent.SafeAutoRepairEffective,
		"features":                   models.OrchestratorFeatures(),
	})
}

// PUT /api/v1/agents/{id}/safe-auto-repair
func (s *Server) handleSetSafeAutoRepair(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	var req safeAutoRepairRequest
	if err := readRecoveryJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var override *bool
	switch req.Mode {
	case "inherit":
	case "enabled":
		enabled := true
		override = &enabled
	case "disabled":
		enabled := false
		override = &enabled
	default:
		writeError(w, http.StatusBadRequest, "mode must be inherit, enabled, or disabled")
		return
	}
	if err := s.db.SetAgentSafeAutoRepairOverride(id, override); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load effective recovery policy")
		return
	}
	s.publishRecoveryPolicy(id, agent.SafeAutoRepairEffective)
	s.audit(r, "agent", id, "safe_auto_repair", "mode="+req.Mode)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"mode": req.Mode, "safe_auto_repair_effective": agent.SafeAutoRepairEffective,
	})
}

// reconcileArtifactChecksums compares the agent's heartbeat-reported on-disk
// checksums against the accepted state in the central store and flags/clears
// drift accordingly (§11, invariant #3). It never overwrites stored content; the
// accepted state is preserved for the operator's review (accept/reject). Only a
// genuine drift transition is audited (source + actor), not every heartbeat
// (invariant #5). Best-effort and resilient: an unknown artifact ID (e.g. a
// manual/adopted artifact the orchestrator hasn't created yet) is skipped, not
// fatal to the heartbeat.
func (s *Server) reconcileArtifactChecksums(r *http.Request, agentID string, checksums []proxymodel.ArtifactChecksum) {
	if len(checksums) == 0 {
		return
	}
	// One read for all artifacts; only a report that would change the stored
	// state goes through the per-artifact transaction.
	states, err := s.db.ArtifactDriftStates(agentID)
	if err != nil {
		log.Printf("heartbeat: drift check for agent %s: %v", agentID, err)
		return
	}
	for _, c := range checksums {
		if c.ArtifactID == "" {
			continue
		}
		st, known := states[c.ArtifactID]
		if !known {
			// Expected before the artifact's first apply-ACK lands.
			log.Printf("heartbeat: drift check for artifact %s on agent %s: config artifact not found: %s", c.ArtifactID, agentID, c.ArtifactID)
			continue
		}
		if !st.NeedsReconcile(c.Checksum, c.Content) {
			continue
		}
		drifted, changed, err := s.db.ReconcileArtifactChecksum(c.ArtifactID, agentID, c.Checksum, c.Content)
		if err != nil {
			// Unknown/absent artifact is expected before its first apply-ACK lands;
			// log at low volume and move on.
			log.Printf("heartbeat: drift check for artifact %s on agent %s: %v", c.ArtifactID, agentID, err)
			continue
		}
		if !changed {
			continue
		}
		// The next cycle pushes the agent: with auto-reconcile on, that
		// overwrites the change; otherwise the push keeps the file and holds
		// the route back until the operator decides.
		if t, ok := s.pusher.(routeSyncTracker); ok {
			t.MarkAgentDirty(agentID)
		}
		if drifted {
			s.auditAs(r, models.AuditSourceAgent, "config_artifact", c.ArtifactID, "drifted",
				fmt.Sprintf("on-disk content diverged from accepted state (agent %s)", agentID))
		} else {
			s.auditAs(r, models.AuditSourceAgent, "config_artifact", c.ArtifactID, "drift_resolved",
				fmt.Sprintf("on-disk content back in agreement (agent %s)", agentID))
		}
	}
}

// truncateRunes cuts s to at most n runes.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
