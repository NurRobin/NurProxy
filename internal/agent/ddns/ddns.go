package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxyenv"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// Heartbeat periodically sends heartbeats with the agent's public IP to the
// orchestrator.
type Heartbeat struct {
	orchestratorURL      string
	agentID              string
	token                string
	version              string
	interval             time.Duration
	healthFn             func() (caddyRunning bool, lastError string)
	modeFn               func() string
	detectionFn          func() *models.ProxyDetection
	capabilitiesFn       func() *models.ProxyCapabilities
	permissionsFn        func() *models.ProxyPermissions
	checksumsFn          func() []proxymodel.ArtifactChecksum
	recoveryCapabilityFn func() *recoverymodel.Capability
	recoveryPolicyFn     func(bool)
	versionFn            func() string
	selfUpdateFn         func() *models.SelfUpdateStatus
	probesFn             func() []models.BackendProbe
	probeTargetsFn       func([]models.ProbeTarget)
	proxyRetryFn         func() *models.ProxyRetry
	syncStateFn          func() SyncReport
	streamFn             func() models.AgentStreamReport
	streamStaleFn        func(id string)
	features             []string
	onSuccess            []func()
	offlineStartFn       func() *models.OfflineStart
	offlineDeliveredFn   func(*models.OfflineStart)
	tunnelFn             func() *models.TunnelReport
	certDirFn            func() string
	instance             string
	kick                 chan struct{}
	client               *http.Client
	// lastSent is the address pair of the last logged successful heartbeat;
	// "" after a failure. Only the heartbeat goroutine touches it.
	lastSent string
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	// now, lookupIP4 and lookupIP6 are replaced in tests.
	now       func() time.Time
	lookupIP4 func(context.Context) (string, error)
	lookupIP6 func(context.Context) (string, error)
	// The public addresses are looked up at most every ipRefresh; a host
	// without IPv6 is asked again after ip6FailedRetry. Only the beat loop
	// touches these.
	ip4, ip6     string
	ip4At, ip6At time.Time
	// ip4State and ip6State are the models.IPState* outcome of the last
	// lookup of each family, reported as ip_state.
	ip4State, ip6State string
	// ip6Nones counts the IPv6 lookups in a row that found no address.
	ip6Nones int
	// forgetIPs makes the next beat look the addresses up again (Refresh).
	forgetIPs atomic.Bool
	// ipRefreshEvery replaces ipRefresh while the orchestrator asks for a
	// shorter lookup interval (ip_refresh_seconds); 0 uses ipRefresh. Only
	// the beat loop touches it.
	ipRefreshEvery time.Duration
	// detectionSent and capabilitiesSent leave an unchanged report out of
	// the beat; the orchestrator keeps its stored copy.
	detectionSent    reportDedup
	capabilitiesSent reportDedup

	orchFeaturesMu sync.RWMutex
	orchFeatures   []string
}

const (
	// ipRefresh is how long a looked-up public address is reused. A DDNS
	// change reaches DNS within this time, like common DDNS clients.
	ipRefresh = 5 * time.Minute
	// ip6FailedRetry is how long a failed IPv6 lookup is remembered. Hosts
	// without IPv6 would otherwise wait for three lookups on every beat.
	ip6FailedRetry = 30 * time.Minute
	// ip6NoneLookups is how many lookups in a row, one per beat, must find no
	// IPv6 before ip6FailedRetry applies. A host that just started may get its
	// address a moment later, and the orchestrator forgets the stored one
	// after three "none" in a row.
	ip6NoneLookups = 3
	// reportRefresh is the longest an unchanged detection or capability
	// report is left out of the beat.
	reportRefresh = 10 * time.Minute
	// minIPRefresh is the shortest lookup interval the orchestrator may ask
	// for, so a bad answer cannot make the agent hammer the lookup services.
	minIPRefresh = 30 * time.Second
)

// ipRefreshInterval returns the lookup interval the orchestrator asked for in
// seconds, bounded to [minIPRefresh, ipRefresh]; 0 (not asked, or an
// orchestrator that predates the field) means ipRefresh.
func ipRefreshInterval(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return min(max(time.Duration(seconds)*time.Second, minIPRefresh), ipRefresh)
}

// reportDedup remembers the last report the orchestrator accepted.
type reportDedup struct {
	sent bool
	hash uint64
	at   time.Time
}

// pending returns the report's hash and whether it has to be sent: it changed
// since the last accepted one, or that one is older than reportRefresh.
func (d *reportDedup) pending(v any, now time.Time) (uint64, bool) {
	data, err := json.Marshal(v)
	if err != nil {
		return 0, true
	}
	f := fnv.New64a()
	_, _ = f.Write(data)
	sum := f.Sum64()
	return sum, !d.sent || d.hash != sum || now.Sub(d.at) >= reportRefresh
}

// accepted records a report the orchestrator took.
func (d *reportDedup) accepted(sum uint64, now time.Time) {
	d.sent, d.hash, d.at = true, sum, now
}

// heartbeatPayload is the JSON body sent to the orchestrator.
type heartbeatPayload struct {
	AgentID  string `json:"agent_id"`
	PublicIP string `json:"public_ip"`
	// PublicIP6 is the agent's detected public IPv6 address, used by the
	// orchestrator to publish an AAAA record for the anchor FQDN. Omitted when the
	// host has no routable IPv6 (the orchestrator then keeps the last known value).
	PublicIP6    string `json:"public_ip6,omitempty"`
	Version      string `json:"version"`
	CaddyRunning bool   `json:"caddy_running"`
	LastError    string `json:"last_error"`
	// ProxyMode re-reports the agent's CURRENT live reverse-proxy mode ("built-in"
	// | "existing") on every beat (§19) so the orchestrator/dashboard reflect a
	// hot-switch. Omitted when unknown (the orchestrator keeps the stored value).
	ProxyMode string `json:"proxy_mode,omitempty"`
	// ProxyDetection re-reports the read-only Phase-0 detection on every beat
	// (§13.0/§2.1/§9) so the orchestrator's stored copy stays fresh as the host
	// changes (e.g. an Existing proxy stops releasing :443). Omitted when unknown.
	ProxyDetection *models.ProxyDetection `json:"proxy_detection,omitempty"`
	// ProxyCapabilities re-reports the backend capability matrix (§8) on every beat
	// so the orchestrator's stored copy tracks module changes (e.g. caddy-ratelimit
	// installed/removed). Omitted when unknown.
	ProxyCapabilities *models.ProxyCapabilities `json:"proxy_capabilities,omitempty"`
	// ProxyPermissions re-reports the §12 permission self-test (config writable?
	// service reloadable?) + targeted remediation each beat (existing mode), so the
	// dashboard shows exactly what's missing and clears it once granted. Omitted in
	// built-in mode (no file/reload privilege to probe).
	ProxyPermissions *models.ProxyPermissions `json:"proxy_permissions,omitempty"`
	// ArtifactChecksums reports each managed artifact's current on-disk/live
	// checksum (§11) so the orchestrator can detect drift against the accepted
	// state. Omitted when the agent manages nothing.
	ArtifactChecksums  []proxymodel.ArtifactChecksum `json:"artifact_checksums,omitempty"`
	RecoveryCapability *recoverymodel.Capability     `json:"recovery_capability,omitempty"`
	// SelfUpdate is the agent's verdict on whether it can replace its own
	// binary on this host (and why not).
	SelfUpdate *models.SelfUpdateStatus `json:"self_update,omitempty"`
	// BackendProbes is the latest result per backend the orchestrator asked
	// this agent to check. A pointer so that "asked, nothing to check" (an
	// empty list) is sent while "not asked yet" is left out.
	BackendProbes *[]models.BackendProbe `json:"backend_probes,omitempty"`
	// ProxyRetry is set while the built-in proxy is down and being restarted.
	ProxyRetry *models.ProxyRetry `json:"proxy_retry,omitempty"`
	// Features lists the models.AgentFeature* this agent supports.
	Features []string `json:"features,omitempty"`
	// AppliedRevision is the revision of the desired state last applied
	// cleanly; Resync asks for a full push because the agent saw local
	// divergence, ResyncReason says which (models.AgentFeatureDesiredRevision).
	AppliedRevision string `json:"applied_revision,omitempty"`
	Resync          bool   `json:"resync,omitempty"`
	ResyncReason    string `json:"resync_reason,omitempty"`
	// Stream is the agent's view of its event stream, so the orchestrator
	// can close a stream nobody reads and tell the agent about one it does
	// not hold.
	Stream *models.AgentStreamReport `json:"stream,omitempty"`
	// IPState says per family whether the last address lookup found one,
	// found that the host has none, or failed. The orchestrator forgets a
	// stored address only after several "none" in a row.
	IPState *models.PublicIPState `json:"ip_state,omitempty"`
	// OfflineStart reports, until a beat carrying it is accepted, that the
	// agent started from its stored state without reaching the orchestrator.
	OfflineStart *models.OfflineStart `json:"offline_start,omitempty"`
	// Tunnel is what the tunnel connector is doing; absent while the agent
	// has no tunnel assigned.
	Tunnel *models.TunnelReport `json:"tunnel,omitempty"`
	// CertDir is the directory the agent's proxy loads pushed certificates
	// from right now, so the dashboard shows real paths. Instance is the
	// agent's instance name, omitted for the default instance. Both ride only
	// the heartbeat, never the IntentSet the root helper decodes strictly.
	CertDir  string `json:"cert_dir,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// SyncReport is the agent's desired-state revision report for one beat.
type SyncReport struct {
	AppliedRevision string
	Resync          bool
	ResyncReason    string
}

// New creates a new Heartbeat sender. healthFn supplies the agent's current
// operational state (Caddy running? last error?) on each beat; it may be nil,
// in which case the agent is reported as healthy.
func New(orchestratorURL, agentID, token, version string, interval time.Duration, healthFn func() (bool, string)) *Heartbeat {
	return &Heartbeat{
		orchestratorURL: strings.TrimRight(orchestratorURL, "/"),
		agentID:         agentID,
		token:           token,
		version:         version,
		interval:        interval,
		healthFn:        healthFn,
		kick:            make(chan struct{}, 1),
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
		now:       time.Now,
		lookupIP4: DetectPublicIP,
		lookupIP6: DetectPublicIP6,
	}
}

// OrchestratorSupports reports whether the orchestrator announced feature in
// its last heartbeat answer. It is false until the first answer arrives and
// for an orchestrator that predates feature announcements.
func (h *Heartbeat) OrchestratorSupports(feature string) bool {
	h.orchFeaturesMu.RLock()
	defer h.orchFeaturesMu.RUnlock()
	return slices.Contains(h.orchFeatures, feature)
}

// publicIPs returns the agent's public IPv4 and IPv6, looked up again only
// when the cached value is older than ipRefresh. Without IPv6 it is looked up
// on each of the first ip6NoneLookups beats, then every ip6FailedRetry or as
// soon as an interface has an address. A failed IPv4 lookup returns "" and is retried on the next
// beat; the orchestrator keeps the last known address for a blank one.
func (h *Heartbeat) publicIPs(ctx context.Context) (string, string) {
	if h.forgetIPs.Swap(false) {
		h.ip4At, h.ip6At = time.Time{}, time.Time{}
	}
	now := h.now()
	refresh := ipRefresh
	if h.ipRefreshEvery > 0 {
		refresh = h.ipRefreshEvery
	}
	if h.ip4 == "" || now.Sub(h.ip4At) >= refresh {
		ip, err := h.lookupIP4(ctx)
		if err != nil {
			log.Printf("Heartbeat: failed to detect public IP: %v", err)
			ip = ""
		}
		h.ip4, h.ip4At, h.ip4State = ip, now, lookupState(err)
	}
	retry := refresh
	if h.ip6 == "" {
		retry = ip6FailedRetry
		if h.ip6State == models.IPStateNone && (h.ip6Nones < ip6NoneLookups || hostHasAddress(wantIPv6)) {
			retry = 0
		}
	}
	if h.ip6At.IsZero() || now.Sub(h.ip6At) >= retry {
		ip6, err := h.lookupIP6(ctx)
		if err != nil {
			ip6 = ""
		}
		h.ip6, h.ip6At, h.ip6State = ip6, now, lookupState(err)
		if h.ip6State == models.IPStateNone {
			h.ip6Nones++
		} else {
			h.ip6Nones = 0
		}
	}
	return h.ip4, h.ip6
}

// ipState is the outcome of the last lookups, nil before the first one. A
// "none" is always current: publicIPs looks IPv4 up again on every beat without
// one, and without IPv6 at least at the host's interfaces.
func (h *Heartbeat) ipState() *models.PublicIPState {
	if h.ip4State == "" && h.ip6State == "" {
		return nil
	}
	return &models.PublicIPState{V4: h.ip4State, V6: h.ip6State, Checked: true}
}

// ErrNoAddress is returned by an address lookup when the host has no address
// of the family at all, as opposed to a lookup that failed. The orchestrator
// forgets a stored address only after several of these in a row.
var ErrNoAddress = errors.New("host has no address of this family")

// lookupState maps a lookup result to its models.IPState* value.
func lookupState(err error) string {
	switch {
	case err == nil:
		return models.IPStateOK
	case errors.Is(err, ErrNoAddress):
		return models.IPStateNone
	default:
		return models.IPStateError
	}
}

// SetIPLookup replaces the public IPv4 and IPv6 lookups (the dry-run
// address file). A nil function keeps the default.
func (h *Heartbeat) SetIPLookup(v4, v6 func(context.Context) (string, error)) {
	if v4 != nil {
		h.lookupIP4 = v4
	}
	if v6 != nil {
		h.lookupIP6 = v6
	}
}

// SetModeFn supplies the agent's current live reverse-proxy mode ("built-in" |
// "existing") reported on each beat (§19). It may be nil (no mode sent). The
// function is called per beat so a §19 hot-switch is reflected on the next beat
// without restarting the heartbeat.
func (h *Heartbeat) SetModeFn(fn func() string) {
	h.modeFn = fn
}

// SetDetectionFn supplies the read-only proxy detection re-reported on each beat.
// It may be nil (no detection sent). The function is called per beat so the
// agent can refresh detection over time without restarting the heartbeat.
func (h *Heartbeat) SetDetectionFn(fn func() *models.ProxyDetection) {
	h.detectionFn = fn
}

// SetPermissionsFn supplies the §12 permission self-test re-run on each beat in
// existing mode (config writable? service reloadable? + remediation). It may be
// nil (no permission report). The function is called per beat so a granted
// permission clears on the next beat without restarting the agent.
func (h *Heartbeat) SetPermissionsFn(fn func() *models.ProxyPermissions) {
	h.permissionsFn = fn
}

// SetCapabilitiesFn supplies the backend capability matrix (§8) re-reported on
// each beat. It may be nil (no capabilities sent). The function is called per
// beat so the agent can refresh capabilities over time (e.g. after a module is
// installed) without restarting the heartbeat.
func (h *Heartbeat) SetCapabilitiesFn(fn func() *models.ProxyCapabilities) {
	h.capabilitiesFn = fn
}

// SetArtifactChecksumsFn supplies the managed-artifact checksum snapshot (§11)
// reported on each beat for drift detection. It may be nil (no checksums sent).
// The function is called per beat so the agent reports its current live set
// without restarting the heartbeat.
func (h *Heartbeat) SetArtifactChecksumsFn(fn func() []proxymodel.ArtifactChecksum) {
	h.checksumsFn = fn
}

func (h *Heartbeat) SetRecoveryCapabilityFn(fn func() *recoverymodel.Capability) {
	h.recoveryCapabilityFn = fn
}

func (h *Heartbeat) SetRecoveryPolicyFn(fn func(bool)) {
	h.recoveryPolicyFn = fn
}

// Start begins the heartbeat loop. It blocks until the context is canceled.
// SetVersionFn makes the reported version dynamic. A dry-run agent that
// simulated an upgrade reports the target version through it.
func (h *Heartbeat) SetVersionFn(fn func() string) {
	h.versionFn = fn
}

// SetSelfUpdateFn sets the self-update capability reported each beat.
func (h *Heartbeat) SetSelfUpdateFn(fn func() *models.SelfUpdateStatus) {
	h.selfUpdateFn = fn
}

// SetBackendProbes wires backend reachability checks: results supplies the
// latest results for each beat, targets receives the list of backends the
// orchestrator names in its answer. An orchestrator that predates the feature
// names none, and targets is then never called.
func (h *Heartbeat) SetBackendProbes(results func() []models.BackendProbe, targets func([]models.ProbeTarget)) {
	h.probesFn = results
	h.probeTargetsFn = targets
}

// SetProxyRetryFn supplies the built-in proxy's restart state for each beat
// (nil while the proxy runs).
func (h *Heartbeat) SetProxyRetryFn(fn func() *models.ProxyRetry) {
	h.proxyRetryFn = fn
}

// SetSyncStateFn supplies the desired-state revision report for each beat.
func (h *Heartbeat) SetSyncStateFn(fn func() SyncReport) {
	h.syncStateFn = fn
}

// SetFeatures sets the models.AgentFeature* announced on every beat.
func (h *Heartbeat) SetFeatures(features ...string) {
	h.features = features
}

// SetOnSuccess adds a callback run after every heartbeat the orchestrator
// accepted: proof that this process reaches its orchestrator. Callbacks run
// in the order they were added.
func (h *Heartbeat) SetOnSuccess(fn func()) {
	h.onSuccess = append(h.onSuccess, fn)
}

// SetOfflineStartFn supplies the offline_start report for each beat (nil
// when there is none) and delivered, called with the report once a beat that
// carried it was accepted.
func (h *Heartbeat) SetOfflineStartFn(fn func() *models.OfflineStart, delivered func(*models.OfflineStart)) {
	h.offlineStartFn = fn
	h.offlineDeliveredFn = delivered
}

// SetTunnelFn supplies the tunnel connector report for each beat (nil while
// no tunnel is assigned).
func (h *Heartbeat) SetTunnelFn(fn func() *models.TunnelReport) {
	h.tunnelFn = fn
}

// SetCertDirFn supplies the agent's effective certificate directory for each
// beat; it can change with a proxy mode switch. "" is not sent.
func (h *Heartbeat) SetCertDirFn(fn func() string) {
	h.certDirFn = fn
}

// SetInstance sets the instance name reported on each beat; "" (the default
// instance) is not sent.
func (h *Heartbeat) SetInstance(name string) {
	h.instance = name
}

func (h *Heartbeat) Start(ctx context.Context) {
	ctx, h.cancel = context.WithCancel(ctx)
	h.wg.Add(1)

	go func() {
		defer h.wg.Done()

		// Send initial heartbeat immediately.
		h.sendHeartbeat(ctx)

		ticker := time.NewTicker(h.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.sendHeartbeat(ctx)
			case <-h.kick:
				h.sendHeartbeat(ctx)
			}
		}
	}()
}

// Kick sends a heartbeat now instead of at the next tick.
func (h *Heartbeat) Kick() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

// Refresh sends a heartbeat now with freshly looked-up public addresses. The
// stream calls it after every reconnect: a dropped connection is the most
// likely moment for the address to have changed, and the orchestrator learns
// at once that the agent is back.
func (h *Heartbeat) Refresh() {
	h.forgetIPs.Store(true)
	h.Kick()
}

// SetStreamFn supplies the agent's view of its event stream, reported on
// every beat, and onStale, called with the reported stream ID when the
// orchestrator answers that it does not hold that stream.
func (h *Heartbeat) SetStreamFn(fn func() models.AgentStreamReport, onStale func(id string)) {
	h.streamFn = fn
	h.streamStaleFn = onStale
}

// Stop cancels the heartbeat loop and waits for it to finish.
func (h *Heartbeat) Stop() {
	if h.cancel != nil {
		h.cancel()
	}
	h.wg.Wait()
}

func (h *Heartbeat) sendHeartbeat(ctx context.Context) {
	caddyRunning, lastError := true, ""
	if h.healthFn != nil {
		caddyRunning, lastError = h.healthFn()
	}

	// A failed IP lookup must not skip the heartbeat: liveness and health
	// reporting matter even when we can't refresh the public IP. A blank IP
	// (or ip6) leaves the orchestrator's stored value and DNS record untouched.
	ip, ip6 := h.publicIPs(ctx)
	now := h.now()

	var mode string
	if h.modeFn != nil {
		mode = h.modeFn()
	}

	// Detection and capabilities are left out while unchanged; the
	// orchestrator keeps its stored copy for a missing one.
	var detection *models.ProxyDetection
	var detectionSum uint64
	if h.detectionFn != nil {
		if d := h.detectionFn(); d != nil {
			if sum, send := h.detectionSent.pending(d, now); send {
				detection, detectionSum = d, sum
			}
		}
	}

	var capabilities *models.ProxyCapabilities
	var capabilitiesSum uint64
	if h.capabilitiesFn != nil {
		if c := h.capabilitiesFn(); c != nil {
			if sum, send := h.capabilitiesSent.pending(c, now); send {
				capabilities, capabilitiesSum = c, sum
			}
		}
	}

	var permissions *models.ProxyPermissions
	if h.permissionsFn != nil {
		permissions = h.permissionsFn()
	}

	var checksums []proxymodel.ArtifactChecksum
	if h.checksumsFn != nil {
		checksums = h.checksumsFn()
	}
	var recoveryCapability *recoverymodel.Capability
	if h.recoveryCapabilityFn != nil {
		recoveryCapability = h.recoveryCapabilityFn()
		if recoveryCapability != nil && recoveryCapability.Validate() != nil {
			recoveryCapability = nil
		}
	}

	version := h.version
	if h.versionFn != nil {
		version = h.versionFn()
	}
	var selfUpdate *models.SelfUpdateStatus
	if h.selfUpdateFn != nil {
		selfUpdate = h.selfUpdateFn()
	}

	payload := heartbeatPayload{
		AgentID:            h.agentID,
		PublicIP:           ip,
		PublicIP6:          ip6,
		Version:            version,
		SelfUpdate:         selfUpdate,
		CaddyRunning:       caddyRunning,
		LastError:          lastError,
		ProxyMode:          mode,
		ProxyDetection:     detection,
		ProxyCapabilities:  capabilities,
		ProxyPermissions:   permissions,
		ArtifactChecksums:  checksums,
		RecoveryCapability: recoveryCapability,
		Features:           h.features,
		IPState:            h.ipState(),
		Instance:           h.instance,
	}
	if h.certDirFn != nil {
		payload.CertDir = h.certDirFn()
	}
	if h.probesFn != nil {
		if probes := h.probesFn(); probes != nil {
			payload.BackendProbes = &probes
		}
	}
	if h.proxyRetryFn != nil {
		payload.ProxyRetry = h.proxyRetryFn()
	}
	if h.syncStateFn != nil {
		st := h.syncStateFn()
		payload.AppliedRevision, payload.Resync, payload.ResyncReason = st.AppliedRevision, st.Resync, st.ResyncReason
	}
	if h.streamFn != nil {
		st := h.streamFn()
		payload.Stream = &st
	}
	if h.offlineStartFn != nil {
		payload.OfflineStart = h.offlineStartFn()
	}
	if h.tunnelFn != nil {
		payload.Tunnel = h.tunnelFn()
	}

	data, err := json.Marshal(payload)
	if err != nil {
		log.Printf("Heartbeat: failed to marshal payload: %v", err)
		return
	}

	url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat", h.orchestratorURL, h.agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		log.Printf("Heartbeat: failed to create request: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+h.token)

	resp, err := h.client.Do(req)
	if err != nil {
		log.Printf("Heartbeat: failed to send: %v", err)
		h.lastSent = ""
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		log.Printf("Heartbeat: orchestrator returned status %d", resp.StatusCode)
		h.lastSent = ""
		return
	}
	if detection != nil {
		h.detectionSent.accepted(detectionSum, now)
	}
	if capabilities != nil {
		h.capabilitiesSent.accepted(capabilitiesSum, now)
	}
	for _, fn := range h.onSuccess {
		fn()
	}
	if payload.OfflineStart != nil && h.offlineDeliveredFn != nil {
		h.offlineDeliveredFn(payload.OfflineStart)
	}
	var response struct {
		SafeAutoRepairEffective *bool `json:"safe_auto_repair_effective"`
		// ProbeTargets is absent from an orchestrator that does not ask
		// for backend checks, and a (possibly empty) list otherwise.
		ProbeTargets *[]models.ProbeTarget `json:"probe_targets"`
		// Features is absent from an orchestrator that predates it.
		Features []string `json:"features"`
		// StreamReconnect: the orchestrator does not hold the stream this
		// beat reported. Absent from an orchestrator that predates it.
		StreamReconnect bool `json:"stream_reconnect"`
		// IPRefreshSeconds is the lookup interval the orchestrator asks a
		// DDNS agent for when it cannot see the agent's public address.
		// Absent otherwise and from an orchestrator that predates it.
		IPRefreshSeconds int `json:"ip_refresh_seconds"`
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if readErr == nil && len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &response) == nil {
		if h.recoveryPolicyFn != nil && response.SafeAutoRepairEffective != nil {
			h.recoveryPolicyFn(*response.SafeAutoRepairEffective)
		}
		if h.probeTargetsFn != nil && response.ProbeTargets != nil {
			h.probeTargetsFn(*response.ProbeTargets)
		}
		h.orchFeaturesMu.Lock()
		h.orchFeatures = response.Features
		h.orchFeaturesMu.Unlock()
		if every := ipRefreshInterval(response.IPRefreshSeconds); every != h.ipRefreshEvery {
			h.ipRefreshEvery = every
			if every > 0 {
				log.Printf("Heartbeat: orchestrator asks for a public address check every %s", every)
			} else {
				log.Printf("Heartbeat: public address checked every %s again", ipRefresh)
			}
		}
		if response.StreamReconnect && h.streamStaleFn != nil && payload.Stream != nil && payload.Stream.Connected {
			log.Printf("Heartbeat: orchestrator does not hold this agent's stream; reconnecting")
			h.streamStaleFn(payload.Stream.ID)
		}
	}

	if !h.noteSent(ip, ip6) {
		return
	}
	if ip6 != "" {
		log.Printf("Heartbeat sent (IPv4: %s, IPv6: %s)", ip, ip6)
	} else {
		log.Printf("Heartbeat sent (IP: %s)", ip)
	}
}

// noteSent records a successful heartbeat and reports whether it is worth a
// log line: the first one, the first after a failure, or a changed address.
func (h *Heartbeat) noteSent(ip, ip6 string) bool {
	key := "sent|" + ip + "|" + ip6
	if key == h.lastSent {
		return false
	}
	h.lastSent = key
	return true
}

// defaultServices is the list of public IPv4 detection services. The v4-only
// hostnames force an A lookup so a dual-stack agent reports its IPv4 here (and
// its IPv6 via defaultServices6) rather than whichever the resolver happened to
// pick.
var defaultServices = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// defaultServices6 is the list of IPv6-only public IP detection services. They
// resolve over AAAA only, so a request succeeds exactly when the host has
// working outbound IPv6 — which is the precondition for publishing an AAAA
// record at all.
var defaultServices6 = []string{
	"https://api6.ipify.org",
	"https://v6.ident.me",
	"https://ipv6.icanhazip.com",
}

// DetectPublicIP tries multiple services to determine the agent's public IPv4.
// When all fail and the host has no IPv4 address at all, the error wraps
// ErrNoAddress.
func DetectPublicIP(ctx context.Context) (string, error) {
	ip, err := detectPublicIPFromServices(ctx, defaultServices, wantIPv4)
	if err != nil && !hostHasAddress(wantIPv4) {
		return "", fmt.Errorf("%w: %v", ErrNoAddress, err)
	}
	return ip, err
}

// DetectPublicIP6 tries IPv6-only services to determine the agent's public
// IPv6. It returns an error (not a v4 fallback) when the host has no routable
// IPv6, so the caller simply omits the AAAA update; the error wraps
// ErrNoAddress when no interface has a global IPv6 address.
func DetectPublicIP6(ctx context.Context) (string, error) {
	ip, err := detectPublicIPFromServices(ctx, defaultServices6, wantIPv6)
	if err != nil && !hostHasAddress(wantIPv6) {
		return "", fmt.Errorf("%w: %v", ErrNoAddress, err)
	}
	return ip, err
}

// hostHasAddress reports whether any interface of the host has an address of
// the family that could reach the internet: for IPv4 any non-loopback,
// non-link-local address (NAT may hide it), for IPv6 a global unicast address
// outside fc00::/7. A host whose interfaces cannot be read counts as having
// one, so a lookup failure there is never taken for a missing address.
var hostHasAddress = func(family ipFamily) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		if addrCounts(prefix.Addr(), family) {
			return true
		}
	}
	return false
}

// addrCounts reports whether addr is an address of family that hostHasAddress
// counts.
func addrCounts(addr netip.Addr, family ipFamily) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return false
	}
	if family == wantIPv6 {
		return addr.Is6() && !addr.IsPrivate()
	}
	return addr.Is4()
}

type ipFamily int

const (
	wantIPv4 ipFamily = iota
	wantIPv6
)

// ipDetectClient queries the public IP services. It never uses a proxy: through
// the --proxy set in the service environment the services would see, and the
// orchestrator would publish, the proxy's egress address instead of the
// agent's. Without a direct path detection fails and the last known IP stays.
var ipDetectClient = proxyenv.DirectClient(5 * time.Second)

// detectPublicIPFromServices queries the given services in order and returns the
// first response that parses as an IP of the requested family. Validating the
// family guards against a detection service returning garbage, an error page, or
// the wrong family (e.g. a v4 address from a dual-stack endpoint) — which would
// otherwise be published verbatim as a DNS record.
func detectPublicIPFromServices(ctx context.Context, services []string, family ipFamily) (string, error) {
	client := ipDetectClient

	for _, svc := range services {
		if ip := queryIPService(ctx, client, svc, family); ip != "" {
			return ip, nil
		}
	}

	return "", fmt.Errorf("all IP detection services failed")
}

// queryIPService fetches one detection service and returns the response if it
// parses as an IP of the requested family, or "" on any failure.
func queryIPService(ctx context.Context, client *http.Client, svc string, family ipFamily) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var buf [64]byte
	n, _ := resp.Body.Read(buf[:])
	candidate := strings.TrimSpace(string(buf[:n]))
	if !isValidIPForFamily(candidate, family) {
		return ""
	}
	return candidate
}

// isValidIPForFamily reports whether s is a valid IP of the requested family.
func isValidIPForFamily(s string, family ipFamily) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	switch family {
	case wantIPv6:
		return addr.Is6() && !addr.Is4In6()
	default:
		return addr.Is4()
	}
}
