package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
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
	features             []string
	onSuccess            func()
	kick                 chan struct{}
	client               *http.Client
	// lastSent is the address pair of the last logged successful heartbeat;
	// "" after a failure. Only the heartbeat goroutine touches it.
	lastSent string
	cancel   context.CancelFunc
	wg       sync.WaitGroup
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

// SetFeatures sets the models.AgentFeature* announced on every beat.
func (h *Heartbeat) SetFeatures(features ...string) {
	h.features = features
}

// SetOnSuccess registers a callback run after every heartbeat the orchestrator
// accepted: proof that this process reaches its orchestrator.
func (h *Heartbeat) SetOnSuccess(fn func()) {
	h.onSuccess = fn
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

// Stop cancels the heartbeat loop and waits for it to finish.
// Kick sends a heartbeat now instead of at the next tick.
func (h *Heartbeat) Kick() {
	select {
	case h.kick <- struct{}{}:
	default:
	}
}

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
	// reporting matter even when we can't refresh the public IP. Send a blank IP
	// (the orchestrator keeps the last known value) and carry on.
	ip, err := DetectPublicIP(ctx)
	if err != nil {
		log.Printf("Heartbeat: failed to detect public IP: %v", err)
		ip = ""
	}

	// IPv6 is best-effort: most hosts have no routable IPv6, and a failure here
	// must never affect the IPv4 heartbeat. A blank ip6 leaves the orchestrator's
	// stored value (and any AAAA record) untouched.
	ip6, err6 := DetectPublicIP6(ctx)
	if err6 != nil {
		ip6 = ""
	}

	var mode string
	if h.modeFn != nil {
		mode = h.modeFn()
	}

	var detection *models.ProxyDetection
	if h.detectionFn != nil {
		detection = h.detectionFn()
	}

	var capabilities *models.ProxyCapabilities
	if h.capabilitiesFn != nil {
		capabilities = h.capabilitiesFn()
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
	}
	if h.probesFn != nil {
		if probes := h.probesFn(); probes != nil {
			payload.BackendProbes = &probes
		}
	}
	if h.proxyRetryFn != nil {
		payload.ProxyRetry = h.proxyRetryFn()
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
	if h.onSuccess != nil {
		h.onSuccess()
	}
	if h.recoveryPolicyFn != nil || h.probeTargetsFn != nil {
		var response struct {
			SafeAutoRepairEffective *bool `json:"safe_auto_repair_effective"`
			// ProbeTargets is absent from an orchestrator that does not ask
			// for backend checks, and a (possibly empty) list otherwise.
			ProbeTargets *[]models.ProbeTarget `json:"probe_targets"`
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		if readErr == nil && len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &response) == nil {
			if h.recoveryPolicyFn != nil && response.SafeAutoRepairEffective != nil {
				h.recoveryPolicyFn(*response.SafeAutoRepairEffective)
			}
			if h.probeTargetsFn != nil && response.ProbeTargets != nil {
				h.probeTargetsFn(*response.ProbeTargets)
			}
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
func DetectPublicIP(ctx context.Context) (string, error) {
	return detectPublicIPFromServices(ctx, defaultServices, wantIPv4)
}

// DetectPublicIP6 tries IPv6-only services to determine the agent's public
// IPv6. It returns an error (not a v4 fallback) when the host has no routable
// IPv6, so the caller simply omits the AAAA update.
func DetectPublicIP6(ctx context.Context) (string, error) {
	return detectPublicIPFromServices(ctx, defaultServices6, wantIPv6)
}

type ipFamily int

const (
	wantIPv4 ipFamily = iota
	wantIPv6
)

// detectPublicIPFromServices queries the given services in order and returns the
// first response that parses as an IP of the requested family. Validating the
// family guards against a detection service returning garbage, an error page, or
// the wrong family (e.g. a v4 address from a dual-stack endpoint) — which would
// otherwise be published verbatim as a DNS record.
func detectPublicIPFromServices(ctx context.Context, services []string, family ipFamily) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}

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
