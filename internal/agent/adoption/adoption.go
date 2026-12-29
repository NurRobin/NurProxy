package adoption

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/ddns"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxyenv"
	"github.com/google/uuid"
)

// Manager handles agent registration and adoption with the orchestrator.
type Manager struct {
	orchestratorURL string
	fqdn            string
	token           string
	agentID         string
	dataDir         string
	apiPort         int
	version         string
	detection       *models.ProxyDetection
	capabilities    *models.ProxyCapabilities
	client          *http.Client
	// pollClient carries the status long-poll; its timeout leaves room for the
	// orchestrator's longest wait (statusWait) plus the round trip.
	pollClient *http.Client
	// detectIP / detectIP6 resolve the host's public addresses for the
	// registration request. Injectable (WithIPDetectors) so Register is
	// unit-testable without real network lookups (#76); they default to the
	// live detectors.
	detectIP  func(context.Context) (string, error)
	detectIP6 func(context.Context) (string, error)
	// pollInterval overrides the adoption poll interval (tests); 0 means 5 s.
	pollInterval time.Duration
	// ipBudget is how long Register waits for the public addresses before it
	// registers without them (0 means defaultIPBudget). Addresses found later
	// are reported by one heartbeat (reportLateIPs).
	ipBudget time.Duration
	// lateIPs is closed when the late address report of the last Register is
	// done; nil when there was none (tests wait on it).
	lateIPs chan struct{}
	// adopted is set once WaitForAdoption saw the agent adopted; the late
	// address report is then left to the regular heartbeat.
	adopted atomic.Bool
	// onPending is called each time the orchestrator answers that the agent
	// is pending (WaitForAdoption). Nil ignores it.
	onPending func()

	// lastRegister is when Register last ran (successful or not), and
	// registerRetry the wait before WaitForAdoption may register again after
	// the orchestrator answered that it does not know this agent. The wait
	// starts at registerRetryMin and doubles up to registerRetryMax, which keeps
	// a retrying agent well inside the orchestrator's registration rate limit
	// (10 per 15 minutes and IP).
	lastRegister     time.Time
	registerRetry    time.Duration
	registerRetryMin time.Duration
	registerRetryMax time.Duration
	now              func() time.Time
}

const (
	defaultRegisterRetryMin = 30 * time.Second
	defaultRegisterRetryMax = 5 * time.Minute

	// defaultIPBudget is how long the first registration waits for the public
	// address lookups, which can take up to 15 s each on a host without that
	// address family.
	defaultIPBudget = 300 * time.Millisecond
	// lateIPTimeout bounds the lookups that run on after the budget.
	lateIPTimeout = 30 * time.Second

	// statusWait is the long-poll the agent asks for while it waits for
	// adoption (?wait=, at most 25 on the orchestrator). An answer of
	// "pending" well before it means the orchestrator ignored the parameter
	// (older than 0.8.0); the agent then polls every adoptionPoll instead.
	statusWait     = 25 * time.Second
	statusWaitSlop = 10 * time.Second
	ignoredWait    = time.Second
)

// WithIPDetectors overrides the public-IP detectors used by Register (tests;
// the defaults perform live lookups). Returns the receiver for chaining.
func (m *Manager) WithIPDetectors(v4, v6 func(context.Context) (string, error)) *Manager {
	if v4 != nil {
		m.detectIP = v4
	}
	if v6 != nil {
		m.detectIP6 = v6
	}
	return m
}

// registerRequest is the JSON body for POST /api/v1/agents/register.
type registerRequest struct {
	ID        string `json:"id"`
	FQDN      string `json:"fqdn"`
	Token     string `json:"token"`
	APIURL    string `json:"api_url"`
	PublicIP  string `json:"public_ip"`
	PublicIP6 string `json:"public_ip6,omitempty"`
	Version   string `json:"version"`
	// ProxyDetection is the agent's read-only Phase-0 detection (§13.0/§2.1/§9):
	// installed proxy + version + paths + bind-conflict holder. The agent dials
	// out and carries it here so the orchestrator can store it on the agent row.
	ProxyDetection *models.ProxyDetection `json:"proxy_detection,omitempty"`
	// ProxyCapabilities is the agent's capability matrix (§8) for its selected
	// backend, including module-probed options. Carried on the outbound register
	// payload so the orchestrator stores it from first contact.
	ProxyCapabilities *models.ProxyCapabilities `json:"proxy_capabilities,omitempty"`
}

// statusResponse is the JSON body from GET /api/v1/agents/{id}/status.
type statusResponse struct {
	Status string `json:"status"`
}

// New creates a Manager, loading or generating the agent token and ID.
func New(orchestratorURL, fqdn, dataDir string, apiPort int) (*Manager, error) {
	m := &Manager{
		orchestratorURL: strings.TrimRight(orchestratorURL, "/"),
		fqdn:            fqdn,
		dataDir:         dataDir,
		apiPort:         apiPort,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		pollClient: &http.Client{
			Timeout: statusWait + statusWaitSlop,
		},
		detectIP:         detectPublicIPSimple,
		detectIP6:        ddns.DetectPublicIP6,
		registerRetryMin: defaultRegisterRetryMin,
		registerRetryMax: defaultRegisterRetryMax,
		now:              time.Now,
	}

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("creating data directory: %w", err)
	}

	token, err := m.loadOrGenerateToken()
	if err != nil {
		return nil, fmt.Errorf("loading token: %w", err)
	}
	m.token = token

	agentID, err := m.loadOrGenerateAgentID()
	if err != nil {
		return nil, fmt.Errorf("loading agent ID: %w", err)
	}
	m.agentID = agentID

	return m, nil
}

// OnPending sets fn to run each time the orchestrator answers that this agent
// is pending, i.e. not adopted: a "pending" status (RegisterIfUnknown,
// WaitForAdoption) or a registration it accepted as new. An agent that
// started from its stored state takes that as the end of its adoption.
func (m *Manager) OnPending(fn func()) {
	m.onPending = fn
}

// SetVersion records the agent build version sent during registration.
func (m *Manager) SetVersion(v string) {
	m.version = v
}

// SetDetection records the read-only proxy detection result carried in the
// registration request, so the orchestrator can store it on the agent row from
// first contact (it is also refreshed on every heartbeat).
func (m *Manager) SetDetection(d *models.ProxyDetection) {
	m.detection = d
}

// SetCapabilities records the backend capability matrix (§8) carried in the
// registration request, so the orchestrator can store it on the agent row from
// first contact (it is also refreshed on every heartbeat).
func (m *Manager) SetCapabilities(c *models.ProxyCapabilities) {
	m.capabilities = c
}

// Token returns the agent token.
func (m *Manager) Token() string {
	return m.token
}

// AgentID returns the agent ID.
func (m *Manager) AgentID() string {
	return m.agentID
}

// ErrAlreadyRegistered is returned by Register when the orchestrator already
// knows an agent with this ID or FQDN (HTTP 409), the normal case on restart.
var ErrAlreadyRegistered = errors.New("agent already registered")

// RegisterIfUnknown registers the agent unless the orchestrator already knows
// it. A known agent (pending or adopted) skips the registration and with it
// the public address lookups; the heartbeat reports its addresses. When the
// orchestrator cannot be asked, it registers as before.
func (m *Manager) RegisterIfUnknown(ctx context.Context) error {
	status, err := m.checkStatus(ctx, m.statusURL())
	if err == nil {
		log.Printf("Agent already known to the orchestrator (status: %s)", status)
		if status == string(models.AgentStatusPending) && m.onPending != nil {
			m.onPending()
		}
		return nil
	}
	return m.Register(ctx)
}

// Register sends a registration request to the orchestrator. It looks up the
// public IPv4 and IPv6 address in parallel and waits for them at most
// ipBudget; what is missing then is registered empty and reported by one
// heartbeat as soon as the lookup finishes.
func (m *Manager) Register(ctx context.Context) error {
	m.lastRegister = m.now()
	// The lookups may outlive this call (see reportLateIPs), so they get their
	// own bound instead of ending with the registration.
	lookupCtx, cancelLookup := context.WithTimeout(context.WithoutCancel(ctx), lateIPTimeout)
	v4 := lookup(lookupCtx, m.detectIP)
	v6 := lookup(lookupCtx, m.detectIP6)
	budget := time.NewTimer(m.registerIPBudget())
	defer budget.Stop()
	publicIP, publicIP6, have4, have6 := "", "", false, false
collect:
	for !have4 || !have6 {
		select {
		case publicIP = <-v4:
			have4, v4 = true, nil
		case publicIP6 = <-v6:
			have6, v6 = true, nil
		case <-budget.C:
			break collect
		case <-ctx.Done():
			cancelLookup()
			return ctx.Err()
		}
	}
	registered := false
	defer func() {
		if registered && (!have4 || !have6) {
			m.reportLateIPs(ctx, cancelLookup, v4, v6, publicIP, publicIP6)
			return
		}
		cancelLookup()
	}()

	apiURL := fmt.Sprintf("http://%s:%d", m.fqdn, m.apiPort)
	if publicIP != "" {
		apiURL = fmt.Sprintf("http://%s:%d", publicIP, m.apiPort)
	}

	body := registerRequest{
		ID:                m.agentID,
		FQDN:              m.fqdn,
		Token:             m.token,
		APIURL:            apiURL,
		PublicIP:          publicIP,
		PublicIP6:         publicIP6,
		Version:           m.version,
		ProxyDetection:    m.detection,
		ProxyCapabilities: m.capabilities,
	}

	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshaling register request: %w", err)
	}

	url := m.orchestratorURL + "/api/v1/agents/register"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("creating register request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return fmt.Errorf("sending register request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		return ErrAlreadyRegistered
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("registration failed with status %d", resp.StatusCode)
	}

	registered = true
	log.Printf("Registered agent %s with orchestrator", m.agentID)
	// A new registration is a pending agent.
	if m.onPending != nil {
		m.onPending()
	}
	return nil
}

// lookup runs one address detector in the background. The channel receives
// the address, or "" when the detector found none.
func lookup(ctx context.Context, detect func(context.Context) (string, error)) <-chan string {
	ch := make(chan string, 1)
	go func() {
		ip, err := detect(ctx)
		if err != nil {
			ip = ""
		}
		ch <- ip
	}()
	return ch
}

func (m *Manager) registerIPBudget() time.Duration {
	if m.ipBudget > 0 {
		return m.ipBudget
	}
	return defaultIPBudget
}

// reportLateIPs waits in the background for the lookups that missed the
// registration budget (v4 or v6 is nil when that family was already sent) and
// reports what they found with one heartbeat. The orchestrator stores the
// addresses of a pending agent and leaves its status alone. Once the agent is
// adopted the regular heartbeat reports them, so nothing is sent then.
func (m *Manager) reportLateIPs(ctx context.Context, cancel context.CancelFunc, v4, v6 <-chan string, sent4, sent6 string) {
	done := make(chan struct{})
	m.lateIPs = done
	go func() {
		defer close(done)
		defer cancel()
		ip4, ip6 := "", ""
		if v4 != nil {
			ip4 = <-v4
		}
		if v6 != nil {
			ip6 = <-v6
		}
		if (ip4 == "" || ip4 == sent4) && (ip6 == "" || ip6 == sent6) {
			return
		}
		if m.adopted.Load() || ctx.Err() != nil {
			return
		}
		if err := m.sendAddressHeartbeat(ctx, ip4, ip6); err != nil {
			log.Printf("Reporting the public address after registration failed: %v (the heartbeat reports it after adoption)", err)
			return
		}
		log.Printf("Reported public address after registration (v4 %q, v6 %q)", ip4, ip6)
	}()
}

// sendAddressHeartbeat sends a heartbeat that carries only the public
// addresses and the version.
func (m *Manager) sendAddressHeartbeat(ctx context.Context, ip4, ip6 string) error {
	data, err := json.Marshal(struct {
		PublicIP  string `json:"public_ip,omitempty"`
		PublicIP6 string `json:"public_ip6,omitempty"`
		Version   string `json:"version,omitempty"`
	}{ip4, ip6, m.version})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat", m.orchestratorURL, m.agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.token)
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat returned %d", resp.StatusCode)
	}
	return nil
}

func (m *Manager) statusURL() string {
	return fmt.Sprintf("%s/api/v1/agents/%s/status", m.orchestratorURL, m.agentID)
}

// WaitForAdoption waits until the orchestrator adopts the agent. It asks
// right away, so an already adopted agent does not wait at all, and then holds
// a long-poll (?wait=25) that the orchestrator answers the moment the operator
// decides. An orchestrator that answers "pending" at once does not know the
// parameter; the agent then asks every adoptionPoll instead.
//
// A 401 or 404 means the orchestrator does not know this agent: the first
// registration never reached it (no network or VPN yet at boot) or the row was
// deleted. The agent then registers again, at most every registerRetry, so it
// still shows up once the orchestrator becomes reachable.
func (m *Manager) WaitForAdoption(ctx context.Context) error {
	url := m.statusURL()
	longPoll := true

	logged := false
	for {
		wait := false
		start := time.Now()
		var status string
		var err error
		if longPoll {
			status, err = m.getStatus(ctx, m.pollClient, fmt.Sprintf("%s?wait=%d", url, int(statusWait/time.Second)))
		} else {
			status, err = m.checkStatus(ctx, url)
		}
		switch {
		case ctx.Err() != nil:
			// Shutting down: a failed check is the canceled context, not
			// an answer; without this the loop spins without waiting.
			return ctx.Err()
		case err != nil:
			log.Printf("Error checking adoption status: %v", err)
			var unknown errUnknownAgent
			if errors.As(err, &unknown) {
				m.registerAgain(ctx)
			}
			wait = true
		case err == nil && status != "pending":
			m.adopted.Store(true)
			log.Printf("Agent adopted (status: %s)", status)
			return nil
		case err == nil:
			if m.onPending != nil {
				m.onPending()
			}
			if !logged {
				log.Printf("Waiting for adoption... (agent ID: %s)", m.agentID)
				logged = true
			}
			if longPoll && time.Since(start) < ignoredWait {
				log.Printf("Orchestrator answers the adoption check at once; checking every %s", m.adoptionPoll())
				longPoll = false
			}
			wait = !longPoll
		}
		if !wait {
			continue
		}
		timer := time.NewTimer(m.adoptionPoll())
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// registerAgain repeats the registration when the last attempt is at least
// registerRetry ago, and doubles the wait after each attempt that did not
// bring the agent in.
func (m *Manager) registerAgain(ctx context.Context) {
	if m.registerRetry == 0 {
		m.registerRetry = m.registerRetryMin
	}
	if !m.lastRegister.IsZero() && m.now().Sub(m.lastRegister) < m.registerRetry {
		return
	}
	err := m.Register(ctx)
	if err == nil {
		m.registerRetry = m.registerRetryMin
		return
	}
	if m.registerRetry *= 2; m.registerRetry > m.registerRetryMax {
		m.registerRetry = m.registerRetryMax
	}
	if errors.Is(err, ErrAlreadyRegistered) {
		log.Printf("Registration retry: the orchestrator already knows this agent ID or FQDN under another token")
		return
	}
	log.Printf("Registration retry failed: %v (next attempt in %s at the earliest)", err, m.registerRetry)
}

// errUnknownAgent is checkStatus's error for an orchestrator that does not
// know this agent (401 or 404).
type errUnknownAgent struct{ code int }

func (e errUnknownAgent) Error() string {
	return fmt.Sprintf("status check returned %d", e.code)
}

func (m *Manager) adoptionPoll() time.Duration {
	if m.pollInterval > 0 {
		return m.pollInterval
	}
	return 5 * time.Second
}

func (m *Manager) checkStatus(ctx context.Context, url string) (string, error) {
	return m.getStatus(ctx, m.client, url)
}

func (m *Manager) getStatus(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+m.token)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return "", errUnknownAgent{code: resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status check returned %d", resp.StatusCode)
	}

	var sr statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return "", fmt.Errorf("decoding status response: %w", err)
	}
	return sr.Status, nil
}

func (m *Manager) loadOrGenerateToken() (string, error) {
	tokenPath := filepath.Join(m.dataDir, "token")
	data, err := os.ReadFile(tokenPath)
	if err == nil {
		token := strings.TrimSpace(string(data))
		if token != "" {
			return token, nil
		}
	}

	token, err := auth.GenerateAgentToken()
	if err != nil {
		return "", fmt.Errorf("generating agent token: %w", err)
	}

	if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		return "", fmt.Errorf("saving token: %w", err)
	}

	return token, nil
}

func (m *Manager) loadOrGenerateAgentID() (string, error) {
	idPath := filepath.Join(m.dataDir, "agent-id")
	data, err := os.ReadFile(idPath)
	if err == nil {
		id := strings.TrimSpace(string(data))
		if id != "" {
			return id, nil
		}
	}

	id := uuid.New().String()

	if err := os.WriteFile(idPath, []byte(id), 0600); err != nil {
		return "", fmt.Errorf("saving agent ID: %w", err)
	}

	return id, nil
}

// detectPublicIPv4Services is the ordered list of IPv4 detection endpoints used
// by detectPublicIPSimple. It is a package var so tests can point it at a stub.
var detectPublicIPv4Services = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
}

// ipDetectClient queries the public IP services, never through a proxy (see
// ddns.ipDetectClient: a proxy would make the agent report its egress IP).
var ipDetectClient = proxyenv.DirectClient(5 * time.Second)

// detectPublicIPSimple is a minimal IPv4 detection for the registration request.
// The full implementation lives in the ddns package. Every candidate is validated
// as a public IPv4 address before it is accepted: a detection service can return
// an error page, garbage, a private/loopback address or the wrong family, and any
// of those would otherwise be published verbatim as A-record content.
func detectPublicIPSimple(ctx context.Context) (string, error) {
	client := ipDetectClient

	for _, svc := range detectPublicIPv4Services {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		var buf [64]byte
		n, _ := resp.Body.Read(buf[:])
		_ = resp.Body.Close()
		candidate := strings.TrimSpace(string(buf[:n]))
		if isValidPublicIPv4(candidate) {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("could not detect public IP")
}

// isValidPublicIPv4 reports whether s parses as an IPv4 address that is routable
// on the public internet. It rejects malformed input, IPv6 (wrong family for an
// A record), and non-public ranges (private, loopback, link-local, unspecified,
// multicast) so that only a usable A-record value is ever accepted.
func isValidPublicIPv4(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	if !addr.Is4() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return true
}
