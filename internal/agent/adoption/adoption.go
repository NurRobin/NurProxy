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
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/ddns"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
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
	// detectIP / detectIP6 resolve the host's public addresses for the
	// registration request. Injectable (WithIPDetectors) so Register is
	// unit-testable without real network lookups (#76); they default to the
	// live detectors.
	detectIP  func(context.Context) (string, error)
	detectIP6 func(context.Context) (string, error)
	// pollInterval overrides the adoption poll interval (tests); 0 means 5 s.
	pollInterval time.Duration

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

// Register sends a registration request to the orchestrator.
func (m *Manager) Register(ctx context.Context) error {
	m.lastRegister = m.now()
	publicIP, _ := m.detectIP(ctx)
	// IPv6 is best-effort and never gates registration; a v6-less host just omits
	// it. The heartbeat re-reports both families every beat regardless.
	publicIP6, _ := m.detectIP6(ctx)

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

	log.Printf("Registered agent %s with orchestrator", m.agentID)
	return nil
}

// WaitForAdoption polls the orchestrator until the agent is adopted. It checks
// once right away, so an already adopted agent does not wait a full interval.
//
// A 401 or 404 means the orchestrator does not know this agent: the first
// registration never reached it (no network or VPN yet at boot) or the row was
// deleted. The agent then registers again, at most every registerRetry, so it
// still shows up once the orchestrator becomes reachable.
func (m *Manager) WaitForAdoption(ctx context.Context) error {
	url := fmt.Sprintf("%s/api/v1/agents/%s/status", m.orchestratorURL, m.agentID)
	ticker := time.NewTicker(m.adoptionPoll())
	defer ticker.Stop()

	logged := false
	for {
		status, err := m.checkStatus(ctx, url)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Printf("Error checking adoption status: %v", err)
			var unknown errUnknownAgent
			if errors.As(err, &unknown) {
				m.registerAgain(ctx)
			}
		case err == nil && status != "pending":
			log.Printf("Agent adopted (status: %s)", status)
			return nil
		case err == nil && !logged:
			log.Printf("Waiting for adoption... (agent ID: %s)", m.agentID)
			logged = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+m.token)

	resp, err := m.client.Do(req)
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

// detectPublicIPSimple is a minimal IPv4 detection for the registration request.
// The full implementation lives in the ddns package. Every candidate is validated
// as a public IPv4 address before it is accepted: a detection service can return
// an error page, garbage, a private/loopback address or the wrong family, and any
// of those would otherwise be published verbatim as A-record content.
func detectPublicIPSimple(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second}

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
