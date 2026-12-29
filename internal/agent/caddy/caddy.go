package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxyenv"
)

// Process manages a Caddy subprocess.
type Process struct {
	adminPort int
	cmd       *exec.Cmd
	// exited is closed once cmd has been reaped; Stop waits for it so the
	// ports are free before a new Caddy starts.
	exited  chan struct{}
	mu      sync.Mutex
	mock    bool
	running bool
	// missing says why no Caddy binary was found at the last Start.
	missing string
	// logOut receives Caddy's stdout and stderr. Nil discards them, as exec does.
	logOut io.Writer
}

// WithLogOutput sends the Caddy subprocess's stdout and stderr to w (the
// agent's rotating proxy log), so the dashboard can tail Caddy without SSH.
// Call before Start. Returns the receiver for chaining.
func (p *Process) WithLogOutput(w io.Writer) *Process {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logOut = w
	return p
}

// NewProcess creates a new Caddy process manager.
func NewProcess(adminPort int) *Process {
	return &Process{
		adminPort: adminPort,
	}
}

// Start launches the Caddy process. If the caddy binary is not found, it runs
// in mock mode (tracking routes in memory only).
func (p *Process) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	caddyPath, err := FindBinary()
	if err != nil {
		log.Printf("WARNING: %v; no local reverse proxy until Caddy is installed", err)
		p.mock = true
		p.running = true
		p.missing = err.Error()
		return nil
	}
	// A binary that was missing at an earlier start has been installed since.
	p.mock = false
	p.missing = ""

	// Build a minimal initial config with just the admin listener. Keeping the
	// HTTP server out of the bootstrap means Caddy reliably starts (binding only
	// localhost admin), so its admin API stays up even when ports 80/443 are
	// taken — letting the agent introspect and report accurately. EnsureServer
	// creates the HTTP server afterwards.
	initialConfig := map[string]interface{}{
		"admin": map[string]interface{}{
			"listen": fmt.Sprintf("localhost:%d", p.adminPort),
		},
	}
	configBytes, err := json.Marshal(initialConfig)
	if err != nil {
		return fmt.Errorf("marshaling initial config: %w", err)
	}

	p.cmd = caddyCommand(ctx, caddyPath, configBytes)
	if p.logOut != nil {
		p.cmd.Stdout = p.logOut
		p.cmd.Stderr = p.logOut
	}

	if err := p.cmd.Start(); err != nil {
		return fmt.Errorf("starting caddy: %w", err)
	}

	p.running = true
	log.Printf("Caddy started (PID %d, admin on localhost:%d)", p.cmd.Process.Pid, p.adminPort)

	// Wait for process in background so we detect exits. Only this process's
	// exit clears running: after a restart the old one is reaped while its
	// successor already runs.
	cmd, exited := p.cmd, make(chan struct{})
	p.exited = exited
	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("Caddy process exited: %v", err)
		}
		p.mu.Lock()
		if p.cmd == cmd {
			p.running = false
		}
		p.mu.Unlock()
		close(exited)
	}()

	// Wait for the admin API to accept connections before returning, so the very
	// first EnsureServer/route push doesn't race the listener and fail with
	// "connection refused".
	waitAdminReady(p.adminPort, 5*time.Second)

	return nil
}

// caddyCommand builds the `caddy run` command fed the bootstrap config on stdin.
// Caddy gets the agent's environment minus the proxy variables: --proxy is for
// the agent's own outbound calls, but Caddy's reverse_proxy transport reads
// HTTP(S)_PROXY too and would send every visitor request for a backend
// through the outbound proxy instead of straight to it. This also applies to
// Caddy's own ACME client (self-ACME hosts), which therefore connects directly;
// a log line names the removed variables so a failing self-ACME issuance on an
// egress-restricted host points at the cause.
func caddyCommand(ctx context.Context, caddyPath string, config []byte) *exec.Cmd {
	cmd := exec.CommandContext(ctx, caddyPath, "run", "--config", "-", "--adapter", "")
	cmd.Stdin = bytes.NewReader(config)
	environ := os.Environ()
	if names := proxyenv.Present(environ); len(names) > 0 {
		log.Printf("Caddy runs without the proxy variables %s: backend traffic and Caddy's own ACME requests connect directly",
			strings.Join(names, ", "))
	}
	cmd.Env = proxyenv.Strip(environ)
	return cmd
}

// waitAdminReady blocks until Caddy's admin port accepts a TCP connection or the
// timeout elapses. It's best-effort: callers proceed regardless.
func waitAdminReady(adminPort int, timeout time.Duration) {
	addr := fmt.Sprintf("localhost:%d", adminPort)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Stop stops the Caddy process.
func (p *Process) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.mock {
		p.running = false
		return nil
	}

	cmd, exited := p.cmd, p.exited
	if cmd == nil || cmd.Process == nil {
		p.running = false
		return nil
	}
	select {
	case <-exited:
		p.running = false
		return nil // already gone
	default:
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("killing caddy: %w", err)
	}
	p.running = false
	// Wait for the reaper without the lock (it takes it): until the process is
	// gone it still holds the admin port and :80/:443, and a Caddy started
	// right after would find them taken.
	p.mu.Unlock()
	select {
	case <-exited:
	case <-time.After(stopWait):
		log.Printf("Caddy (PID %d) did not exit within %s after kill", cmd.Process.Pid, stopWait)
	}
	p.mu.Lock()
	return nil
}

// stopWait bounds how long Stop waits for a killed Caddy to be reaped.
const stopWait = 5 * time.Second

// Running returns whether the Caddy process is alive.
func (p *Process) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

// MissingReason says why no Caddy binary was found at the last Start, or ""
// when one was.
func (p *Process) MissingReason() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.missing
}

// IsMock returns true if running in mock mode (no caddy binary).
func (p *Process) IsMock() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mock
}

// Default ports Caddy uses for plain HTTP and HTTPS.
const (
	DefaultHTTPPort  = 80
	DefaultHTTPSPort = 443
)

// Client communicates with the Caddy Admin API.
type Client struct {
	baseURL    string
	http       *http.Client
	mock       bool
	mockConfig map[string]interface{}
	mu         sync.Mutex

	// listenHost, httpPort and httpsPort shape srv0's listeners. Zero ports
	// mean the Caddy defaults (80/443); an empty host binds every interface.
	listenHost string
	httpPort   int
	httpsPort  int

	// mockGate, when set, decides whether the mock's EnsureServer succeeds.
	mockGate func() error
}

// WithMockGate makes a mock client's EnsureServer return gate's error, so a
// dry-run can simulate a proxy that cannot bind its ports. It has no effect
// on a real client. Returns the receiver for chaining.
func (c *Client) WithMockGate(gate func() error) *Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mockGate = gate
	return c
}

// WithListen sets the address srv0 listens on. Zero ports keep the defaults
// (80/443) and an empty host binds every interface. Non-default ports are also
// written to the http app's http_port/https_port, because Caddy decides which
// listener stays plaintext by comparing it against http_port. Returns the
// receiver for chaining.
func (c *Client) WithListen(host string, httpPort, httpsPort int) *Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listenHost = host
	c.httpPort = httpPort
	c.httpsPort = httpsPort
	return c
}

// HTTPSPort returns the port srv0 serves HTTPS on (443 unless WithListen set
// another). Safe on a nil client.
func (c *Client) HTTPSPort() int {
	if c == nil {
		return DefaultHTTPSPort
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpsPort == 0 {
		return DefaultHTTPSPort
	}
	return c.httpsPort
}

// listen returns srv0's listener addresses, HTTPS first.
func (c *Client) listen() []string {
	httpPort, httpsPort := c.httpPort, c.httpsPort
	if httpPort == 0 {
		httpPort = DefaultHTTPPort
	}
	if httpsPort == 0 {
		httpsPort = DefaultHTTPSPort
	}
	return []string{
		net.JoinHostPort(c.listenHost, strconv.Itoa(httpsPort)),
		net.JoinHostPort(c.listenHost, strconv.Itoa(httpPort)),
	}
}

// httpAppPorts returns the http app's http_port/https_port fields for
// non-default ports; nil when both are the defaults, so the production config
// stays unchanged.
func (c *Client) httpAppPorts() map[string]interface{} {
	out := map[string]interface{}{}
	if c.httpPort != 0 && c.httpPort != DefaultHTTPPort {
		out["http_port"] = c.httpPort
	}
	if c.httpsPort != 0 && c.httpsPort != DefaultHTTPSPort {
		out["https_port"] = c.httpsPort
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// newAdminHTTPClient returns the HTTP client for the Caddy admin API. Keep-alives
// are off: a config load (PUT/POST /load, PUT on a server) makes Caddy restart
// its admin endpoint and drop open connections, and a POST sent over such a
// stale pooled connection fails because Go never replays a POST. A fresh
// loopback connection per request costs next to nothing.
func newAdminHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
	}
}

// NewClient creates a new Caddy Admin API client.
func NewClient(adminPort int) *Client {
	return &Client{
		baseURL:    fmt.Sprintf("http://localhost:%d", adminPort),
		http:       newAdminHTTPClient(),
		mockConfig: make(map[string]interface{}),
	}
}

// NewMockClient creates a client that operates in mock mode (no real Caddy).
// It gets the same admin HTTP client, since UseAdmin can turn it into a real one.
func NewMockClient() *Client {
	return &Client{
		mock:       true,
		mockConfig: make(map[string]interface{}),
		http:       newAdminHTTPClient(),
	}
}

// UseAdmin points the client at a live Caddy admin API and leaves mock mode.
// A client created as a mock (Caddy was not running when the agent started)
// becomes a real one this way once the process is up.
func (c *Client) UseAdmin(adminPort int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.baseURL = fmt.Sprintf("http://localhost:%d", adminPort)
	c.mock = false
}

// IsMock reports whether the client records config in memory instead of
// driving a Caddy admin API.
func (c *Client) IsMock() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mock
}

// SetMock enables or disables mock mode.
func (c *Client) SetMock(mock bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mock = mock
}

// EnsureServer checks if the http server exists in Caddy config and creates it
// if not.
func (c *Client) EnsureServer(ctx context.Context) error {
	c.mu.Lock()
	listen, ports := c.listen(), c.httpAppPorts()
	if c.mock {
		gate := c.mockGate
		if gate != nil {
			if err := gate(); err != nil {
				c.mu.Unlock()
				return err
			}
		}
		if c.mockConfig["server"] == nil {
			c.mockConfig["server"] = map[string]interface{}{
				"listen": listen,
				"routes": []json.RawMessage{},
			}
		}
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	// Already present? Ensure it still has a routes array before returning: a TLS
	// strategy apply (ApplyTLS) may have created srv0 with only automatic_https and
	// no routes, in which case a later AddRoute POST writes an object Caddy cannot
	// load as a RouteList. Seed an empty routes array when it is missing.
	if body, err := c.doRequest(ctx, http.MethodGet, "/config/apps/http/servers/srv0", nil); err == nil {
		var existing struct {
			Routes json.RawMessage `json:"routes"`
		}
		_ = json.Unmarshal(body, &existing)
		if len(existing.Routes) == 0 {
			empty, _ := json.Marshal([]json.RawMessage{})
			if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/http/servers/srv0/routes", empty); err != nil {
				return fmt.Errorf("seeding routes array on existing srv0: %w", err)
			}
		}
		return nil
	}

	// The fresh srv0 (no routes yet — routes are added afterwards). We only get
	// here when srv0 is absent, so there are no existing routes to preserve.
	server := map[string]interface{}{
		"listen": listen,
		"routes": []json.RawMessage{},
	}

	// The Caddy admin API does not create intermediate config paths, so we build
	// from the deepest existing ancestor downward to avoid "invalid traversal
	// path" errors, while never clobbering sibling config (other apps/servers).
	if body, err := c.doRequest(ctx, http.MethodGet, "/config/apps/http", nil); err == nil {
		// http app exists — merge srv0 into its servers and PUT the app back so a
		// missing "servers" object is created without disturbing other servers.
		var httpApp struct {
			Servers map[string]json.RawMessage `json:"servers"`
		}
		_ = json.Unmarshal(body, &httpApp)
		if httpApp.Servers == nil {
			httpApp.Servers = map[string]json.RawMessage{}
		}
		srvData, _ := json.Marshal(server)
		httpApp.Servers["srv0"] = srvData
		app := map[string]interface{}{"servers": httpApp.Servers}
		for k, v := range ports {
			app[k] = v
		}
		appData, err := json.Marshal(app)
		if err != nil {
			return fmt.Errorf("marshaling http app: %w", err)
		}
		if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/http", appData); err != nil {
			return fmt.Errorf("creating server: %w", err)
		}
		return nil
	}

	httpApp := map[string]interface{}{"servers": map[string]interface{}{"srv0": server}}
	for k, v := range ports {
		httpApp[k] = v
	}

	if _, err := c.doRequest(ctx, http.MethodGet, "/config/apps", nil); err == nil {
		// apps exists but http doesn't — create just the http app.
		data, err := json.Marshal(httpApp)
		if err != nil {
			return fmt.Errorf("marshaling http app: %w", err)
		}
		if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/http", data); err != nil {
			return fmt.Errorf("creating http app: %w", err)
		}
		return nil
	}

	// No apps object at all — create it with the http app inside.
	data, err := json.Marshal(map[string]interface{}{"http": httpApp})
	if err != nil {
		return fmt.Errorf("marshaling apps: %w", err)
	}
	if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps", data); err != nil {
		return fmt.Errorf("creating apps: %w", err)
	}
	return nil
}

// ApplyTLS configures the bundled Caddy's TLS strategy (§7): it loads the
// provided certificate files into Caddy's tls app and sets srv0's automatic_https
// policy, so the built-in Caddy serves centrally-provisioned certs instead of
// running its own ACME. loadFiles is the tls app's certificates/load_files (one
// per provided-cert host); automaticHTTPS is the http server's automatic_https
// block (Disable when every host is on provided certs, otherwise Skip the
// provided hosts so self-ACME hosts still get managed). Caller renders both with
// caddygen.GenerateServerTLS, keeping the strategy a pure, tested decision.
//
// It PUTs the tls app's load_files (creating the tls app if absent) and PUTs
// srv0's automatic_https, building from the deepest existing ancestor down so it
// never clobbers sibling config — the same conservative approach EnsureServer
// uses. A nil/empty load_files set still writes automatic_https (e.g. disable for
// a pure-provided fleet or a managed self-ACME server with no loaded files).
func (c *Client) ApplyTLS(ctx context.Context, loadFiles json.RawMessage, automaticHTTPS json.RawMessage, connPolicies json.RawMessage) error {
	// Caddy rejects a null load_files ("module value cannot be null"); no
	// provided certs is an empty list, which also unloads earlier ones.
	if s := strings.TrimSpace(string(loadFiles)); s == "" || s == "null" {
		loadFiles = json.RawMessage(`[]`)
	}
	c.mu.Lock()
	if c.mock {
		c.mockConfig["tls_load_files"] = loadFiles
		c.mockConfig["automatic_https"] = automaticHTTPS
		c.mockConfig["tls_connection_policies"] = connPolicies
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	// Set the http server's automatic_https policy. srv0 must already exist
	// (EnsureServer runs first); PUT replaces just the automatic_https sub-object.
	if len(automaticHTTPS) > 0 {
		if err := c.setKey(ctx, "/config/apps/http/servers/srv0/automatic_https", automaticHTTPS); err != nil {
			return fmt.Errorf("setting automatic_https: %w", err)
		}
	}

	// With automatic_https disabled, Caddy creates no TLS connection policy, so
	// without this srv0 serves plaintext on :443. PUT the default policy so it
	// terminates TLS using the provided certs loaded below (matched by SNI).
	if len(connPolicies) > 0 {
		if err := c.setKey(ctx, "/config/apps/http/servers/srv0/tls_connection_policies", connPolicies); err != nil {
			return fmt.Errorf("setting tls_connection_policies: %w", err)
		}
	}

	// Load the provided certificate files into the tls app. Build from the deepest
	// existing ancestor down so we never clobber sibling tls config (e.g. an
	// operator's automation policies), mirroring EnsureServer.
	certificates := map[string]interface{}{"load_files": loadFiles}

	if _, err := c.doRequest(ctx, http.MethodGet, "/config/apps/tls", nil); err == nil {
		// tls app exists — set just its certificates object.
		data, err := json.Marshal(certificates)
		if err != nil {
			return fmt.Errorf("marshaling tls certificates: %w", err)
		}
		if err := c.setKey(ctx, "/config/apps/tls/certificates", data); err != nil {
			return fmt.Errorf("loading tls certificates: %w", err)
		}
		return nil
	}

	tlsApp := map[string]interface{}{"certificates": certificates}
	if _, err := c.doRequest(ctx, http.MethodGet, "/config/apps", nil); err == nil {
		// apps exists but tls doesn't — create just the tls app.
		data, err := json.Marshal(tlsApp)
		if err != nil {
			return fmt.Errorf("marshaling tls app: %w", err)
		}
		if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/tls", data); err != nil {
			return fmt.Errorf("creating tls app: %w", err)
		}
		return nil
	}

	// No apps object at all — create it with the tls app inside.
	data, err := json.Marshal(map[string]interface{}{"tls": tlsApp})
	if err != nil {
		return fmt.Errorf("marshaling apps: %w", err)
	}
	if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps", data); err != nil {
		return fmt.Errorf("creating apps with tls: %w", err)
	}
	return nil
}

// ApplyClientIP sets srv0's trusted_proxies and client_ip_headers, which
// resolve the client_ip routes with ClientIP match and forward. An empty value
// removes the key, so a server without such routes looks as it did before.
// srv0 must exist (EnsureServer runs first).
func (c *Client) ApplyClientIP(ctx context.Context, trustedProxies, clientIPHeaders json.RawMessage) error {
	keys := []struct {
		name  string
		value json.RawMessage
	}{{"trusted_proxies", trustedProxies}, {"client_ip_headers", clientIPHeaders}}
	c.mu.Lock()
	if c.mock {
		for _, k := range keys {
			if isEmptyJSON(k.value) {
				delete(c.mockConfig, k.name)
			} else {
				c.mockConfig[k.name] = k.value
			}
		}
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	for _, k := range keys {
		path := "/config/apps/http/servers/srv0/" + k.name
		if !isEmptyJSON(k.value) {
			if err := c.setKey(ctx, path, k.value); err != nil {
				return fmt.Errorf("setting %s: %w", k.name, err)
			}
			continue
		}
		// GET answers null for a key that is not set; DELETE would fail.
		body, err := c.doRequest(ctx, http.MethodGet, path, nil)
		if err != nil || isEmptyJSON(body) {
			continue
		}
		if _, err := c.doRequest(ctx, http.MethodDelete, path, nil); err != nil {
			return fmt.Errorf("removing %s: %w", k.name, err)
		}
	}
	return nil
}

// isEmptyJSON reports whether raw is absent or JSON null.
func isEmptyJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

// AddRoute adds a route to the Caddy configuration.
func (c *Client) AddRoute(ctx context.Context, route json.RawMessage) error {
	c.mu.Lock()
	if c.mock {
		var parsed map[string]interface{}
		if err := json.Unmarshal(route, &parsed); err == nil {
			id, _ := parsed["@id"].(string)
			if id != "" {
				c.mockConfig["route:"+id] = parsed
			}
		}
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	_, err := c.doRequest(ctx, http.MethodPost, "/config/apps/http/servers/srv0/routes", route)
	if err != nil {
		return fmt.Errorf("adding route: %w", err)
	}
	return nil
}

// InsertRouteFirst puts a route in front of all others, so it is matched
// before the domain routes (which end matching). The admin API inserts on a
// PUT to an array index.
func (c *Client) InsertRouteFirst(ctx context.Context, route json.RawMessage) error {
	c.mu.Lock()
	if c.mock {
		c.mu.Unlock()
		return c.AddRoute(ctx, route)
	}
	c.mu.Unlock()

	if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/http/servers/srv0/routes/0", route); err != nil {
		return fmt.Errorf("inserting route: %w", err)
	}
	return nil
}

// RemoveRoute removes a route from the Caddy configuration by its ID.
func (c *Client) RemoveRoute(ctx context.Context, routeID string) error {
	c.mu.Lock()
	if c.mock {
		delete(c.mockConfig, "route:"+routeID)
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	_, err := c.doRequest(ctx, http.MethodDelete, "/id/"+routeID, nil)
	if err != nil {
		return fmt.Errorf("removing route %s: %w", routeID, err)
	}
	return nil
}

// ListRoutes retrieves all routes from the Caddy configuration.
func (c *Client) ListRoutes(ctx context.Context) ([]json.RawMessage, error) {
	c.mu.Lock()
	if c.mock {
		var routes []json.RawMessage
		for k, v := range c.mockConfig {
			if len(k) > 6 && k[:6] == "route:" {
				data, _ := json.Marshal(v)
				routes = append(routes, json.RawMessage(data))
			}
		}
		c.mu.Unlock()
		return routes, nil
	}
	c.mu.Unlock()

	body, err := c.doRequest(ctx, http.MethodGet, "/config/apps/http/servers/srv0/routes", nil)
	if err != nil {
		return nil, fmt.Errorf("listing routes: %w", err)
	}

	var routes []json.RawMessage
	if err := json.Unmarshal(body, &routes); err != nil {
		return nil, fmt.Errorf("parsing routes: %w", err)
	}
	return routes, nil
}

// GetConfig retrieves the full Caddy configuration.
func (c *Client) GetConfig(ctx context.Context) (json.RawMessage, error) {
	c.mu.Lock()
	if c.mock {
		data, _ := json.Marshal(c.mockConfig)
		c.mu.Unlock()
		return json.RawMessage(data), nil
	}
	c.mu.Unlock()

	body, err := c.doRequest(ctx, http.MethodGet, "/config/", nil)
	if err != nil {
		return nil, fmt.Errorf("getting config: %w", err)
	}
	return json.RawMessage(body), nil
}

// ClearRoutes removes all routes from the mock config or the Caddy config.
func (c *Client) ClearRoutes(ctx context.Context) error {
	c.mu.Lock()
	if c.mock {
		for k := range c.mockConfig {
			if len(k) > 6 && k[:6] == "route:" {
				delete(c.mockConfig, k)
			}
		}
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	_, err := c.doRequest(ctx, http.MethodDelete, "/config/apps/http/servers/srv0/routes", nil)
	if err != nil {
		return fmt.Errorf("clearing routes: %w", err)
	}
	return nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(respBody)}
	}

	return respBody, nil
}

// APIError is a non-2xx answer from the Caddy admin API.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("caddy API returned %d: %s", e.StatusCode, e.Body)
}

// setKey writes body at a config path whether or not the key exists yet. The
// admin API's PUT creates a key but answers 409 when it already exists, POST
// would append to an existing array, and PATCH replaces only an existing key;
// so PUT first and PATCH on conflict. A re-apply therefore replaces the value
// instead of failing.
func (c *Client) setKey(ctx context.Context, path string, body []byte) error {
	_, err := c.doRequest(ctx, http.MethodPut, path, body)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
		_, err = c.doRequest(ctx, http.MethodPatch, path, body)
	}
	return err
}
