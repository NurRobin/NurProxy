package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentcaddy "github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// errProbe is a sentinel module-probe failure used by the capability tests.
var errProbe = errors.New("probe failed")

// sampleRoute is a representative structured route used across the table tests.
func sampleRoute() proxymodel.Route {
	return proxymodel.Route{
		Host: "app.example.com",
		Upstream: proxymodel.Upstream{
			Addr: "10.0.0.4",
			Port: 8080,
		},
	}
}

func TestBackend_Info_reportsCaddyKind(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	if got := b.Info().Kind; got != proxy.Kind("caddy") {
		t.Fatalf("Info().Kind = %q, want %q", got, "caddy")
	}
}

func TestBackend_Detect_alwaysAvailable(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	ok, err := b.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect returned error: %v", err)
	}
	if !ok {
		t.Fatal("Detect = false, want true (bundled caddy is always available)")
	}
}

func TestRecoveryAdapterSupportsOnlyCertificateAndRuntimeKeyActions(t *testing.T) {
	store := certstore.New(t.TempDir(), []byte("01234567890123456789012345678901"))
	b := New(agentcaddy.NewMockClient()).WithCertStore(store)
	invalidHost := "invalid-key.example.com"
	invalidPaths := store.RecoveryPaths(invalidHost)
	if err := os.WriteFile(invalidPaths.CertPath, []byte("present-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidPaths.SourceKeyPath, []byte("invalid-encrypted-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	candidates, err := b.InspectRecovery(context.Background(), proxy.RecoveryDesired{KeepCertHosts: []string{"app.example.com", invalidHost}})
	if err != nil || len(candidates) != 2 || candidates[0].Action != recoverymodel.ActionRematerializeCertBundle || candidates[1].Action != recoverymodel.ActionRematerializeCertBundle {
		t.Fatalf("caddy candidates = %+v, err=%v", candidates, err)
	}
	if err := b.ExecuteRecovery(context.Background(), proxy.RecoveryCandidate{Action: recoverymodel.ActionPruneManagedOrphan, Host: "app.example.com", Paths: []string{"/tmp/nurproxy.conf"}}, nil); !errors.Is(err, proxy.ErrRecoveryUnsupported) {
		t.Fatalf("caddy file recovery error = %v", err)
	}
}

// TestBackend_Capabilities_coreAlwaysEnabled verifies the non-module-dependent
// options are always advertised; RateLimit is covered separately since it is
// gated on module probing.
func TestBackend_Capabilities_coreAlwaysEnabled(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	// Force a deterministic "module present" probe so the core check is isolated.
	b.listModules = func(context.Context) ([]string, error) {
		return []string{rateLimitModule}, nil
	}
	caps := b.Capabilities()
	if !caps.ReverseProxy || !caps.WebSocket || !caps.ForceHTTPS || !caps.CustomHeaders ||
		!caps.PathRewrite || !caps.BasicAuth || !caps.IPFilter || !caps.CentralTLS {
		t.Fatalf("Capabilities core options = %+v, want all true", caps)
	}
}

// TestBackend_Capabilities_rateLimitProbe drives the §8 module probe: RateLimit
// is true only when caddy-ratelimit (http.handlers.rate_limit) is in the module
// list, and a probe error / missing prober degrades to false rather than
// guessing true.
func TestBackend_Capabilities_rateLimitProbe(t *testing.T) {
	tests := []struct {
		name   string
		prober func(context.Context) ([]string, error)
		want   bool
	}{
		{
			name: "module present",
			prober: func(context.Context) ([]string, error) {
				return []string{"http.handlers.reverse_proxy", rateLimitModule}, nil
			},
			want: true,
		},
		{
			name:   "module absent",
			prober: func(context.Context) ([]string, error) { return []string{"http.handlers.reverse_proxy"}, nil },
			want:   false,
		},
		{
			name:   "probe error",
			prober: func(context.Context) ([]string, error) { return nil, errProbe },
			want:   false,
		},
		{
			name:   "nil prober",
			prober: nil,
			want:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := New(agentcaddy.NewMockClient())
			b.listModules = tt.prober
			if got := b.Capabilities().RateLimit; got != tt.want {
				t.Errorf("Capabilities().RateLimit = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestParseListModules(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want []string
	}{
		{
			name: "module ids and summary",
			out: "http.handlers.reverse_proxy\n" +
				"http.handlers.rate_limit\n" +
				"\n" +
				"  Standard modules: 123\n" +
				"  Non-standard modules: 1\n",
			want: []string{"http.handlers.reverse_proxy", "http.handlers.rate_limit"},
		},
		{
			name: "empty output",
			out:  "",
			want: nil,
		},
		{
			name: "whitespace padded ids",
			out:  "  http.handlers.encode  \n\tcaddy.logging.encoders.json\n",
			want: []string{"http.handlers.encode", "caddy.logging.encoders.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseListModules(tt.out)
			if len(got) != len(tt.want) {
				t.Fatalf("parseListModules = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("parseListModules = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestModuleListHas(t *testing.T) {
	mods := []string{"a", "b", rateLimitModule}
	if !moduleListHas(mods, rateLimitModule) {
		t.Error("moduleListHas = false, want true for present module")
	}
	if moduleListHas(mods, "missing") {
		t.Error("moduleListHas = true, want false for absent module")
	}
	if moduleListHas(nil, "x") {
		t.Error("moduleListHas(nil) = true, want false")
	}
}

// TestBackend_Render_matchesCaddygen is the regression guard for invariant #1:
// the backend's Render must emit exactly the bytes caddygen.GenerateRoute
// produces, so routing through the interface is byte-for-byte unchanged.
func TestBackend_Render_matchesCaddygen(t *testing.T) {
	tests := []struct {
		name  string
		route proxymodel.Route
	}{
		{name: "plain reverse proxy", route: sampleRoute()},
		{
			name: "websocket + force https",
			route: func() proxymodel.Route {
				r := sampleRoute()
				r.WebSocket = true
				r.ForceHTTPS = true
				return r
			}(),
		},
		{
			name: "raw escape hatch",
			route: proxymodel.Route{
				Raw: proxymodel.RawConfig{
					Backend: "caddy",
					Content: `{"@id":"domain-raw","match":[{"host":["raw.example.com"]}]}`,
				},
			},
		},
	}

	b := New(agentcaddy.NewMockClient())
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want, err := caddygen.GenerateRoute(tc.route)
			if err != nil {
				t.Fatalf("caddygen.GenerateRoute error: %v", err)
			}
			art, err := b.Render(context.Background(), tc.route)
			if err != nil {
				t.Fatalf("Render error: %v", err)
			}
			if art.Content != string(want) {
				t.Fatalf("Render content mismatch:\n got: %s\nwant: %s", art.Content, want)
			}
			if art.Target.Kind != proxy.TargetKindCaddyRoute {
				t.Fatalf("Target.Kind = %q, want %q", art.Target.Kind, proxy.TargetKindCaddyRoute)
			}
			if !art.Enabled {
				t.Fatal("Artifact.Enabled = false, want true")
			}
		})
	}
}

// TestBackend_Render_logging pins the built-in Caddy's logging behavior: the
// route JSON never changes (Caddy logs no access lines without a logs block,
// which NurProxy never configures), and a per-domain error level is dropped
// with a warning because Caddy's error log is process-wide.
func TestBackend_Render_logging(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	plain, err := b.Render(context.Background(), sampleRoute())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		mode     proxymodel.AccessLogMode
		level    string
		wantWarn bool
	}{
		{"default", proxymodel.AccessLogDefault, "", false},
		{"access off", proxymodel.AccessLogOff, "", false},
		{"error level", proxymodel.AccessLogDefault, "crit", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := sampleRoute()
			r.AccessLog = tt.mode
			r.ErrorLogLevel = tt.level
			art, err := b.Render(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			if art.Content != plain.Content {
				t.Fatalf("logging changed the caddy route:\n got: %s\nwant: %s", art.Content, plain.Content)
			}
			if got := len(art.Warnings) > 0; got != tt.wantWarn {
				t.Fatalf("warnings = %v, want warning %v", art.Warnings, tt.wantWarn)
			}
		})
	}
	caps := b.Capabilities()
	if !caps.AccessLog || caps.ErrorLogLevel {
		t.Fatalf("caddy logging capabilities = access %v, level %v; want true, false", caps.AccessLog, caps.ErrorLogLevel)
	}
}

func TestBackend_Render_targetCarriesRouteID(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	art, err := b.Render(context.Background(), sampleRoute())
	if err != nil {
		t.Fatalf("Render error: %v", err)
	}
	want := "caddy:route:domain-app-example-com"
	if art.Target.Path != want {
		t.Fatalf("Target.Path = %q, want %q", art.Target.Path, want)
	}
}

func TestBackend_Render_invalidRoute_errors(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	if _, err := b.Render(context.Background(), proxymodel.Route{}); err == nil {
		t.Fatal("Render of empty route returned nil error, want error")
	}
}

// TestBackend_Apply_replacesRouteSet verifies Apply applies the full set and
// that ReadManaged round-trips the applied content.
func TestBackend_Apply_replacesRouteSet(t *testing.T) {
	ctx := context.Background()
	b := New(agentcaddy.NewMockClient())

	art, err := b.Render(ctx, sampleRoute())
	if err != nil {
		t.Fatalf("Render error: %v", err)
	}
	if err := b.Apply(ctx, []proxy.Artifact{art}); err != nil {
		t.Fatalf("Apply error: %v", err)
	}

	managed, err := b.ReadManaged(ctx)
	if err != nil {
		t.Fatalf("ReadManaged error: %v", err)
	}
	if len(managed) != 1 {
		t.Fatalf("ReadManaged returned %d artifacts, want 1", len(managed))
	}
	if managed[0].Target.Path != art.Target.Path {
		t.Fatalf("managed target = %q, want %q", managed[0].Target.Path, art.Target.Path)
	}
}

// TestBackend_Apply_clearsPriorRoutes verifies Apply replaces (not appends to)
// the live set, matching the historical EnsureServer→Clear→Add sequence.
func TestBackend_Apply_clearsPriorRoutes(t *testing.T) {
	ctx := context.Background()
	b := New(agentcaddy.NewMockClient())

	first, _ := b.Render(ctx, sampleRoute())
	if err := b.Apply(ctx, []proxy.Artifact{first}); err != nil {
		t.Fatalf("first Apply error: %v", err)
	}

	other := sampleRoute()
	other.Host = "other.example.com"
	second, _ := b.Render(ctx, other)
	if err := b.Apply(ctx, []proxy.Artifact{second}); err != nil {
		t.Fatalf("second Apply error: %v", err)
	}

	managed, err := b.ReadManaged(ctx)
	if err != nil {
		t.Fatalf("ReadManaged error: %v", err)
	}
	if len(managed) != 1 {
		t.Fatalf("after replace, ReadManaged returned %d artifacts, want 1", len(managed))
	}
	if managed[0].Target.Path != second.Target.Path {
		t.Fatalf("live route = %q, want %q", managed[0].Target.Path, second.Target.Path)
	}
}

func TestBackend_Remove_deletesRoute(t *testing.T) {
	ctx := context.Background()
	b := New(agentcaddy.NewMockClient())

	art, _ := b.Render(ctx, sampleRoute())
	if err := b.Apply(ctx, []proxy.Artifact{art}); err != nil {
		t.Fatalf("Apply error: %v", err)
	}
	if err := b.Remove(ctx, art.Target); err != nil {
		t.Fatalf("Remove error: %v", err)
	}

	managed, err := b.ReadManaged(ctx)
	if err != nil {
		t.Fatalf("ReadManaged error: %v", err)
	}
	if len(managed) != 0 {
		t.Fatalf("after Remove, ReadManaged returned %d artifacts, want 0", len(managed))
	}
}

func TestBackend_Remove_invalidTarget_errors(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	if err := b.Remove(context.Background(), proxy.Target{Path: "not-a-caddy-handle"}); err == nil {
		t.Fatal("Remove with bad target returned nil error, want error")
	}
}

func TestBackend_Validate_readsLiveConfig(t *testing.T) {
	ctx := context.Background()
	b := New(agentcaddy.NewMockClient())
	if err := b.EnsureServer(ctx); err != nil {
		t.Fatalf("EnsureServer error: %v", err)
	}
	if err := b.Validate(ctx); err != nil {
		t.Fatalf("Validate error: %v", err)
	}
}

func TestBackend_InstallCerts_noop(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	if err := b.InstallCerts(context.Background(), []proxy.CertBundle{{Host: "x.example.com"}}); err != nil {
		t.Fatalf("InstallCerts returned error: %v, want nil (no-op this phase)", err)
	}
}

// TestBackend_satisfiesProxyInterface is a compile-time guard that the backend
// implements proxy.Proxy.
func TestBackend_satisfiesProxyInterface(t *testing.T) {
	var _ proxy.Proxy = New(agentcaddy.NewMockClient())
}

// TestFactory_registered verifies the init()-registered factory builds a backend
// via the registry, mirroring the DNS provider pattern.
func TestFactory_registered(t *testing.T) {
	p, err := proxy.Get("caddy", proxy.Config{Type: "caddy", AdminPort: 2019})
	if err != nil {
		t.Fatalf("proxy.Get(caddy) error: %v", err)
	}
	if p.Info().Kind != proxy.Kind("caddy") {
		t.Fatalf("registered backend Info().Kind = %q, want caddy", p.Info().Kind)
	}
}

// TestBackend_InstallCerts_writesBundleEncrypted verifies InstallCerts writes the
// pushed bundle into the configured cert store, encrypting the key at rest (§7).
func TestBackend_InstallCerts_writesBundleEncrypted(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))

	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n")
	err = b.InstallCerts(context.Background(), []proxy.CertBundle{{
		Host:    "app.example.com",
		CertPEM: []byte("CERTDATA"),
		KeyPEM:  keyPEM,
	}})
	if err != nil {
		t.Fatalf("InstallCerts: %v", err)
	}

	// Key on disk must be ciphertext, but ReadKey round-trips to plaintext.
	store := certstore.New(dir, key)
	got, err := store.ReadKey("app.example.com")
	if err != nil {
		t.Fatalf("ReadKey: %v", err)
	}
	if string(got) != string(keyPEM) {
		t.Errorf("installed key = %q, want original", got)
	}
	onDisk, _ := os.ReadFile(filepath.Join(dir, "app.example.com.key.enc"))
	if bytes.Contains(onDisk, []byte("secret")) {
		t.Error("private key must not be stored in plaintext")
	}
}

// TestBackend_InstallCerts_noStore_isNoop verifies that without a cert store
// InstallCerts is a logged no-op (self-ACME fallback applies), never an error
// (invariant #4).
func TestBackend_InstallCerts_noStore_isNoop(t *testing.T) {
	b := New(agentcaddy.NewMockClient())
	if err := b.InstallCerts(context.Background(), []proxy.CertBundle{{
		Host: "app.example.com", CertPEM: []byte("c"), KeyPEM: []byte("k"),
	}}); err != nil {
		t.Fatalf("InstallCerts with no store should be a no-op, got %v", err)
	}
}

// TestBackend_InstallCerts_empty_isNoop verifies an empty bundle list is a no-op.
func TestBackend_InstallCerts_empty_isNoop(t *testing.T) {
	dir := t.TempDir()
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, nil))
	if err := b.InstallCerts(context.Background(), nil); err != nil {
		t.Fatalf("InstallCerts(nil) should be a no-op, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Error("no certs should have been written for an empty push")
	}
}

// readTLSMock pulls the mock client's recorded tls strategy back out via the
// admin-API config dump so the backend's EnsureServerTLS can be asserted without
// a real Caddy. The mock client stashes the load_files and automatic_https blobs
// under fixed keys.
func readTLSMock(t *testing.T, b *Backend) (loadFiles []caddygen.LoadFile, auto caddygen.AutomaticHTTPS) {
	t.Helper()
	cfg, err := b.GetConfig(context.Background())
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	var parsed struct {
		LoadFiles      json.RawMessage `json:"tls_load_files"`
		AutomaticHTTPS json.RawMessage `json:"automatic_https"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("unmarshal mock config: %v", err)
	}
	if len(parsed.LoadFiles) > 0 {
		if err := json.Unmarshal(parsed.LoadFiles, &loadFiles); err != nil {
			t.Fatalf("unmarshal load_files: %v", err)
		}
	}
	if len(parsed.AutomaticHTTPS) > 0 {
		if err := json.Unmarshal(parsed.AutomaticHTTPS, &auto); err != nil {
			t.Fatalf("unmarshal automatic_https: %v", err)
		}
	}
	return loadFiles, auto
}

// With no provided cert left (last central domain removed, or its cert not
// installed yet) the backend must send an empty load_files list: Caddy refuses
// null, and the empty list unloads earlier certs.
func TestBackend_EnsureServerTLS_noCertsSendsEmptyList(t *testing.T) {
	for name, intents := range map[string][]proxy.TLSIntent{
		"no hosts":           nil,
		"cert not installed": {{Host: "app.example.com", Policy: proxymodel.TLSPolicyCentral}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			key, err := crypto.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))
			if err := b.EnsureServerTLS(context.Background(), intents); err != nil {
				t.Fatalf("EnsureServerTLS: %v", err)
			}
			cfg, err := b.GetConfig(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				LoadFiles json.RawMessage `json:"tls_load_files"`
			}
			if err := json.Unmarshal(cfg, &parsed); err != nil {
				t.Fatal(err)
			}
			if string(parsed.LoadFiles) != "[]" {
				t.Errorf("load_files = %s, want []", parsed.LoadFiles)
			}
		})
	}
}

// Render puts a non-standard HTTPS port into the force-HTTPS redirect.
func TestBackend_Render_forceHTTPSUsesHTTPSPort(t *testing.T) {
	route := proxymodel.Route{
		Host:       "app.example.com",
		Upstream:   proxymodel.Upstream{Addr: "10.0.0.5", Port: 8080},
		ForceHTTPS: true,
	}
	for _, tt := range []struct {
		port int
		want string
	}{
		{0, `"https://{http.request.host}{http.request.uri}"`},
		{18443, `"https://{http.request.host}:18443{http.request.uri}"`},
	} {
		b := New(agentcaddy.NewMockClient().WithListen("", 0, tt.port))
		art, err := b.Render(context.Background(), route)
		if err != nil {
			t.Fatalf("Render: %v", err)
		}
		if !bytes.Contains([]byte(art.Content), []byte(tt.want)) {
			t.Errorf("https port %d: content lacks %s:\n%s", tt.port, tt.want, art.Content)
		}
	}
}

// TestBackend_EnsureServerTLS_providedCert verifies the central path: an
// installed cert is loaded into the tls app and automatic_https is disabled
// wholesale (§7, built-in Caddy on provided certs).
func TestBackend_EnsureServerTLS_providedCert(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))

	if err := b.InstallCerts(context.Background(), []proxy.CertBundle{{
		Host:    "app.example.com",
		CertPEM: []byte("CERTDATA"),
		KeyPEM:  []byte("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n"),
	}}); err != nil {
		t.Fatalf("InstallCerts: %v", err)
	}

	if err := b.EnsureServerTLS(context.Background(), []proxy.TLSIntent{
		{Host: "app.example.com", Policy: proxymodel.TLSPolicyCentral},
	}); err != nil {
		t.Fatalf("EnsureServerTLS: %v", err)
	}

	loadFiles, auto := readTLSMock(t, b)
	if len(loadFiles) != 1 {
		t.Fatalf("expected 1 loaded cert, got %d", len(loadFiles))
	}
	if loadFiles[0].Certificate == "" || loadFiles[0].Key == "" {
		t.Errorf("load file paths must be set, got %+v", loadFiles[0])
	}
	// The materialized key path must exist and be readable plaintext.
	if _, err := os.Stat(loadFiles[0].Key); err != nil {
		t.Errorf("materialized key path not readable: %v", err)
	}
	if !auto.Disable {
		t.Errorf("automatic_https should be disabled for an all-provided fleet, got %+v", auto)
	}
}

// TestBackend_EnsureServerTLS_selfACMEFallback verifies the fallback path: a
// self-acme host loads no cert and keeps automatic_https enabled (§7).
func TestBackend_EnsureServerTLS_selfACMEFallback(t *testing.T) {
	b := New(agentcaddy.NewMockClient())

	if err := b.EnsureServerTLS(context.Background(), []proxy.TLSIntent{
		{Host: "fallback.example.com", Policy: proxymodel.TLSPolicySelfACME},
	}); err != nil {
		t.Fatalf("EnsureServerTLS: %v", err)
	}

	loadFiles, auto := readTLSMock(t, b)
	if len(loadFiles) != 0 {
		t.Errorf("self-acme host must load no provided cert, got %d", len(loadFiles))
	}
	if auto.Disable {
		t.Error("automatic_https must stay enabled for a self-acme host")
	}
	if len(auto.Skip) != 0 {
		t.Errorf("self-acme host must not be skipped, got skip=%v", auto.Skip)
	}
}

// TestBackend_EnsureServerTLS_mixed verifies coexistence: a provided host is
// loaded + skipped from ACME while a self-acme host keeps managed certs (§7).
func TestBackend_EnsureServerTLS_mixed(t *testing.T) {
	dir := t.TempDir()
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, nil))

	if err := b.InstallCerts(context.Background(), []proxy.CertBundle{{
		Host: "provided.example.com", CertPEM: []byte("C"), KeyPEM: []byte("K"),
	}}); err != nil {
		t.Fatalf("InstallCerts: %v", err)
	}

	if err := b.EnsureServerTLS(context.Background(), []proxy.TLSIntent{
		{Host: "provided.example.com", Policy: proxymodel.TLSPolicyCentral},
		{Host: "acme.example.com", Policy: proxymodel.TLSPolicySelfACME},
	}); err != nil {
		t.Fatalf("EnsureServerTLS: %v", err)
	}

	loadFiles, auto := readTLSMock(t, b)
	if len(loadFiles) != 1 {
		t.Fatalf("expected provided host loaded, got %d", len(loadFiles))
	}
	if auto.Disable {
		t.Error("automatic_https must stay enabled while a self-acme host exists")
	}
	if len(auto.Skip) != 1 || auto.Skip[0] != "provided.example.com" {
		t.Errorf("provided host must be skipped from ACME, got skip=%v", auto.Skip)
	}
}

// TestBackend_EnsureServerTLS_certMissing verifies a central host whose cert is
// not yet installed is dropped from load_files but still skipped from ACME, and
// the apply does not fail (invariant #4).
func TestBackend_EnsureServerTLS_certMissing(t *testing.T) {
	dir := t.TempDir()
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, nil))

	if err := b.EnsureServerTLS(context.Background(), []proxy.TLSIntent{
		{Host: "nocert.example.com", Policy: proxymodel.TLSPolicyCentral},
	}); err != nil {
		t.Fatalf("EnsureServerTLS should not fail on a missing cert, got %v", err)
	}

	loadFiles, auto := readTLSMock(t, b)
	if len(loadFiles) != 0 {
		t.Errorf("missing cert must not be loaded, got %d", len(loadFiles))
	}
	// Sole host, all paths empty → treated as provided → ACME disabled.
	if !auto.Disable {
		t.Errorf("a lone central host must still disable ACME, got %+v", auto)
	}
}

// installAndMaterialize installs a central cert bundle for host and then calls
// CertPaths to decrypt the at-rest key into a sibling .key.plain, so every
// artifact (.crt, .key.enc, .key.plain) exists on disk and the cert-scrub paths
// have something to remove. It returns the absolute paths that must be gone after
// a Remove/RemoveRoute/Prune.
func installAndMaterialize(t *testing.T, b *Backend, dir, host string) []string {
	t.Helper()
	keyPEM := []byte("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n")
	if err := b.InstallCerts(context.Background(), []proxy.CertBundle{{
		Host:    host,
		CertPEM: []byte("CERTDATA"),
		KeyPEM:  keyPEM,
	}}); err != nil {
		t.Fatalf("InstallCerts: %v", err)
	}
	// Materialize the decrypted plaintext key (.key.plain) the proxy would read.
	if _, err := b.certs.CertPaths(host); err != nil {
		t.Fatalf("CertPaths: %v", err)
	}
	base := certstore.SanitizeHost(host)
	want := []string{
		filepath.Join(dir, base+".crt"),
		filepath.Join(dir, base+".key.enc"),
		filepath.Join(dir, base+".key.plain"),
	}
	for _, p := range want {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("setup: expected artifact %q to exist: %v", p, err)
		}
	}
	return want
}

// assertArtifactsGone fails if any of the given cert-store paths still exist.
func assertArtifactsGone(t *testing.T, paths []string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("cert artifact %q must be gone after removal, stat err = %v", p, err)
		}
	}
}

// TestBackend_Remove_scrubsCertArtifacts proves the regression: removing a Caddy
// route via Remove also scrubs the host's centrally-issued cert/key material
// (incl. the decrypted .key.plain) so a removed domain leaves no private key on
// disk. Before round 1 the Caddy backend only touched the admin API and leaked
// these files.
func TestBackend_Remove_scrubsCertArtifacts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))

	art, _ := b.Render(ctx, sampleRoute())
	if err := b.Apply(ctx, []proxy.Artifact{art}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	artifacts := installAndMaterialize(t, b, dir, sampleRoute().Host)

	if err := b.Remove(ctx, art.Target); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	assertArtifactsGone(t, artifacts)

	// Route itself is gone too (existing behavior must hold).
	managed, err := b.ReadManaged(ctx)
	if err != nil {
		t.Fatalf("ReadManaged: %v", err)
	}
	if len(managed) != 0 {
		t.Fatalf("after Remove, ReadManaged returned %d artifacts, want 0", len(managed))
	}
}

// TestBackend_RemoveRoute_scrubsCertArtifacts proves the per-domain admin-API
// route-delete endpoint also scrubs the route's host cert/key material.
func TestBackend_RemoveRoute_scrubsCertArtifacts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))

	art, _ := b.Render(ctx, sampleRoute())
	if err := b.Apply(ctx, []proxy.Artifact{art}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	artifacts := installAndMaterialize(t, b, dir, sampleRoute().Host)

	if err := b.RemoveRoute(ctx, routeIDFromTarget(art.Target.Path)); err != nil {
		t.Fatalf("RemoveRoute: %v", err)
	}
	assertArtifactsGone(t, artifacts)
}

// TestBackend_Prune_scrubsOrphanedCertArtifacts proves Prune scrubs the cert
// material of a host whose route is no longer in the desired (keep) set, while
// leaving a kept host's artifacts intact.
func TestBackend_Prune_scrubsOrphanedCertArtifacts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	b := New(agentcaddy.NewMockClient()).WithCertStore(certstore.New(dir, key))

	keepRoute := sampleRoute()
	keepRoute.Host = "keep.example.com"
	keepArt, _ := b.Render(ctx, keepRoute)

	orphanRoute := sampleRoute()
	orphanRoute.Host = "orphan.example.com"
	orphanArt, _ := b.Render(ctx, orphanRoute)

	if err := b.Apply(ctx, []proxy.Artifact{keepArt, orphanArt}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	keepArtifacts := installAndMaterialize(t, b, dir, keepRoute.Host)
	orphanArtifacts := installAndMaterialize(t, b, dir, orphanRoute.Host)

	// Keep only the keep route; the orphan's host cert material must be scrubbed.
	n, err := b.Prune(ctx, []proxy.Target{keepArt.Target})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("Prune scrubbed %d hosts, want 1", n)
	}
	assertArtifactsGone(t, orphanArtifacts)
	for _, p := range keepArtifacts {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("kept host artifact %q must survive prune: %v", p, err)
		}
	}
}

// TestBackend_Remove_noCertStore_stillRemovesRoute verifies the scrub is a safe
// no-op when no cert store is configured (Remove must still delete the route).
func TestBackend_Remove_noCertStore_stillRemovesRoute(t *testing.T) {
	ctx := context.Background()
	b := New(agentcaddy.NewMockClient())

	art, _ := b.Render(ctx, sampleRoute())
	if err := b.Apply(ctx, []proxy.Artifact{art}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := b.Remove(ctx, art.Target); err != nil {
		t.Fatalf("Remove with no cert store: %v", err)
	}
	managed, _ := b.ReadManaged(ctx)
	if len(managed) != 0 {
		t.Fatalf("after Remove, ReadManaged returned %d artifacts, want 0", len(managed))
	}
}

// TestHostFromRoute is a table test for the host-matcher extraction helper that
// recovers a route's FQDN (the cert-store key) from its live JSON.
func TestHostFromRoute(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"single host", `{"@id":"domain-app","match":[{"host":["app.example.com"]}]}`, "app.example.com"},
		{"first of many", `{"match":[{"host":["a.example.com","b.example.com"]}]}`, "a.example.com"},
		{"no match", `{"@id":"x"}`, ""},
		{"empty host list", `{"match":[{"host":[]}]}`, ""},
		{"malformed json", `{not json`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hostFromRoute(json.RawMessage(tt.raw)); got != tt.want {
				t.Errorf("hostFromRoute(%s) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

// TestBackend_Capabilities_clientIP: a live Caddy advertises ClientIPHeader
// only with the client_ip matcher (Caddy 2.7+); the in-memory Caddy of a
// dry-run agent always does.
func TestBackend_Capabilities_clientIP(t *testing.T) {
	withMatcher := func(context.Context) ([]string, error) { return []string{clientIPMatcherModule}, nil }
	without := func(context.Context) ([]string, error) { return []string{"http.matchers.remote_ip"}, nil }

	live := New(&agentcaddy.Client{})
	live.listModules = withMatcher
	if !live.Capabilities().ClientIPHeader {
		t.Error("live caddy with client_ip matcher: ClientIPHeader false")
	}
	live.listModules = without
	if live.Capabilities().ClientIPHeader {
		t.Error("live caddy without client_ip matcher: ClientIPHeader true")
	}
	mock := New(agentcaddy.NewMockClient())
	mock.listModules = without
	if !mock.Capabilities().ClientIPHeader {
		t.Error("mock caddy: ClientIPHeader false")
	}
}

// TestBackend_EnsureServerClientIP sets srv0's keys from the routes with
// ClientIP and removes them once no route has one.
func TestBackend_EnsureServerClientIP(t *testing.T) {
	client := agentcaddy.NewMockClient()
	b := New(client)
	ctx := context.Background()
	routes := []proxymodel.Route{
		{Host: "a.example.com"},
		{Host: "b.example.com", ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceTunnel}},
	}
	if err := b.EnsureServerClientIP(ctx, routes); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]json.RawMessage
	raw, _ := client.GetConfig(ctx)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if string(cfg["client_ip_headers"]) != `["CF-Connecting-IP"]` || !strings.Contains(string(cfg["trusted_proxies"]), `"127.0.0.1/32"`) {
		t.Fatalf("server config = %s", raw)
	}
	if err := b.EnsureServerClientIP(ctx, routes[:1]); err != nil {
		t.Fatal(err)
	}
	raw, _ = client.GetConfig(ctx)
	if strings.Contains(string(raw), "trusted_proxies") || strings.Contains(string(raw), "client_ip_headers") {
		t.Fatalf("keys left after the last ClientIP route went: %s", raw)
	}
}

func TestCapabilitiesEngineVersion(t *testing.T) {
	calls := 0
	b := New(agentcaddy.NewClient(2019))
	b.listModules = func(context.Context) ([]string, error) { return nil, nil }
	b.readVersion = func(context.Context) (string, error) { calls++; return "2.6.2", nil }
	if got := b.Capabilities().EngineVersion; got != "2.6.2" {
		t.Fatalf("EngineVersion = %q", got)
	}
	_ = b.Capabilities()
	if calls != 1 {
		t.Fatalf("version read %d times, want once", calls)
	}
	if got := New(agentcaddy.NewMockClient()).Capabilities().EngineVersion; got != "" {
		t.Fatalf("mock client reported version %q", got)
	}
}

func TestEngineVersionRetriesAfterFailedRead(t *testing.T) {
	fail := true
	b := New(agentcaddy.NewClient(2019))
	b.listModules = func(context.Context) ([]string, error) { return nil, nil }
	b.readVersion = func(context.Context) (string, error) {
		if fail {
			return "", context.DeadlineExceeded
		}
		return "2.8.4", nil
	}
	if got := b.Capabilities().EngineVersion; got != "" {
		t.Fatalf("failed read reported %q", got)
	}
	fail = false
	if got := b.Capabilities().EngineVersion; got != "2.8.4" {
		t.Fatalf("version after a failed read = %q, want a retry", got)
	}
}
