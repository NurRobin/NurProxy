//go:build integration

package caddygen

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const maintenancePageHTML = "<!doctype html><p>nurproxy-maintenance</p>\n"

// TestIntegration_caddyOptionsTogether loads routes that combine a custom
// error page with the options whose handlers fail on their own (password,
// body limit), IP lists and maintenance into a real Caddy, next to hosts with
// colliding names and an HTTPS upstream that answers with the Host it got.
func TestIntegration_caddyOptionsTogether(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	auth := &proxymodel.BasicAuth{Username: "u", PasswordHash: string(hash)}
	page := &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest(errorPageHTML)}
	maintenance := func(allow ...string) *proxymodel.Maintenance {
		return &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest(maintenancePageHTML), Allow: allow}
	}
	everyone := []string{"0.0.0.0/0", "::/0"}
	up := proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081}
	down := proxymodel.Upstream{Addr: "127.0.0.1", Port: 8099}
	secure := proxymodel.Upstream{Addr: "127.0.0.1", Port: 8443, Scheme: proxymodel.SchemeHTTPS}
	named := func(name string) map[string]string { return map[string]string{"X-Route": name} }

	// A manual config from before colliding hosts got their own @id.
	oldManual, err := GenerateRouteWith(proxymodel.Route{Host: "*.old.example.com", Upstream: up, ResponseHeaders: named("old-wildcard"),
		TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}}, RouteOptions{LegacyRouteID: true})
	if err != nil {
		t.Fatal(err)
	}

	routes := []proxymodel.Route{
		// Catch-alls first, as the orchestrator may send them.
		{Host: "*.example.com", Upstream: up, ResponseHeaders: named("wildcard")},
		{Host: "example.com", Upstream: up, ResponseHeaders: named("apex")},
		{Host: "*.old.example.com", Raw: proxymodel.RawConfig{Backend: backendCaddy, Content: string(oldManual)}},
		{Host: "old.example.com", Upstream: up, ResponseHeaders: named("old-apex")},
		{Host: "a-b.example.com", Upstream: up, ResponseHeaders: named("dash")},
		{Host: "a.b.example.com", Upstream: up, ResponseHeaders: named("dot")},
		{Host: "auth.example.com", Upstream: up, BasicAuth: auth, ErrorPage: page},
		{Host: "body.example.com", Upstream: up, MaxBodySize: "1k", ErrorPage: page},
		{Host: "bodyplain.example.com", Upstream: up, MaxBodySize: "1KB"},
		{Host: "down.example.com", Upstream: down, ErrorPage: page},
		{Host: "blocked.example.com", Upstream: down, BasicAuth: auth, MaxBodySize: "1k", ErrorPage: page, Maintenance: maintenance(), IPBlocklist: everyone},
		{Host: "outside.example.com", Upstream: down, BasicAuth: auth, MaxBodySize: "1k", ErrorPage: page, Maintenance: maintenance(), IPAllowlist: []string{"192.0.2.1"}},
		{Host: "closed.example.com", Upstream: down, BasicAuth: auth, MaxBodySize: "1k", ErrorPage: page, Maintenance: maintenance(), IPAllowlist: everyone},
		{Host: "tester.example.com", Upstream: down, BasicAuth: auth, MaxBodySize: "1k", ErrorPage: page, Maintenance: maintenance(everyone...), IPAllowlist: everyone},
		{Host: "secure.example.com", Upstream: secure},
		{Host: "ownhost.example.com", Upstream: secure, RequestHeaders: map[string]string{"host": "backend.example.net"}},
		{Host: "securepath.example.com", Upstream: up, PathRoutes: []proxymodel.PathRoute{{Match: proxymodel.PathMatchPrefix, Path: "/s", Upstream: secure}}},
	}
	slices.SortStableFunc(routes, func(a, b proxymodel.Route) int {
		switch wa, wb := IsWildcardHost(a.Host), IsWildcardHost(b.Host); {
		case wa == wb:
			return 0
		case wa:
			return 1
		}
		return -1
	})
	var rendered []json.RawMessage
	for _, r := range routes {
		r.TLS = proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}
		raw, err := GenerateRouteWith(r, RouteOptions{ErrorPagePath: "/conf/errorpage-error.html", MaintenancePagePath: "/conf/errorpage-maintenance.html"})
		if err != nil {
			t.Fatalf("%s: %v", r.Host, err)
		}
		rendered = append(rendered, raw)
	}

	echo := func(listen string) map[string]any {
		return map[string]any{
			"listen": []string{listen},
			"routes": []any{map[string]any{"handle": []any{map[string]any{
				"handler": "static_response", "status_code": 200, "body": "host={http.request.hostport}",
			}}}},
			"automatic_https": map[string]any{"disable": true},
		}
	}
	secureServer := echo("127.0.0.1:8443")
	secureServer["tls_connection_policies"] = []any{map[string]any{}}
	config, err := json.MarshalIndent(map[string]any{"apps": map[string]any{
		"http": map[string]any{"servers": map[string]any{
			"proxy": map[string]any{
				"listen":          []string{":80"},
				"routes":          rendered,
				"automatic_https": map[string]any{"disable": true},
			},
			"up":     echo("127.0.0.1:8081"),
			"secure": secureServer,
		}},
		"tls": map[string]any{"certificates": map[string]any{"load_files": []LoadFile{{Certificate: "/conf/up.crt", Key: "/conf/up.key"}}}},
	}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cert, key := loopbackCert(t)
	for name, content := range map[string]string{
		"caddy.json":                 string(config),
		"errorpage-error.html":       errorPageHTML,
		"errorpage-maintenance.html": maintenancePageHTML,
		"up.crt":                     cert,
		"up.key":                     key,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Trusting only the upstream's certificate keeps Caddy's verification on.
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "-p", "127.0.0.1::80", "-e", "SSL_CERT_FILE=/conf/up.crt",
		"-v", dir+":/conf:ro", caddyImage, "caddy", "run", "--config", "/conf/caddy.json").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })
	if out, err := exec.CommandContext(ctx, "docker", "exec", container, "caddy", "validate", "--config", "/conf/caddy.json").CombinedOutput(); err != nil {
		logs, _ := exec.CommandContext(ctx, "docker", "logs", container).CombinedOutput()
		t.Fatalf("caddy validate: %v\n%s\n%s\n--- config ---\n%s", err, out, logs, config)
	}
	addr := publishedAddr(ctx, t, container)
	waitForProxy(t, addr, "example.com")

	const big, small = 2048, 100
	tests := []struct {
		name    string
		host    string
		path    string
		post    int // body size of a POST, 0 for GET
		login   bool
		headers map[string]string
		status  int
		body    string
		header  string // "Name: value" the response must carry
	}{
		{name: "missing password", host: "auth.example.com", status: 401, header: `Www-Authenticate: Basic realm="restricted"`},
		{name: "password", host: "auth.example.com", login: true, status: 200, body: "host=auth.example.com"},
		{name: "body over the limit with a page", host: "body.example.com", post: big, status: 413},
		{name: "body within the limit", host: "body.example.com", post: small, status: 200, body: "host=body.example.com"},
		{name: "body over the limit without a page", host: "bodyplain.example.com", post: big, status: 413},
		{name: "upstream down", host: "down.example.com", status: 502, body: errorPageHTML},
		{name: "upstream down, POST", host: "down.example.com", post: small, status: 502, body: errorPageHTML},
		{name: "upstream down, conditional", host: "down.example.com", headers: map[string]string{"If-Modified-Since": time.Now().Add(24 * time.Hour).UTC().Format(http.TimeFormat)}, status: 502, body: errorPageHTML},
		{name: "upstream down, range", host: "down.example.com", headers: map[string]string{"Range": "bytes=0-3"}, status: 502, body: errorPageHTML},

		{name: "blocked before everything", host: "blocked.example.com", login: true, post: big, status: 403, body: "Forbidden"},
		{name: "not allowed before everything", host: "outside.example.com", login: true, post: big, status: 403, body: "Forbidden"},
		{name: "maintenance before the password", host: "closed.example.com", post: big, status: 503, body: maintenancePageHTML},
		{name: "let through, no password", host: "tester.example.com", status: 401, header: `Www-Authenticate: Basic realm="restricted"`},
		{name: "let through, too large", host: "tester.example.com", login: true, post: big, status: 413},
		{name: "let through, upstream down", host: "tester.example.com", login: true, status: 502, body: errorPageHTML},

		{name: "apex", host: "example.com", status: 200, header: "X-Route: apex"},
		{name: "catch-all", host: "other.example.com", status: 200, header: "X-Route: wildcard"},
		{name: "apex next to an old manual catch-all", host: "old.example.com", status: 200, header: "X-Route: old-apex"},
		{name: "old manual catch-all", host: "x.old.example.com", status: 200, header: "X-Route: old-wildcard"},
		{name: "host with a dash", host: "a-b.example.com", status: 200, header: "X-Route: dash"},
		{name: "host with a dot", host: "a.b.example.com", status: 200, header: "X-Route: dot"},

		{name: "https upstream gets the visitor's host", host: "secure.example.com", status: 200, body: "host=secure.example.com"},
		{name: "own host header wins", host: "ownhost.example.com", status: 200, body: "host=backend.example.net"},
		{name: "https path route", host: "securepath.example.com", path: "s/x", status: 200, body: "host=securepath.example.com"},
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, body := http.MethodGet, io.Reader(nil)
			if tt.post > 0 {
				method, body = http.MethodPost, strings.NewReader(strings.Repeat("x", tt.post))
			}
			req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+"/"+tt.path, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tt.host
			if tt.login {
				req.SetBasicAuth("u", "secret")
			}
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tt.status || (tt.body != "" && string(got) != tt.body) {
				t.Errorf("%s %s = %d %q, want %d %q", method, tt.host, resp.StatusCode, got, tt.status, tt.body)
			}
			if name, value, ok := strings.Cut(tt.header, ": "); ok && resp.Header.Get(name) != value {
				t.Errorf("%s = %q, want %q", name, resp.Header.Get(name), value)
			}
		})
	}
}

// loopbackCert returns a self-signed certificate for 127.0.0.1 and its key.
func loopbackCert(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
