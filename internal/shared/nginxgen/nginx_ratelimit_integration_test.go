//go:build integration

package nginxgen

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestIntegration_nginxAcceptsRateLimitsOfSimilarHosts: hosts that differ only
// in punctuation or a wildcard must not declare the same limit_req zone, which
// fails `nginx -t` and with it every change on the agent.
func TestIntegration_nginxAcceptsRateLimitsOfSimilarHosts(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var conf strings.Builder
	conf.WriteString("events {}\nhttp {\n")
	for i, host := range []string{"example.com", "*.example.com", "a-b.example.com", "a.b.example.com"} {
		res, err := Render(Input{Route: proxymodel.Route{
			Host:      host,
			Upstream:  proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081},
			TLS:       proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
			RateLimit: proxymodel.RateLimit{RequestsPerSecond: float64(i + 1)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		conf.WriteString(res.HTTPPreamble + res.Server)
	}
	conf.WriteString("}\n")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "-v", dir+":/conf:ro",
		"--entrypoint", "nginx", nginxImage, "-t", "-c", "/conf/nginx.conf").CombinedOutput(); err != nil {
		t.Fatalf("nginx -t: %v\n%s\n--- config ---\n%s", err, out, conf.String())
	}
}
