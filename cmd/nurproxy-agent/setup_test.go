package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/shared/install"
)

func TestProbeOrchestrator(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()

	tests := []struct {
		name     string
		url      string
		wantOK   bool
		wantText string
	}{
		{name: "any HTTP answer counts as reachable", url: up.URL, wantOK: true, wantText: "✓ reached"},
		{name: "refused connection warns and continues", url: downURL, wantOK: false, wantText: "reachable FROM THIS machine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			ok := probeOrchestrator(&out, &http.Client{Timeout: 2 * time.Second}, tt.url)
			if ok != tt.wantOK {
				t.Fatalf("probeOrchestrator() = %v, want %v", ok, tt.wantOK)
			}
			if !strings.Contains(out.String(), tt.wantText) {
				t.Fatalf("output %q does not contain %q", out.String(), tt.wantText)
			}
		})
	}
}

func TestPrintApproveHintNamesTheDashboard(t *testing.T) {
	var out strings.Builder
	printApproveHint(&out)
	if !strings.Contains(out.String(), "approve") || !strings.Contains(out.String(), "dashboard") {
		t.Fatalf("hint %q does not point to approving in the dashboard", out.String())
	}
}

func TestAgentServiceWithoutProxyKeepsUnit(t *testing.T) {
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	svc, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if svc.EnvFile != "" || svc.Env != nil {
		t.Fatalf("agent unit without --proxy got EnvFile=%q Env=%v", svc.EnvFile, svc.Env)
	}
	if unit := install.RenderUnit(svc); strings.Contains(unit, "EnvironmentFile=") || strings.Contains(unit, "PROXY") {
		t.Errorf("unit without --proxy mentions an environment:\n%s", unit)
	}
}

func TestAgentServiceWithProxyGetsEnvFile(t *testing.T) {
	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	svc, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", proxyEnv)
	if err != nil {
		t.Fatal(err)
	}
	if svc.EnvFile != agentEnvFile {
		t.Errorf("EnvFile = %q, want %q", svc.EnvFile, agentEnvFile)
	}
	if !strings.Contains(install.RenderUnit(svc), "EnvironmentFile="+agentEnvFile+"\n") {
		t.Errorf("unit does not read %s:\n%s", agentEnvFile, install.RenderUnit(svc))
	}
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\n"
	if got := install.RenderEnv(svc.Env); got != want {
		t.Errorf("env file = %q, want %q", got, want)
	}
}

func TestSetupEnvAddsProxy(t *testing.T) {
	if got := setupEnv("https://np.example.com", "edge1.example.com", nil); len(got) != 2 {
		t.Errorf("setupEnv without proxy = %v, want only NP_ORCHESTRATOR and NP_FQDN", got)
	}
	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	got := install.RenderEnv(setupEnv("https://np.example.com", "edge1.example.com", proxyEnv))
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\nNP_FQDN=edge1.example.com\nNP_ORCHESTRATOR=https://np.example.com\n"
	if got != want {
		t.Errorf("agent.env = %q, want %q", got, want)
	}
}

func TestProbeClientUsesGivenProxy(t *testing.T) {
	var proxied string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = r.URL.String()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	proxyEnv, err := install.ProxyEnv(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if !probeOrchestrator(&out, probeClient(proxyEnv), "http://orchestrator.example.test/") {
		t.Fatalf("probe through the proxy failed: %s", out.String())
	}
	if proxied != "http://orchestrator.example.test/" {
		t.Errorf("proxy saw %q, want the orchestrator URL", proxied)
	}

	// Loopback stays direct, as NO_PROXY says.
	proxied = ""
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer direct.Close()
	if !probeOrchestrator(&out, probeClient(proxyEnv), direct.URL) {
		t.Fatalf("direct loopback probe failed: %s", out.String())
	}
	if proxied != "" {
		t.Errorf("loopback probe went through the proxy: %q", proxied)
	}
}

func TestUnitReadsEnvFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	plain, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, unit string
		want       bool
	}{
		{"install without --proxy", install.RenderUnit(plain), false},
		{"packaged unit", "[Service]\nEnvironmentFile=" + agentEnvFile + "\nExecStart=/usr/bin/nurproxy-agent\n", true},
		{"optional env file", "[Service]\nEnvironmentFile=-" + agentEnvFile + "\n", true},
		{"other env file", "[Service]\nEnvironmentFile=/etc/other.env\n", false},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := write(fmt.Sprintf("unit%d.service", i), tt.unit)
			if got := unitReadsEnvFile(p, agentEnvFile); got != tt.want {
				t.Errorf("unitReadsEnvFile = %v, want %v", got, tt.want)
			}
		})
	}
	if unitReadsEnvFile(filepath.Join(dir, "missing.service"), agentEnvFile) {
		t.Error("a missing unit reads the env file")
	}
}

func TestWarnDroppedProxy(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(envFile, []byte("HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost\nNP_FQDN=edge1.example.com\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	warnDroppedProxy(&out, envFile, nil)
	if !strings.Contains(out.String(), "HTTPS_PROXY, HTTP_PROXY, NO_PROXY") || !strings.Contains(out.String(), "--proxy") {
		t.Errorf("no warning about the dropped proxy: %q", out.String())
	}
	if strings.Contains(out.String(), "proxy.example.com") {
		t.Errorf("warning repeats the proxy URL (may carry credentials): %q", out.String())
	}

	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	warnDroppedProxy(&out, envFile, proxyEnv)
	warnDroppedProxy(&out, filepath.Join(t.TempDir(), "missing.env"), nil)
	if out.Len() != 0 {
		t.Errorf("unexpected warning: %q", out.String())
	}
}

func TestUninstallServicePurgesEnvFileWithoutPackage(t *testing.T) {
	if got := uninstallService("/var/lib/nurproxy-agent", false).EnvFile; got != agentEnvFile {
		t.Errorf("manual install: EnvFile = %q, want %q so --purge removes it", got, agentEnvFile)
	}
	if got := uninstallService("/var/lib/nurproxy-agent", true).EnvFile; got != "" {
		t.Errorf("packaged install: EnvFile = %q, want it left to the package", got)
	}
}

// TestInstalledUnitPathFollowsSystemdPrecedence guards that setup checks the
// unit systemd actually loads: one in /etc/systemd/system shadows the packaged
// unit, so a proxy check against the packaged one would pass while the running
// unit never reads agent.env.
func TestInstalledUnitPathFollowsSystemdPrecedence(t *testing.T) {
	if unitSearchPaths[0] != "/etc/systemd/system/nurproxy-agent.service" {
		t.Fatalf("unitSearchPaths starts with %s, want the /etc/systemd/system unit", unitSearchPaths[0])
	}
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc.service")
	pkg := filepath.Join(dir, "pkg.service")
	paths := []string{etc, pkg}
	if got := firstExisting(paths); got != "" {
		t.Errorf("firstExisting with no files = %q, want empty", got)
	}
	for _, p := range []string{pkg, etc} {
		if err := os.WriteFile(p, []byte("[Service]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := firstExisting(paths); got != etc {
		t.Errorf("firstExisting = %q, want the shadowing unit %q", got, etc)
	}
	if err := os.Remove(etc); err != nil {
		t.Fatal(err)
	}
	if got := firstExisting(paths); got != pkg {
		t.Errorf("firstExisting = %q, want the packaged unit %q", got, pkg)
	}
}
