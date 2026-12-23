package main

import (
	"net/http"
	"net/http/httptest"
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
