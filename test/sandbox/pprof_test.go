//go:build sandbox

package sandbox

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSandboxPprof boots the orchestrator and an agent with NP_PPROF_ADDR on
// loopback and checks that both serve pprof there and nowhere else, that a
// non-loopback address stops either binary at startup, and that /metrics
// carries the Go runtime and process metrics.
func TestSandboxPprof(t *testing.T) {
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	dataRoot := t.TempDir()
	orchPort, orchPprof, agentPprof := freePort(t), freePort(t), freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", orchPort)

	orch := startProcess(t, bin.orch,
		[]string{"-port", fmt.Sprint(orchPort), "-data-dir", filepath.Join(dataRoot, "orch")},
		"NP_DRY_RUN=true", fmt.Sprintf("NP_PPROF_ADDR=127.0.0.1:%d", orchPprof))
	defer orch.stop()
	waitFor(t, 60*time.Second, func() bool { return httpOK(base + "/api/v1/health") })

	agent := startProcess(t, bin.agent,
		[]string{"-dry-run", "-orchestrator", base, "-fqdn", "edge1.sandbox.test",
			"-api-port", fmt.Sprint(freePort(t)), "-data-dir", filepath.Join(dataRoot, "agent")},
		fmt.Sprintf("NP_PPROF_ADDR=127.0.0.1:%d", agentPprof))
	defer agent.stop()

	for name, port := range map[string]int{"orchestrator": orchPprof, "agent": agentPprof} {
		url := fmt.Sprintf("http://127.0.0.1:%d/debug/pprof/goroutine?debug=1", port)
		waitFor(t, 30*time.Second, func() bool { return httpOK(url) })
		if body := getBody(t, url); !strings.Contains(body, "goroutine profile: total") {
			t.Errorf("%s pprof: unexpected body %.200q", name, body)
		}
	}
	if body := getBody(t, base+"/debug/pprof/goroutine?debug=1"); strings.Contains(body, "goroutine profile") {
		t.Errorf("API port serves pprof")
	}

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(dataRoot, "orch"))
	var keyResp struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &keyResp)
	req, _ := http.NewRequest(http.MethodGet, base+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+keyResp.APIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	metrics, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"go_goroutines ", "process_resident_memory_bytes ", "nurproxy_metrics_scrape_errors 0"} {
		if !strings.Contains(string(metrics), want) {
			t.Errorf("/metrics missing %q", want)
		}
	}

	refused := []struct {
		name string
		bin  string
		args []string
		addr string
	}{
		{"orchestrator all interfaces", bin.orch, []string{"-port", fmt.Sprint(freePort(t)), "-data-dir", filepath.Join(dataRoot, "orch2")}, "0.0.0.0:0"},
		{"orchestrator empty host", bin.orch, []string{"-port", fmt.Sprint(freePort(t)), "-data-dir", filepath.Join(dataRoot, "orch3")}, ":0"},
		{"agent all interfaces", bin.agent, []string{"-dry-run", "-orchestrator", base, "-fqdn", "edge2.sandbox.test", "-api-port", fmt.Sprint(freePort(t)), "-data-dir", filepath.Join(dataRoot, "agent2")}, "0.0.0.0:0"},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			p := startProcess(t, tt.bin, tt.args, "NP_DRY_RUN=true", "NP_PPROF_ADDR="+tt.addr)
			done := make(chan error, 1)
			go func() { done <- p.cmd.Wait() }()
			select {
			case err := <-done:
				p.stopped = true
				if err == nil {
					t.Fatalf("exited 0 with NP_PPROF_ADDR=%s", tt.addr)
				}
				if log := p.logTail(2000); !strings.Contains(log, "NP_PPROF_ADDR") {
					t.Fatalf("exit without naming NP_PPROF_ADDR:\n%s", log)
				}
			case <-time.After(30 * time.Second):
				p.stop()
				t.Fatalf("still running with NP_PPROF_ADDR=%s", tt.addr)
			}
		})
	}
}

func getBody(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}
