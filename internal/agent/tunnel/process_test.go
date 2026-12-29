package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// testToken is a made-up connector token, not a real one.
const testToken = "test-connector-token-not-real-0123456789"

// fakeModeEnv switches the test binary into a fake cloudflared (see
// TestMain). It does not start with NP_ or TUNNEL_, so connectorEnv keeps it.
const fakeModeEnv = "FAKE_CLOUDFLARED_MODE"

// TestMain lets the test binary stand in for cloudflared: the fake script
// below execs it with FAKE_CLOUDFLARED_MODE set.
func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeModeEnv); mode != "" {
		os.Exit(fakeCloudflared(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeCloudflared behaves like the parts of cloudflared the agent uses.
// Modes: "serve" answers /ready with FAKE_READY_CONNS connections until
// SIGTERM; "exit" prints the token (to test the masking) and exits 1.
func fakeCloudflared(mode string, args []string) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("cloudflared version 2026.11.2 (built 2026-11-23-13:15 UTC)")
		return 0
	}
	fmt.Fprintf(os.Stderr, "INF Starting tunnel tunnelID=fake token=%s\n", os.Getenv("TUNNEL_TOKEN"))
	if mode == "exit" {
		return 1
	}
	var metrics string
	for i, a := range args {
		if a == "--metrics" && i+1 < len(args) {
			metrics = args[i+1]
		}
	}
	conns, _ := strconv.Atoi(os.Getenv("FAKE_READY_CONNS"))
	l, err := net.Listen("tcp", metrics)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	go func() {
		_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/ready" {
				http.NotFound(w, r)
				return
			}
			status := http.StatusOK
			if conns == 0 {
				status = http.StatusServiceUnavailable
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "readyConnections": conns, "connectorId": "fake"})
		}))
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	return 0
}

// fakeBinary writes a shell script that records its arguments and whether
// TUNNEL_TOKEN was set, then execs the test binary as fake cloudflared.
func fakeBinary(t *testing.T, mode string) (bin, record string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	record = filepath.Join(dir, "record")
	bin = filepath.Join(dir, "cloudflared")
	script := fmt.Sprintf(`#!/bin/sh
printf 'args:%%s\n' "$*" >> %q
if [ -n "$TUNNEL_TOKEN" ]; then echo token:set >> %q; fi
%s=%s exec %q "$@"
`, record, record, fakeModeEnv, mode, self)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, record
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The connector runs as "tunnel --no-autoupdate --metrics 127.0.0.1:<port>
// run", gets the token only through TUNNEL_TOKEN (never on its command line,
// checked in /proc too), answers /ready, and stops on Stop. Its output
// reaches the log with the token masked.
func TestProcessStartTokenOnlyInEnvironment(t *testing.T) {
	bin, record := fakeBinary(t, "serve")
	t.Setenv("FAKE_READY_CONNS", "4")
	t.Setenv("TUNNEL_ORIGIN_CERT", "/stray/cert.pem")
	t.Setenv("NP_SOME_AGENT_SETTING", "agent-only")
	var logs syncBuffer
	p := NewProcess(bin, &logs)
	inst, err := p.Start(models.TunnelAssignment{Type: TypeCloudflare, TunnelID: "t1", Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Stop() }()
	proc := inst.(*procInstance)

	for _, a := range proc.cmd.Args {
		if strings.Contains(a, testToken) {
			t.Fatalf("token in argv: %q", proc.cmd.Args)
		}
	}
	wantArgs := []string{bin, "tunnel", "--no-autoupdate", "--metrics"}
	if len(proc.cmd.Args) != 6 || strings.Join(proc.cmd.Args[:4], " ") != strings.Join(wantArgs, " ") ||
		!strings.HasPrefix(proc.cmd.Args[4], "127.0.0.1:") || proc.cmd.Args[5] != "run" {
		t.Fatalf("argv = %q", proc.cmd.Args)
	}
	env := strings.Join(proc.cmd.Env, "\n")
	if !strings.Contains(env, "TUNNEL_TOKEN="+testToken) {
		t.Error("TUNNEL_TOKEN missing from the connector's environment")
	}
	for _, stray := range []string{"TUNNEL_ORIGIN_CERT", "NP_SOME_AGENT_SETTING"} {
		if strings.Contains(env, stray) {
			t.Errorf("%s passed to the connector", stray)
		}
	}

	// Ready answers once the fake listens; the process tree's command lines
	// never carry the token.
	var conns int
	deadline := time.Now().Add(10 * time.Second)
	for {
		conns, err = inst.Ready(context.Background())
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || conns != 4 {
		t.Fatalf("Ready = %d, %v", conns, err)
	}
	if runtime.GOOS == "linux" {
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", proc.cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(cmdline, []byte(testToken)) {
			t.Fatalf("token in /proc cmdline: %q", cmdline)
		}
		if !bytes.Contains(cmdline, []byte("--no-autoupdate")) {
			t.Fatalf("/proc cmdline is not the connector's: %q", cmdline)
		}
	}
	rec, _ := os.ReadFile(record)
	if !strings.Contains(string(rec), "token:set") || strings.Contains(string(rec), testToken) {
		t.Fatalf("fake saw: %s", rec)
	}

	if err := inst.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.Done():
	default:
		t.Fatal("Stop returned before the connector exited")
	}
	if !strings.Contains(logs.String(), "token="+redactedMark) || strings.Contains(logs.String(), testToken) {
		t.Fatalf("log = %q", logs.String())
	}
	if v := p.Version(); v != "2026.11.2" {
		t.Errorf("Version = %q", v)
	}
}

// A connector that exits is reported through Done and ExitErr, and its last
// output is in the log with the token masked.
func TestProcessExit(t *testing.T) {
	bin, _ := fakeBinary(t, "exit")
	var logs syncBuffer
	inst, err := NewProcess(bin, &logs).Start(models.TunnelAssignment{Type: TypeCloudflare, Token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("connector did not exit")
	}
	if inst.ExitErr() == nil {
		t.Fatal("exit status 1 not reported")
	}
	if strings.Contains(logs.String(), testToken) || !strings.Contains(logs.String(), redactedMark) {
		t.Fatalf("log = %q", logs.String())
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("Stop after exit: %v", err)
	}
}

// Without a token nothing starts; a missing binary is a start error.
func TestProcessStartRefusals(t *testing.T) {
	if _, err := NewProcess("/nonexistent/cloudflared", nil).Start(models.TunnelAssignment{Type: TypeCloudflare}); err == nil {
		t.Fatal("started without a token")
	}
	if _, err := NewProcess("/nonexistent/cloudflared", nil).Start(models.TunnelAssignment{Type: TypeCloudflare, Token: testToken}); err == nil {
		t.Fatal("started a missing binary")
	}
}

func TestFindCloudflared(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "cloudflared")
	plain := filepath.Join(dir, "not-executable")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, configured, path, want string
		ok                           bool
	}{
		{"configured", exe, "", exe, true},
		{"configured missing", filepath.Join(dir, "nope"), "", "", false},
		{"configured not executable", plain, "", "", false},
		{"configured directory", dir, "", "", false},
		{"on PATH", "", dir, exe, true},
		{"not on PATH", "", t.TempDir(), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", tc.path)
			got, err := FindCloudflared(tc.configured)
			if (err == nil) != tc.ok || got != tc.want {
				t.Fatalf("FindCloudflared(%q) = %q, %v", tc.configured, got, err)
			}
		})
	}
}

// /ready: 200 with a count is that count, 503 is zero connections, anything
// else is an error.
func TestCheckReady(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   int
		ok     bool
	}{
		{"connected", 200, `{"status":200,"readyConnections":4,"connectorId":"x"}`, 4, true},
		{"partly", 200, `{"status":200,"readyConnections":2}`, 2, true},
		{"not yet", 503, `{"status":503,"readyConnections":0}`, 0, true},
		{"503 without body", 503, ``, 0, false},
		{"garbage", 200, `<html>`, 0, false},
		{"server error", 500, `{"status":500}`, 0, false},
		{"negative", 200, `{"status":200,"readyConnections":-1}`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got, err := checkReady(context.Background(), srv.Client(), srv.URL+"/ready")
			if (err == nil) != tc.ok || got != tc.want {
				t.Fatalf("checkReady = %d, %v", got, err)
			}
		})
	}
	if _, err := checkReady(context.Background(), http.DefaultClient, "http://127.0.0.1:1/ready"); err == nil {
		t.Fatal("no error for a closed port")
	}
}

func TestConnectorEnv(t *testing.T) {
	in := []string{"PATH=/usr/bin", "HOME=/var/lib/nurproxy-agent", "TUNNEL_TOKEN=stale", "TUNNEL_METRICS=0.0.0.0:1", "NP_DRY_RUN=true", "HTTPS_PROXY=http://proxy.example.test:3128"}
	got := connectorEnv(in, "fresh")
	want := []string{"PATH=/usr/bin", "HOME=/var/lib/nurproxy-agent", "HTTPS_PROXY=http://proxy.example.test:3128", "TUNNEL_TOKEN=fresh"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("env = %q, want %q", got, want)
	}
	if got := connectorEnv(in, ""); strings.Contains(strings.Join(got, "|"), "TUNNEL_") {
		t.Fatalf("env without token = %q", got)
	}
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{
		"cloudflared version 2026.11.2 (built 2026-11-23-13:15 UTC)\n": "2026.11.2",
		"2026.11.2\n": "2026.11.2",
		"":            "",
	} {
		if got := parseVersion(in); got != want {
			t.Errorf("parseVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// The token is masked even when a write splits it, and output without a
// newline comes out on Flush.
func TestRedactor(t *testing.T) {
	var out bytes.Buffer
	r := newRedactor(&out, testToken)
	half := len(testToken) / 2
	_, _ = r.Write([]byte("a token=" + testToken[:half]))
	_, _ = r.Write([]byte(testToken[half:] + " end\nnext " + testToken))
	r.Flush()
	if strings.Contains(out.String(), testToken) {
		t.Fatalf("token leaked: %q", out.String())
	}
	if out.String() != "a token="+redactedMark+" end\nnext "+redactedMark {
		t.Fatalf("out = %q", out.String())
	}
}
