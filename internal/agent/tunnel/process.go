package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// stopGrace is how long Stop waits for cloudflared to exit on SIGTERM before
// it kills it.
const stopGrace = 10 * time.Second

// tokenEnv is the variable cloudflared reads the connector token from.
const tokenEnv = "TUNNEL_TOKEN"

// FindCloudflared returns the cloudflared executable: configured when set
// (it must exist and be executable), otherwise the one on PATH.
func FindCloudflared(configured string) (string, error) {
	if configured == "" {
		path, err := exec.LookPath("cloudflared")
		if err != nil {
			return "", errors.New("cloudflared not found on PATH")
		}
		return path, nil
	}
	info, err := os.Stat(configured)
	if err != nil {
		return "", fmt.Errorf("cloudflared binary %s: %w", configured, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("cloudflared binary %s is not an executable file", configured)
	}
	return configured, nil
}

// Process starts cloudflared connectors.
type Process struct {
	binary string
	logOut io.Writer

	versionOnce sync.Once
	version     string
}

// NewProcess returns a Runner for the cloudflared at binary. Its output goes
// to logOut (nil discards it), with the token masked.
func NewProcess(binary string, logOut io.Writer) *Process {
	return &Process{binary: binary, logOut: logOut}
}

// Version runs "cloudflared --version" once and returns the version number.
func (p *Process) Version() string {
	p.versionOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, p.binary, "--version")
		cmd.Env = connectorEnv(os.Environ(), "")
		out, err := cmd.Output()
		if err != nil {
			return
		}
		p.version = parseVersion(string(out))
	})
	return p.version
}

// parseVersion takes "cloudflared version 2026.11.2 (built ...)" to
// "2026.11.2".
func parseVersion(out string) string {
	fields := strings.Fields(out)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "version" {
			return fields[i+1]
		}
	}
	if len(fields) > 0 && len(fields[0]) <= 64 {
		return fields[0]
	}
	return ""
}

// Start launches "cloudflared tunnel --no-autoupdate --metrics
// 127.0.0.1:<port> run" with the token in TUNNEL_TOKEN. The metrics port is
// a free loopback port, so several agents can share a host.
func (p *Process) Start(a models.TunnelAssignment) (Instance, error) {
	if a.Token == "" {
		return nil, errors.New("the assignment carries no connector token")
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, fmt.Errorf("choosing a metrics port: %w", err)
	}
	metrics := fmt.Sprintf("127.0.0.1:%d", port)
	cmd := exec.Command(p.binary, "tunnel", "--no-autoupdate", "--metrics", metrics, "run")
	cmd.Env = connectorEnv(os.Environ(), a.Token)
	var out *redactor
	if p.logOut != nil {
		out = newRedactor(p.logOut, a.Token)
		cmd.Stdout, cmd.Stderr = out, out
	}
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting cloudflared: %w", err)
	}
	inst := &procInstance{
		cmd:   cmd,
		ready: "http://" + metrics + "/ready",
		done:  make(chan struct{}),
		http:  &http.Client{Transport: &http.Transport{Proxy: nil}},
	}
	go func() {
		err := cmd.Wait()
		if out != nil {
			out.Flush()
		}
		inst.mu.Lock()
		inst.exitErr = err
		inst.mu.Unlock()
		close(inst.done)
	}()
	return inst, nil
}

// connectorEnv is the environment for cloudflared: the agent's own minus
// every TUNNEL_* (cloudflared reads its options from those, so a stray one
// would change what runs) and the agent's NP_* settings, plus the token when
// set.
func connectorEnv(environ []string, token string) []string {
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "TUNNEL_") || strings.HasPrefix(name, "NP_") {
			continue
		}
		out = append(out, kv)
	}
	if token != "" {
		out = append(out, tokenEnv+"="+token)
	}
	return out
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// procInstance is one cloudflared process.
type procInstance struct {
	cmd   *exec.Cmd
	ready string
	done  chan struct{}
	http  *http.Client

	mu      sync.Mutex
	exitErr error
}

// readyAnswer is the body of cloudflared's /ready: 200 with the number of
// connections once at least one is up, 503 before.
type readyAnswer struct {
	Status           int `json:"status"`
	ReadyConnections int `json:"readyConnections"`
}

func (i *procInstance) Ready(ctx context.Context) (int, error) {
	return checkReady(ctx, i.http, i.ready)
}

// checkReady asks a cloudflared metrics server's /ready how many connections
// are up. A 503 with a readable body is zero connections, not an error.
func checkReady(ctx context.Context, cli *http.Client, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	var ans readyAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&ans); err != nil {
		if resp.StatusCode == http.StatusOK {
			return 0, fmt.Errorf("unreadable /ready answer: %w", err)
		}
		return 0, fmt.Errorf("/ready answered %s", resp.Status)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if ans.ReadyConnections < 0 {
			return 0, nil
		}
		return ans.ReadyConnections, nil
	case http.StatusServiceUnavailable:
		return 0, nil
	default:
		return 0, fmt.Errorf("/ready answered %s", resp.Status)
	}
}

func (i *procInstance) Done() <-chan struct{} { return i.done }

func (i *procInstance) ExitErr() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.exitErr
}

// Stop sends SIGTERM, waits up to stopGrace and kills the process if it is
// still there.
func (i *procInstance) Stop() error {
	select {
	case <-i.done:
		return nil
	default:
	}
	if err := i.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		_ = i.cmd.Process.Kill()
	}
	select {
	case <-i.done:
		return nil
	case <-time.After(stopGrace):
	}
	if err := i.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("killing cloudflared: %w", err)
	}
	<-i.done
	return nil
}
