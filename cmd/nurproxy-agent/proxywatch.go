package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/backendprobe"
	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
)

// supervisedCaddy is the bundled Caddy as the proxy supervisor sees it: a
// process that is "running" only when a real Caddy runs. Without the binary
// caddy.Process falls back to a mock that reports itself as running; for the
// supervisor that is a failed start, to be tried again (the operator may
// install Caddy while the agent runs).
type supervisedCaddy struct {
	proc      *caddy.Process
	client    *caddy.Client
	adminPort int
}

func (c *supervisedCaddy) Running() bool { return c.proc.Running() && !c.proc.IsMock() }

func (c *supervisedCaddy) Stop() error { return c.proc.Stop() }

func (c *supervisedCaddy) Start(ctx context.Context) error {
	if err := c.proc.Start(ctx); err != nil {
		return err
	}
	if c.proc.IsMock() {
		return errors.New("caddy binary not found on this host")
	}
	// The client was a mock while there was no Caddy to talk to.
	c.client.UseAdmin(c.adminPort)
	return nil
}

// simulatedProxy stands in for the bundled Caddy in dry-run. It runs from the
// start unless NP_DRY_RUN_PROXY_FAIL=<n> is set: then it starts stopped and
// its first n start attempts fail, which exercises the supervisor's retry and
// the dashboard's "Proxy stopped · retrying" state without a real port conflict.
type simulatedProxy struct {
	mu        sync.Mutex
	running   bool
	failsLeft int
}

func newSimulatedProxy() *simulatedProxy {
	n, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("NP_DRY_RUN_PROXY_FAIL")))
	if n < 0 {
		n = 0
	}
	return &simulatedProxy{running: n == 0, failsLeft: n}
}

func (p *simulatedProxy) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

// gate is the mock Caddy client's answer to "create the HTTP server".
func (p *simulatedProxy) gate() error {
	if !p.Running() {
		return errors.New("listen tcp :443: bind: address already in use (simulated in dry-run)")
	}
	return nil
}

func (p *simulatedProxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = false
	return nil
}

func (p *simulatedProxy) Start(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failsLeft > 0 {
		p.failsLeft--
		return errors.New("listen tcp :443: bind: address already in use (simulated in dry-run)")
	}
	p.running = true
	return nil
}

// probeInterval is how often backends are checked. A dry-run agent takes
// NP_DRY_RUN_PROBE_INTERVAL (a duration such as "2s") so sandbox tests do not
// wait half a minute per state change.
func probeInterval(dryRun bool) time.Duration {
	if dryRun {
		if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("NP_DRY_RUN_PROBE_INTERVAL"))); err == nil && d >= time.Second {
			return d
		}
	}
	return backendprobe.DefaultInterval
}

// backendDialer picks how backends are checked: real TCP connections, or the
// dry-run stand-in (see backendprobe.DryRunDialer; NP_DRY_RUN_PROBE_DOWN names
// the targets it reports as down, comma-separated "host" or "host:port").
func backendDialer(dryRun bool) backendprobe.Dialer {
	if !dryRun {
		return backendprobe.TCPDialer
	}
	return backendprobe.DryRunDialer(strings.Split(os.Getenv("NP_DRY_RUN_PROBE_DOWN"), ","))
}

// beatInterval is how often the agent heartbeats. A dry-run agent takes
// NP_DRY_RUN_HEARTBEAT_INTERVAL (a duration of at least one second) so sandbox
// tests see a revision report within seconds.
func beatInterval(dryRun bool) time.Duration {
	if dryRun {
		if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("NP_DRY_RUN_HEARTBEAT_INTERVAL"))); err == nil && d >= time.Second {
			return d
		}
	}
	return heartbeatInterval
}

// caddyPorts returns the ports the built-in Caddy listens on (80/443 unless
// configured otherwise), for the reachability probe's ready message.
func caddyPorts(cfg *agentconfig.Config) (int, int) {
	httpPort, httpsPort := cfg.CaddyHTTPPort, cfg.CaddyHTTPSPort
	if httpPort == 0 {
		httpPort = caddy.DefaultHTTPPort
	}
	if httpsPort == 0 {
		httpsPort = caddy.DefaultHTTPSPort
	}
	return httpPort, httpsPort
}
