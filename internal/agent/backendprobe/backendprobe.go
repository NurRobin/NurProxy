// Package backendprobe checks from the agent's host whether the backends its
// proxy sends traffic to accept connections. The orchestrator names the
// targets (a server address and a port a domain uses); the agent opens a TCP
// connection to each and reports the results in its heartbeat. Only the agent
// can answer this: backends usually sit on a private network the orchestrator
// does not reach.
package backendprobe

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	// DefaultInterval is how often every target is checked.
	DefaultInterval = 30 * time.Second
	// DialTimeout bounds one connection attempt. A backend on the same network
	// answers (or refuses) within milliseconds; two seconds only pass when
	// packets are dropped.
	DialTimeout = 2 * time.Second
	// maxTargets caps what one agent checks, so a bad target list cannot turn
	// the agent into a port scanner.
	maxTargets = 512
	// parallel is how many connections are tried at once.
	parallel = 16
)

// Dialer tries to reach one backend. A nil error means it accepted the
// connection.
type Dialer func(ctx context.Context, address string, port int) error

// TCPDialer opens and closes a TCP connection.
func TCPDialer(ctx context.Context, address string, port int) error {
	d := net.Dialer{Timeout: DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return conn.Close()
}

// DryRunDialer is the dialer of a dry-run agent. The sandbox's backends are
// made-up addresses nothing listens on, so a real connection would paint every
// server red and say nothing about NurProxy. It therefore answers "reachable"
// for them, with two exceptions that keep the feature testable:
//   - loopback targets are really dialed, so a listener started and stopped on
//     the sandbox host turns its server red and green again;
//   - targets named in down ("host:port", or "host" for every port) are
//     reported as refused.
func DryRunDialer(down []string) Dialer {
	refuse := map[string]bool{}
	for _, d := range down {
		if d = strings.TrimSpace(d); d != "" {
			refuse[strings.ToLower(d)] = true
		}
	}
	return func(ctx context.Context, address string, port int) error {
		host := strings.ToLower(address)
		if refuse[host] || refuse[net.JoinHostPort(host, strconv.Itoa(port))] || refuse[host+":"+strconv.Itoa(port)] {
			return errors.New("connection refused (simulated in dry-run)")
		}
		if isLoopback(host) {
			return TCPDialer(ctx, address, port)
		}
		return nil
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

type result struct {
	ok        bool
	since     time.Time
	checkedAt time.Time
	err       string
}

// Prober keeps the target list and the latest result per target.
type Prober struct {
	dial Dialer
	now  func() time.Time
	// onChange runs after a round in which a target turned reachable or
	// unreachable, or was checked for the first time.
	onChange func()

	mu       sync.Mutex
	known    bool // the orchestrator has named targets at least once
	targets  []models.ProbeTarget
	results  map[models.ProbeTarget]result
	wake     chan struct{}
	checking sync.Mutex
}

// New returns a Prober that checks with dial.
func New(dial Dialer) *Prober {
	return &Prober{dial: dial, now: time.Now, results: map[models.ProbeTarget]result{}, wake: make(chan struct{}, 1)}
}

// OnChange registers fn to run when a round changed a result, so the caller
// can report it without waiting for the next heartbeat.
func (p *Prober) OnChange(fn func()) { p.onChange = fn }

// SetTargets replaces the target list. New targets are checked right away by
// Run; results of dropped targets are forgotten.
func (p *Prober) SetTargets(targets []models.ProbeTarget) {
	clean := make([]models.ProbeTarget, 0, len(targets))
	seen := map[models.ProbeTarget]bool{}
	for _, t := range targets {
		t.Address = strings.TrimSpace(t.Address)
		if t.Address == "" || t.Port < 1 || t.Port > 65535 || seen[t] || len(clean) >= maxTargets {
			continue
		}
		seen[t] = true
		clean = append(clean, t)
	}
	sort.Slice(clean, func(i, j int) bool {
		if clean[i].Address != clean[j].Address {
			return clean[i].Address < clean[j].Address
		}
		return clean[i].Port < clean[j].Port
	})

	p.mu.Lock()
	fresh := !p.known
	for _, t := range clean {
		if _, ok := p.results[t]; !ok {
			fresh = true
		}
	}
	for t := range p.results {
		if !seen[t] {
			delete(p.results, t)
		}
	}
	p.known = true
	p.targets = clean
	p.mu.Unlock()

	if fresh {
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

// Run checks every target each interval, and at once when new targets arrive.
// It returns when ctx is done.
func (p *Prober) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.wake:
		}
		p.Check(ctx)
	}
}

// Check probes every target once and records the results.
func (p *Prober) Check(ctx context.Context) {
	p.checking.Lock()
	defer p.checking.Unlock()

	p.mu.Lock()
	targets := append([]models.ProbeTarget(nil), p.targets...)
	p.mu.Unlock()
	if len(targets) == 0 {
		return
	}

	errs := make([]error, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			dialCtx, cancel := context.WithTimeout(ctx, DialTimeout)
			defer cancel()
			errs[i] = p.dial(dialCtx, t.Address, t.Port)
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		// Shutting down: the dials were cut off, their errors say nothing.
		return
	}

	now := p.now().UTC()
	changed := false
	p.mu.Lock()
	for i, t := range targets {
		prev, had := p.results[t]
		if _, still := indexOf(p.targets, t); !still {
			continue // dropped while this round ran
		}
		r := result{ok: errs[i] == nil, checkedAt: now, since: prev.since}
		if errs[i] != nil {
			r.err = Reason(errs[i])
		}
		if !had || prev.ok != r.ok {
			r.since = now
			changed = true
		}
		p.results[t] = r
	}
	p.mu.Unlock()

	if changed && p.onChange != nil {
		p.onChange()
	}
}

func indexOf(ts []models.ProbeTarget, t models.ProbeTarget) (int, bool) {
	for i := range ts {
		if ts[i] == t {
			return i, true
		}
	}
	return 0, false
}

// Snapshot returns the latest result of every checked target, ordered by
// address and port. It is nil until the orchestrator has named targets, which
// tells "nothing to check" (an empty list) apart from "not asked yet".
func (p *Prober) Snapshot() []models.BackendProbe {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.known {
		return nil
	}
	out := make([]models.BackendProbe, 0, len(p.targets))
	for _, t := range p.targets {
		r, ok := p.results[t]
		if !ok {
			continue // not checked yet
		}
		since := r.since
		out = append(out, models.BackendProbe{Address: t.Address, Port: t.Port, OK: r.ok, Since: &since, CheckedAt: r.checkedAt, Error: r.err})
	}
	return out
}

// Reason turns a dial error into the few words an operator needs: what the
// backend (or the network) answered, without Go's "dial tcp 10.0.0.5:3000:"
// wrapping, which the row already shows.
func Reason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "no route to host"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network is unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timed out"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "name does not resolve"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Timeout() {
		return "timed out"
	}
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}
