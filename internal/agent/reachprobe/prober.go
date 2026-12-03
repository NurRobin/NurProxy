package reachprobe

import (
	"context"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// RunReporter delivers a prober's report to the orchestrator.
type RunReporter func(ctx context.Context, report models.ReachProbeReport) error

// Limits of the prober. The orchestrator decides what to check, so the agent
// bounds what that can make it do: few runs at once, few per minute, one
// address per run, only 80/443, one short request per port.
const (
	proberMaxActive    = 2
	proberMaxPerMinute = 6
	// proberRunTimeout bounds one whole run (both ports, with the retry).
	proberRunTimeout = 25 * time.Second
	proberRetryWait  = 2 * time.Second
)

// Prober handles reach_probe_run events: it checks another agent from this
// agent's network and reports the verdict per port. It never chooses a target
// itself and only dials the address named in the run, and only when that
// address is public (loopback is allowed in dry-run, which never dials
// anything else). The zero value is not usable; use NewProber.
type Prober struct {
	ctx    context.Context
	report RunReporter
	dryRun bool

	// Knobs for tests.
	dial      reach.Dialer
	now       func() time.Time
	retryWait time.Duration
	timeout   time.Duration

	mu     sync.Mutex
	active map[string]bool
	recent []time.Time
}

// NewProber returns a prober; ctx bounds its runs and reports. In dry-run it
// dials loopback targets only and takes a run's simulated outcome for any
// other target.
func NewProber(ctx context.Context, report RunReporter, dryRun bool) *Prober {
	return &Prober{
		ctx: ctx, report: report, dryRun: dryRun,
		dial: (&net.Dialer{}).DialContext, now: time.Now, retryWait: proberRetryWait,
		active: map[string]bool{},
	}
}

// WithDialer replaces the dialer (tests: a fake edge instead of the
// network). The prober's own checks on the target still apply.
func (p *Prober) WithDialer(dial reach.Dialer) *Prober {
	p.dial = dial
	return p
}

// Handle starts a run and returns at once. Malformed or excess runs are
// dropped with a log line; the orchestrator then falls back to its own view.
func (p *Prober) Handle(run models.ReachProbeRun) {
	if !run.Valid() {
		log.Printf("Reach prober: ignoring malformed run")
		return
	}
	if !p.admit(run.Run) {
		log.Printf("Reach prober: too many runs, ignoring one")
		return
	}
	go p.execute(run)
}

func (p *Prober) admit(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	kept := p.recent[:0]
	for _, t := range p.recent {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	p.recent = kept
	if p.active[id] || len(p.active) >= proberMaxActive || len(p.recent) >= proberMaxPerMinute {
		return false
	}
	p.recent = append(p.recent, now)
	p.active[id] = true
	return true
}

func (p *Prober) execute(run models.ReachProbeRun) {
	defer func() {
		p.mu.Lock()
		delete(p.active, run.Run)
		p.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(p.ctx, proberRunTimeout)
	defer cancel()
	report := models.ReachProbeReport{Run: run.Run, Results: p.Check(ctx, run)}
	if p.report == nil {
		return
	}
	if err := p.report(ctx, report); err != nil {
		log.Printf("Reach prober: could not report the run: %v", err)
	}
}

// Check runs the checks of one run synchronously and returns a result per
// port. The run must be valid.
func (p *Prober) Check(ctx context.Context, run models.ReachProbeRun) []models.ReachRunResult {
	out := make([]models.ReachRunResult, 0, len(run.Ports))
	for _, port := range run.Ports {
		res := p.checkPort(ctx, run, port)
		out = append(out, models.ReachRunResult{
			Port: port.Port, State: res.State, Cause: res.Cause,
			Detail: truncate(res.Detail, models.ReachRunMaxDetail), Body: res.Body,
		})
	}
	return out
}

func notDialed(detail string) reach.Result {
	return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseNotDialed, Detail: detail}
}

func (p *Prober) checkPort(ctx context.Context, run models.ReachProbeRun, port models.ReachRunPort) reach.Result {
	if run.Simulated != "" {
		if !p.dryRun {
			return notDialed("refused a simulated run outside dry-run")
		}
		return reach.Simulate(run.Simulated)
	}
	addr, err := netip.ParseAddr(run.Target)
	if err != nil {
		return notDialed("the target address does not parse")
	}
	addr = addr.Unmap()
	if (run.Family == "v4") != addr.Is4() {
		return notDialed("the target address is not " + run.Family)
	}
	loopback := addr.IsLoopback()
	if ok, res := reach.Eligible(addr, p.dryRun); !ok {
		return res
	}
	if p.dryRun && !loopback {
		return notDialed("dry-run: address not dialed")
	}
	dryLoopback := p.dryRun && loopback
	if port.DialPort != 0 && port.DialPort != port.Port && !dryLoopback {
		return notDialed("another port than 80/443 only for a loopback target in dry-run")
	}
	check := reach.Check{
		Addr: addr, Port: port.Port, DialPort: port.DialPort,
		Nonce: run.Nonce, AnswerSHA256: run.AnswerSHA256,
		SNI: run.Host, Fingerprints: run.Fingerprints, Timeout: p.timeout,
	}
	return reach.RunWithRetry(ctx, check, p.dial, p.retryWait)
}

// ActiveRuns reports how many runs are in progress (tests).
func (p *Prober) ActiveRuns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
