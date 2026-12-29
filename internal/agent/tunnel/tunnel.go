// Package tunnel runs the agent's tunnel connector: for a Cloudflare tunnel
// edge, a cloudflared subprocess that dials out to Cloudflare, so the edge
// serves without open ports. The orchestrator assigns the tunnel over the
// stream (event "tunnel", models.TunnelAssignment); the Manager starts,
// restarts with a growing pause and stops the connector, checks its /ready
// endpoint and reports the outcome in the heartbeat (models.TunnelReport).
//
// The connector token is a secret: it reaches cloudflared only through the
// environment (TUNNEL_TOKEN), never as an argument, and never appears in a
// log line.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TypeCloudflare is the tunnel type (tunnel.Info.ID) whose connector is
// cloudflared, announced as models.AgentFeatureTunnelCloudflared.
const TypeCloudflare = "cloudflare"

// Defaults of the Manager.
const (
	// PollInterval is how often the connector's readiness is checked.
	PollInterval = 15 * time.Second
	// FirstBackoff is the pause after the first failed start in a row; it
	// doubles up to MaxBackoff.
	FirstBackoff = 5 * time.Second
	MaxBackoff   = 2 * time.Minute
	// StartGrace is how long a freshly started connector may take to connect
	// before it counts as down.
	StartGrace = 30 * time.Second
	// FullConnections is how many connections cloudflared keeps to the
	// Cloudflare edge by default (--ha-connections). Fewer is degraded.
	FullConnections = 4
	// readyTimeout bounds one readiness check.
	readyTimeout = 5 * time.Second
)

// Runner starts connectors of one tunnel type.
type Runner interface {
	// Start launches a connector for a. It returns once the connector runs
	// or failed to start; connecting to the provider happens afterwards.
	Start(a models.TunnelAssignment) (Instance, error)
	// Version is the connector's version, empty when unknown.
	Version() string
}

// Instance is one running connector.
type Instance interface {
	// Ready returns how many connections to the provider are up. An error
	// means the readiness endpoint did not answer.
	Ready(ctx context.Context) (int, error)
	// Done is closed when the connector exited.
	Done() <-chan struct{}
	// ExitErr is why it exited, after Done is closed.
	ExitErr() error
	// Stop ends it and waits, bounded, until it is gone.
	Stop() error
}

// Store keeps the assignment across restarts (offline.TunnelStore).
type Store interface {
	SaveTunnel(a models.TunnelAssignment) error
	RemoveTunnel() error
}

// Manager keeps the assigned connector running.
type Manager struct {
	runner Runner
	store  Store

	// PollInterval, FirstBackoff, MaxBackoff and StartGrace default to the
	// package constants; tests and the dry-run shorten them. Set before Run.
	PollInterval time.Duration
	FirstBackoff time.Duration
	MaxBackoff   time.Duration
	StartGrace   time.Duration
	// OnChange runs when the reported state changed, so the heartbeat can
	// send it at once. It must not block.
	OnChange func()

	now  func() time.Time
	kick chan struct{}
	// exited is closed when Run returned and stopped the connector.
	exited  chan struct{}
	runOnce sync.Once
	ran     bool

	mu sync.Mutex
	// want is the assignment to run; nil runs nothing.
	want *models.TunnelAssignment
	// running is the assignment inst was started for.
	running   *models.TunnelAssignment
	inst      Instance
	startedAt time.Time
	attempts  int
	nextAt    time.Time
	state     string
	conns     int
	lastErr   string
	// saveFailed: storing the current assignment failed; the next Assign of
	// the same assignment tries again.
	saveFailed bool
}

// NewManager returns a Manager that starts connectors with runner and keeps
// the assignment in store (nil keeps nothing).
func NewManager(runner Runner, store Store) *Manager {
	return &Manager{
		runner:       runner,
		store:        store,
		PollInterval: PollInterval,
		FirstBackoff: FirstBackoff,
		MaxBackoff:   MaxBackoff,
		StartGrace:   StartGrace,
		now:          time.Now,
		kick:         make(chan struct{}, 1),
		exited:       make(chan struct{}),
	}
}

// Assign takes an assignment from the orchestrator. An empty Type stops the
// connector and forgets the stored assignment; anything else is stored and
// (re)started unless the same assignment already runs. It does not block on
// the connector.
func (m *Manager) Assign(a models.TunnelAssignment) {
	if a.Type == "" {
		m.Revoke()
		return
	}
	m.mu.Lock()
	same := m.want != nil && *m.want == a
	retrySave := same && m.saveFailed
	if !same {
		cp := a
		m.want = &cp
		m.resetRetryLocked()
		m.state, m.conns, m.lastErr = models.TunnelConnectorStarting, 0, ""
	}
	m.mu.Unlock()
	if same {
		if retrySave {
			m.save(a)
		}
		return
	}
	log.Printf("Tunnel: assignment received (type %s, tunnel %s)", a.Type, a.TunnelID)
	m.save(a)
	m.changed()
	m.wake()
}

// save stores a and remembers whether that worked.
func (m *Manager) save(a models.TunnelAssignment) {
	if m.store == nil {
		return
	}
	err := m.store.SaveTunnel(a)
	if err != nil {
		log.Printf("WARNING: tunnel: could not store the assignment for an offline start: %v", err)
	}
	m.mu.Lock()
	m.saveFailed = err != nil
	m.mu.Unlock()
}

// Restore runs an assignment from the store at startup, before the
// orchestrator is reached. It is not stored again.
func (m *Manager) Restore(a models.TunnelAssignment) {
	if a.Type == "" {
		return
	}
	m.mu.Lock()
	cp := a
	m.want = &cp
	m.resetRetryLocked()
	m.state, m.conns, m.lastErr = models.TunnelConnectorStarting, 0, ""
	m.mu.Unlock()
	log.Printf("Tunnel: starting the stored connector (type %s, tunnel %s) before the orchestrator is reached", a.Type, a.TunnelID)
	m.wake()
}

// Revoke stops the connector and deletes the stored assignment: the
// orchestrator withdrew the tunnel, or no longer adopts this agent.
func (m *Manager) Revoke() {
	m.mu.Lock()
	had := m.want != nil
	m.want = nil
	m.resetRetryLocked()
	m.mu.Unlock()
	if m.store != nil {
		if err := m.store.RemoveTunnel(); err != nil {
			log.Printf("WARNING: tunnel: could not delete the stored assignment: %v", err)
		}
	}
	if had {
		log.Printf("Tunnel: assignment withdrawn; stopping the connector")
		m.changed()
	}
	m.wake()
}

// Report is the heartbeat field "tunnel": nil while nothing is assigned.
func (m *Manager) Report() *models.TunnelReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.want == nil {
		return nil
	}
	r := &models.TunnelReport{
		Type:        m.want.Type,
		TunnelID:    m.want.TunnelID,
		State:       m.state,
		Connections: m.conns,
		Error:       m.lastErr,
	}
	if m.runner != nil {
		r.Version = m.runner.Version()
	}
	return r
}

// Run keeps the assigned connector running until ctx ends, then stops it.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ran = true
	m.mu.Unlock()
	defer m.runOnce.Do(func() { close(m.exited) })
	ticker := time.NewTicker(m.PollInterval)
	defer ticker.Stop()
	for {
		m.step(ctx)
		m.mu.Lock()
		var done <-chan struct{}
		if m.inst != nil {
			done = m.inst.Done()
		}
		// Wake for the next start as soon as its pause is over, not only on
		// the next readiness tick.
		var retry *time.Timer
		var retryC <-chan time.Time
		if m.inst == nil && m.want != nil && !m.nextAt.IsZero() {
			retry = time.NewTimer(max(m.nextAt.Sub(m.now()), 0))
			retryC = retry.C
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			if retry != nil {
				retry.Stop()
			}
			m.stopRunning()
			return
		case <-ticker.C:
		case <-m.kick:
		case <-done:
		case <-retryC:
		}
		if retry != nil {
			retry.Stop()
		}
	}
}

// Shutdown waits up to timeout for Run to stop the connector after its
// context ended. Without a Run it stops a connector itself.
func (m *Manager) Shutdown(timeout time.Duration) {
	m.mu.Lock()
	ran := m.ran
	m.mu.Unlock()
	if !ran {
		m.stopRunning()
		return
	}
	select {
	case <-m.exited:
	case <-time.After(timeout):
		log.Printf("WARNING: tunnel: the connector did not stop within %s", timeout)
	}
}

// step does one round: stop what is no longer wanted, notice an exit, start
// what is wanted once its pause is over, and check readiness.
func (m *Manager) step(ctx context.Context) {
	m.mu.Lock()
	if m.inst != nil && (m.want == nil || *m.want != *m.running) {
		m.mu.Unlock()
		m.stopRunning()
		m.mu.Lock()
	}
	if m.inst != nil {
		select {
		case <-m.inst.Done():
			err := m.inst.ExitErr()
			m.inst, m.running = nil, nil
			msg := "connector exited"
			if err != nil {
				msg = fmt.Sprintf("connector exited: %v", err)
			}
			m.failLocked(msg)
		default:
		}
	}
	want := m.want
	if want == nil || (m.inst == nil && m.now().Before(m.nextAt)) {
		m.mu.Unlock()
		return
	}
	if m.inst == nil {
		m.mu.Unlock()
		inst, err := m.start(*want)
		m.mu.Lock()
		if m.want == nil || *m.want != *want {
			// Withdrawn or replaced while starting: the next step sorts it out.
			m.mu.Unlock()
			if inst != nil {
				_ = inst.Stop()
			}
			m.wake()
			return
		}
		if err != nil {
			m.failLocked(err.Error())
			m.mu.Unlock()
			return
		}
		m.inst, m.running, m.startedAt = inst, want, m.now()
		m.setLocked(models.TunnelConnectorStarting, 0, "")
		m.mu.Unlock()
		return
	}
	inst, startedAt := m.inst, m.startedAt
	m.mu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, readyTimeout)
	conns, err := inst.Ready(rctx)
	cancel()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inst != inst {
		return
	}
	young := m.now().Sub(startedAt) < m.StartGrace
	switch {
	case err == nil && conns >= FullConnections:
		m.attempts = 0
		m.setLocked(models.TunnelConnectorConnected, conns, "")
	case err == nil && conns > 0:
		m.attempts = 0
		m.setLocked(models.TunnelConnectorDegraded, conns, fmt.Sprintf("%d of %d connections to the provider are up", conns, FullConnections))
	case young:
		m.setLocked(models.TunnelConnectorStarting, 0, "")
	case err != nil:
		m.setLocked(models.TunnelConnectorDown, 0, fmt.Sprintf("connector not ready: %v", err))
	default:
		m.setLocked(models.TunnelConnectorDown, 0, "connector runs but has no connection to the provider")
	}
}

// start launches a connector for a, refusing a type this agent has no
// connector for.
func (m *Manager) start(a models.TunnelAssignment) (Instance, error) {
	if a.Type != TypeCloudflare {
		return nil, fmt.Errorf("tunnel type %q is not supported by this agent", a.Type)
	}
	if m.runner == nil {
		return nil, errors.New("no tunnel connector on this agent")
	}
	inst, err := m.runner.Start(a)
	if err != nil {
		return nil, err
	}
	log.Printf("Tunnel: connector started (type %s, tunnel %s)", a.Type, a.TunnelID)
	return inst, nil
}

// stopRunning stops the running connector, if any.
func (m *Manager) stopRunning() {
	m.mu.Lock()
	inst := m.inst
	m.inst, m.running = nil, nil
	if m.want == nil {
		m.state, m.conns, m.lastErr = models.TunnelConnectorStopped, 0, ""
	}
	m.mu.Unlock()
	if inst == nil {
		return
	}
	if err := inst.Stop(); err != nil {
		log.Printf("WARNING: tunnel: stopping the connector: %v", err)
	} else {
		log.Printf("Tunnel: connector stopped")
	}
}

// failLocked records a failed start or an exit and schedules the next try.
func (m *Manager) failLocked(msg string) {
	m.attempts++
	pause := m.backoff(m.attempts)
	m.nextAt = m.now().Add(pause)
	log.Printf("WARNING: tunnel: %s; trying again in %s (attempt %d)", msg, pause, m.attempts)
	m.setLocked(models.TunnelConnectorDown, 0, msg)
}

func (m *Manager) resetRetryLocked() {
	m.attempts = 0
	m.nextAt = time.Time{}
}

// backoff is the pause after the n-th failed attempt in a row.
func (m *Manager) backoff(n int) time.Duration {
	d := m.FirstBackoff
	for i := 1; i < n && d < m.MaxBackoff; i++ {
		d *= 2
	}
	if d > m.MaxBackoff {
		d = m.MaxBackoff
	}
	return d
}

// setLocked updates the reported state and announces a change.
func (m *Manager) setLocked(state string, conns int, errMsg string) {
	if m.state == state && m.conns == conns && m.lastErr == errMsg {
		return
	}
	m.state, m.conns, m.lastErr = state, conns, errMsg
	if m.OnChange != nil {
		go m.OnChange()
	}
}

func (m *Manager) changed() {
	if m.OnChange != nil {
		go m.OnChange()
	}
}

func (m *Manager) wake() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}
