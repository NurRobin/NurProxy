// Package proxywatch keeps the agent's built-in proxy running. A built-in
// Caddy that could not start (ports taken, binary missing) or that exited
// later used to stay down until someone restarted the agent over SSH. The
// Supervisor notices, starts it again with a growing pause between attempts,
// and reports what it is doing so the dashboard can say "retrying, next in
// 20 s" instead of "stopped".
package proxywatch

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	// CheckInterval is how often the Supervisor looks at the proxy.
	CheckInterval = 5 * time.Second
	// FirstBackoff is the pause after the first failed start; it doubles up to
	// MaxBackoff. A port conflict is usually fixed by a person, so retrying
	// more often than once a minute for long would only fill the log.
	FirstBackoff = 10 * time.Second
	MaxBackoff   = 60 * time.Second
	// DownReportInterval spaces the heartbeats sent because the proxy went
	// away. A proxy that starts and dies again every few seconds would
	// otherwise send two beats per cycle, and the orchestrator would audit and
	// notify a stop and a start for each one. With the limit a crash loop
	// still yields up to one stop/start pair per interval for as long as it
	// lasts; limiting caddy_state notifications further is the orchestrator's
	// job. The other side of the limit: a second outage within the interval
	// whose restart succeeds in the same tick is not reported at all.
	DownReportInterval = 60 * time.Second
)

// Process is the proxy subprocess.
type Process interface {
	// Start launches it. It is only called while Running is false.
	Start(ctx context.Context) error
	Stop() error
	Running() bool
}

// Health is the agent's self-reported proxy state.
type Health interface {
	SetCaddyRunning(bool)
	SetError(string)
	Snapshot() (running bool, lastError string)
}

// Supervisor restarts a stopped built-in proxy.
type Supervisor struct {
	// Process is the proxy subprocess.
	Process Process
	// Ensure creates the proxy's HTTP server once the process runs. This is
	// the step that binds :80/:443 and fails while another service holds them.
	Ensure func(ctx context.Context) error
	// Health receives the outcome of every attempt.
	Health Health
	// Active reports whether the built-in proxy is the one in use. In existing
	// mode the bundled Caddy is stopped on purpose and must stay stopped.
	Active func() bool
	// OnUp runs after the proxy came back, to put the routes on it again (a
	// restarted Caddy starts empty).
	OnUp func(ctx context.Context)
	// OnChange runs when the reported state changed, to send it right away.
	OnChange func()

	now func() time.Time

	mu        sync.Mutex
	attempts  int
	nextAt    time.Time
	lastError string
	kick      chan struct{}
	restart   bool
	// ownStart: the Supervisor itself started the process that is running.
	ownStart bool
	// downReportedAt is when OnChange last ran for the proxy going away.
	downReportedAt time.Time
}

// Status is the retry state for the heartbeat: nil while the proxy runs or
// the built-in proxy is not in use.
func (s *Supervisor) Status() *models.ProxyRetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempts == 0 {
		return nil
	}
	next := s.nextAt
	return &models.ProxyRetry{Attempts: s.attempts, NextAt: &next, LastError: s.lastError}
}

// RestartNow asks for a restart on the operator's request: a stopped proxy is
// started without waiting for the pause to pass, a running one is stopped and
// started again. It returns at once; Run does the work.
func (s *Supervisor) RestartNow() {
	s.mu.Lock()
	s.restart = true
	s.nextAt = time.Time{}
	ch := s.kickChan()
	s.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (s *Supervisor) kickChan() chan struct{} {
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	return s.kick
}

// Run supervises until ctx is done.
func (s *Supervisor) Run(ctx context.Context) {
	s.mu.Lock()
	kick := s.kickChan()
	s.mu.Unlock()
	ticker := time.NewTicker(CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-kick:
		}
		s.Tick(ctx)
	}
}

func (s *Supervisor) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// backoff is the pause after the n-th failed attempt in a row.
func backoff(n int) time.Duration {
	d := FirstBackoff
	for i := 1; i < n && d < MaxBackoff; i++ {
		d *= 2
	}
	if d > MaxBackoff {
		d = MaxBackoff
	}
	return d
}

// Tick looks at the proxy once and acts: nothing while it runs, a start
// attempt when it is down and the pause has passed.
func (s *Supervisor) Tick(ctx context.Context) {
	s.mu.Lock()
	restart := s.restart
	s.restart = false
	s.mu.Unlock()

	if s.Active != nil && !s.Active() {
		// Another proxy owns the ports. A bundled Caddy still running here was
		// started in the instant a mode switch was under way; it must not stay.
		if s.Process.Running() && s.ownStart {
			log.Printf("Proxy: stopping the built-in proxy, the host proxy is in use")
			_ = s.Process.Stop()
		}
		s.ownStart = false
		s.reset()
		return
	}

	if restart && s.Process.Running() {
		log.Printf("Proxy: restart requested, stopping the built-in proxy")
		if err := s.Process.Stop(); err != nil {
			log.Printf("Proxy: stopping for the restart failed: %v", err)
		}
		s.Health.SetCaddyRunning(false)
	}

	healthy, _ := s.Health.Snapshot()
	procUp := s.Process.Running()
	if procUp && healthy {
		if s.reset() && s.OnChange != nil {
			s.OnChange()
		}
		return
	}

	now := s.clock()
	s.mu.Lock()
	wait := now.Before(s.nextAt)
	s.mu.Unlock()
	if !procUp && healthy {
		// The process went away while it was reported as serving: say so now,
		// before the first restart attempt.
		s.Health.SetCaddyRunning(false)
		s.Health.SetError("the built-in proxy stopped unexpectedly")
		// Send the stop now. The restart below usually succeeds within this
		// tick, and its own report would otherwise be the only one, so the
		// orchestrator would never learn that the proxy was down. The kick
		// does not wait for the beat, so the restart is not delayed. That
		// makes the report likely, not certain: the beat reads the health
		// state when it runs, and if a beat is already in flight or the
		// restart is very fast (dry-run), it can carry caddy_running=true.
		if s.OnChange != nil && s.reportDown(now) {
			s.OnChange()
		}
	}
	if wait {
		return
	}

	// The messages match what the agent reports for the same failures at
	// startup, so the dashboard explains a port conflict the same way.
	failure := ""
	if !procUp {
		if err := s.Process.Start(ctx); err != nil {
			failure = fmt.Sprintf("failed to start Caddy: %v", err)
		} else {
			s.ownStart = true
		}
	}
	if failure == "" {
		if err := s.Ensure(ctx); err != nil {
			failure = fmt.Sprintf("Caddy could not bind :80/:443 — are the ports already in use (nginx/apache)? %v", err)
		}
	}
	if ctx.Err() != nil {
		return
	}
	if failure != "" {
		s.mu.Lock()
		s.attempts++
		s.lastError = failure
		s.nextAt = now.Add(backoff(s.attempts))
		attempts, pause := s.attempts, backoff(s.attempts)
		s.mu.Unlock()
		log.Printf("Proxy: start attempt %d failed, next in %s: %s", attempts, pause, failure)
		s.Health.SetCaddyRunning(false)
		s.Health.SetError(failure)
		if s.OnChange != nil {
			s.OnChange()
		}
		return
	}

	log.Printf("Proxy: the built-in proxy is running again")
	s.Health.SetCaddyRunning(true)
	s.Health.SetError("")
	s.reset()
	if s.OnUp != nil {
		s.OnUp(ctx)
	}
	if s.OnChange != nil {
		s.OnChange()
	}
}

// reportDown reports whether the proxy going away at now may send a beat of
// its own: at most once per DownReportInterval.
func (s *Supervisor) reportDown(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.downReportedAt.IsZero() && now.Sub(s.downReportedAt) < DownReportInterval {
		return false
	}
	s.downReportedAt = now
	return true
}

// reset clears the retry state and reports whether there was any.
func (s *Supervisor) reset() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	had := s.attempts > 0
	s.attempts, s.lastError, s.nextAt = 0, "", time.Time{}
	return had
}
