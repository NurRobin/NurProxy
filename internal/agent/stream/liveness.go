package stream

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// defaultIdleTimeout is how long the stream may stay silent before the agent
// treats it as dead. The orchestrator sends a keepalive every 20 s, so this is
// two and a half missed keepalives. Without it a half-open connection (a NAT
// entry dropped, a middlebox that keeps answering TCP) went unnoticed for
// minutes or for good.
const defaultIdleTimeout = 50 * time.Second

// errStreamIdle ends a stream that sent nothing for idleTimeout.
var errStreamIdle = errors.New("no data from the orchestrator within the idle timeout")

// errStreamDropped ends a stream the orchestrator reported it does not hold.
var errStreamDropped = errors.New("orchestrator does not hold this stream")

// firstRetries are the waits before the first reconnect attempts after the
// stream dropped. A restarted orchestrator is usually back within a second,
// so the agent comes back quickly; after these the wait doubles up to
// maxBackoff.
var firstRetries = []time.Duration{300 * time.Millisecond, time.Second, 2 * time.Second}

// retryJitter spreads each wait by up to ±30 % so many agents do not all
// reconnect in the same instant.
const retryJitter = 0.3

// reconnectDelay is the wait before reconnect attempt n (0-based). rnd is a
// uniform value in [0, 1) that picks the jitter.
func reconnectDelay(n int, rnd float64) time.Duration {
	var base time.Duration
	if n < len(firstRetries) {
		base = firstRetries[n]
	} else {
		base = firstRetries[len(firstRetries)-1]
		for i := len(firstRetries) - 1; i < n && base < maxBackoff; i++ {
			base *= 2
		}
		if base > maxBackoff {
			base = maxBackoff
		}
	}
	return time.Duration(float64(base) * (1 - retryJitter + 2*retryJitter*rnd))
}

// liveness is the state of the current stream connection: what the heartbeat
// reports, and how to drop the connection from outside the read loop.
type liveness struct {
	mu        sync.Mutex
	connected bool
	id        string
	since     time.Time
	cancel    context.CancelCauseFunc
}

func (l *liveness) up(id string, since time.Time, cancel context.CancelCauseFunc) {
	l.mu.Lock()
	l.connected, l.id, l.since, l.cancel = true, id, since, cancel
	l.mu.Unlock()
}

func (l *liveness) down() {
	l.mu.Lock()
	l.connected, l.id, l.since, l.cancel = false, "", time.Time{}, nil
	l.mu.Unlock()
}

// StreamReport returns the agent's view of its stream for the heartbeat.
func (c *Client) StreamReport() models.AgentStreamReport {
	c.live.mu.Lock()
	defer c.live.mu.Unlock()
	if !c.live.connected {
		return models.AgentStreamReport{}
	}
	since := c.live.since
	return models.AgentStreamReport{Connected: true, ID: c.live.id, Since: &since}
}

// DropStream closes the current stream when its ID is id (any stream for an
// empty id), so Run reconnects. The heartbeat calls it when the orchestrator
// answers that it does not hold the stream the agent reported.
func (c *Client) DropStream(id string) {
	c.live.mu.Lock()
	defer c.live.mu.Unlock()
	if !c.live.connected || c.live.cancel == nil || (id != "" && id != c.live.id) {
		return
	}
	c.live.cancel(errStreamDropped)
}

func (c *Client) idleLimit() time.Duration {
	if c.idleTimeout > 0 {
		return c.idleTimeout
	}
	return defaultIdleTimeout
}

func (c *Client) retryDelay(n int) time.Duration {
	rnd := rand.Float64
	if c.jitter != nil {
		rnd = c.jitter
	}
	return reconnectDelay(n, rnd())
}

func (c *Client) wait(ctx context.Context, d time.Duration) bool {
	if c.sleepFn != nil {
		return c.sleepFn(ctx, d)
	}
	return sleep(ctx, d)
}
