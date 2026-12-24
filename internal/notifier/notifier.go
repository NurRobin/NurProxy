// Package notifier delivers NurProxy lifecycle events to external sinks (#72).
// This is the issue's deliberate MVP shape: a single operator-configured
// webhook that mirrors (a filtered subset of) audit events, generalizable to
// stored per-notifier configs later. The dispatcher consumes the audit stream —
// every subsystem (API, reconciler, TLS renewer, agent ACKs) already audits its
// lifecycle events there, so hooking the audit insert covers all sources
// without touching each one.
package notifier

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Event is one lifecycle occurrence delivered to a sink. It mirrors the audit
// entry shape (that is the stream it is derived from).
type Event struct {
	// Action names what happened (e.g. "renewed", "cert_ca_unreachable").
	Action string `json:"action"`
	// EntityType / EntityID identify the subject ("domain", "certificate", ...).
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id"`
	// Actor is who triggered it; Source the channel (ui/api/mcp/agent/system).
	Actor  string `json:"actor,omitempty"`
	Source string `json:"source,omitempty"`
	// EntityName is the subject as a person knows it (agent name, domain
	// FQDN), filled in by the dispatcher's resolver; empty when unknown.
	EntityName string `json:"entity_name,omitempty"`
	// Details is the human-readable description.
	Details string `json:"details,omitempty"`
	// Link points at the subject in the dashboard; empty when no dashboard
	// URL is known.
	Link string `json:"link,omitempty"`
	// Time is when the event happened (UTC).
	Time time.Time `json:"time"`
}

// Sink delivers one event to an external system. Implementations must be safe
// for concurrent use; delivery errors are the sink's to report (the dispatcher
// logs and drops — notification delivery is best-effort by design and must
// never block or fail the operation that produced the event).
type Sink interface {
	// Notify delivers the event. The context carries the delivery timeout.
	Notify(ctx context.Context, ev Event) error
}

// DefaultEvents is the curated action set delivered when the operator has not
// configured an explicit filter: state-changing and failure events an operator
// wants to hear about, WITHOUT the high-frequency routine noise (apply,
// heartbeat-driven status flaps would drown a chat channel). Keep this list
// boring: adding a noisy action here spams every default-configured webhook.
//
// status_change covers an agent going offline and coming back; failover and
// DNS/route failures are included because they are exactly the events an
// operator who is not looking at the dashboard needs to hear about. So are
// the built-in proxy stopping (caddy_state, only written for built-in
// agents) and a backend that stays unreachable (backend_down, written after
// a minute, not on every blip), and the tunnel of a tunnel edge going down
// and coming back (tunnel_down/tunnel_recovered, also after a minute).
var DefaultEvents = []string{
	"status_change", "caddy_state", "backend_down", "backend_recovered", "edge_unreachable",
	"tunnel_down", "tunnel_recovered",
	"failover", "failover_all_down", "upgrade_failed",
	"cert_issued", "renewed", "renew_failed", "issue_failed",
	"cert_rate_limited", "cert_ca_unreachable",
	"dns_create_failed", "dns_update_failed", "dns_takeover",
	"apply_failed", "route_push_failed", "config_push_failed", "config_push_recovered", "drift_detected", "drifted",
	"adopt", "delete",
}

// NoEvents is the stored filter value meaning "deliver nothing". An empty
// filter falls back to DefaultEvents, so switching every event off needs an
// explicit marker; it matches no real action.
const NoEvents = "none"

// Actions that report on the delivery itself: the webhook stopped accepting
// events, or accepts them again. They are written to the audit log like any
// other event but are never delivered: a failing webhook cannot be told that
// it is failing, and trying would produce the next failure report.
const (
	ActionDeliveryFailed = "webhook_delivery_failed"
	ActionDelivered      = "webhook_delivered"
)

// queueSize bounds the in-memory event buffer. A burst beyond it drops the
// OLDEST queued events (the newest state is the interesting one) — an
// unreachable webhook must never grow memory without bound.
const queueSize = 256

// Dispatcher fans audit-derived events out to a sink, asynchronously: Publish
// never blocks the caller beyond a queue append. Filtering happens at publish
// time against the configured action set.
type Dispatcher struct {
	sink Sink
	// filter resolves the action allow-list at publish time (nil entries =
	// DefaultEvents), so settings changes take effect without a restart.
	filter func() []string
	logger *slog.Logger
	// enrich fills in EntityName and Link before delivery; nil leaves events
	// as published.
	enrich func(*Event)
	// begin is called before every delivery and returns the callback for its
	// outcome; nil means nobody asks.
	begin func(Event) func(error)

	mu     sync.Mutex
	queue  chan Event
	closed bool
}

// New builds a dispatcher over sink. filter returns the allowed action list
// (empty = DefaultEvents); it is consulted per event so config changes apply
// live. Call Start to launch the delivery worker.
func New(sink Sink, filter func() []string, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		sink:   sink,
		filter: filter,
		logger: logger,
		queue:  make(chan Event, queueSize),
	}
}

// WithEnrich sets a resolver that fills in an event's EntityName and Link right
// before delivery, off the publishing goroutine (it may query the database).
// Returns the receiver for chaining.
func (d *Dispatcher) WithEnrich(fn func(*Event)) *Dispatcher {
	d.enrich = fn
	return d
}

// WithResult sets a callback that is called right before every delivery and
// returns the function to tell the outcome: the sink's error, nil on success.
// Both run on the delivery goroutine. Being asked first lets the receiver
// note which configuration the delivery starts with; a delivery can take up
// to 30 seconds, and the configuration may change meanwhile. The outcome is
// not told when the dispatcher was stopped during the delivery: that error
// says nothing about the receiver. It is how the orchestrator remembers
// whether notifications get through. Returns the receiver for chaining.
func (d *Dispatcher) WithResult(fn func(Event) func(error)) *Dispatcher {
	d.begin = fn
	return d
}

// Start launches the delivery worker until ctx is done.
func (d *Dispatcher) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-d.queue:
				// Per-event delivery timeout; the sink implements its own retries
				// within it. A failure is logged and the event dropped — delivery
				// is best-effort and must never wedge the queue.
				if d.enrich != nil {
					d.enrich(&ev)
				}
				var result func(error)
				if d.begin != nil {
					result = d.begin(ev)
				}
				dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				err := d.sink.Notify(dctx, ev)
				cancel()
				// Shutting down: an aborted delivery is not a failing receiver.
				if ctx.Err() != nil {
					return
				}
				// A cancellation from elsewhere says nothing about the receiver either.
				if errors.Is(err, context.Canceled) {
					continue
				}
				if err != nil {
					d.logger.WarnContext(ctx, "notifier: delivery failed (event dropped)",
						slog.String("action", ev.Action),
						slog.String("entity", ev.EntityType+"/"+ev.EntityID),
						slog.Any("error", err))
				}
				if result != nil {
					result(err)
				}
			}
		}
	}()
}

// Publish enqueues an event if its action passes the filter. Never blocks: on
// a full queue the oldest event is dropped to make room. Safe from any
// goroutine. Reports about the delivery itself are never enqueued, whatever
// the filter says.
func (d *Dispatcher) Publish(ev Event) {
	if ev.Action == ActionDeliveryFailed || ev.Action == ActionDelivered {
		return
	}
	if !d.actionAllowed(ev.Action) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	for {
		select {
		case d.queue <- ev:
			return
		default:
			// Full: drop the oldest and retry — the newest state wins.
			select {
			case <-d.queue:
			default:
			}
		}
	}
}

func (d *Dispatcher) actionAllowed(action string) bool {
	allowed := DefaultEvents
	if d.filter != nil {
		if custom := d.filter(); len(custom) > 0 {
			allowed = custom
		}
	}
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), action) {
			return true
		}
	}
	return false
}
