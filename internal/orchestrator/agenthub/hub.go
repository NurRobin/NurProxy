// Package agenthub maintains the live, agent-initiated connections that let the
// orchestrator push configuration to agents the instant it changes — without
// ever needing to reach the agent inbound.
//
// The model mirrors how production fleet agents work (Cloudflare Tunnel,
// Tailscale, the GitHub Actions runner): the agent dials out and holds one
// long-lived connection (here, an SSE stream); the orchestrator pushes events
// down it. The open connection is also the strongest possible liveness signal —
// no inbound probing, no NAT holes, no polling lag.
package agenthub

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// Event is a single message pushed to an agent over its stream.
type Event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
	// ID is sent as the SSE "id:" line. For a desired-state snapshot it is
	// the revision of that state; an agent that predates revisions ignores it.
	ID string `json:"id,omitempty"`
}

// Event type constants.
const (
	// EventRoutes carries the agent's full desired intent set (a sync snapshot).
	// As of Phase 3 the payload is a proxymodel.IntentSet, not pre-rendered Caddy
	// JSON: the agent renders the intent natively and reports the rendered
	// artifact back in its apply-ACK (§3/B1).
	EventRoutes = "routes"
	// EventPing is a keepalive used to detect dead connections promptly.
	EventPing = "ping"
	// EventLogTail asks the agent to start an on-demand log tail (§15). The payload
	// is a proxymodel.LogTailRequest. The agent tails the file and POSTs LogChunks
	// back up the control plane; it never opens an inbound connection (invariant #2).
	EventLogTail = "log_tail"
	// EventLogTailStop asks the agent to stop a tail session (§15). The payload is a
	// proxymodel.LogTailStop. Pushed when the operator closes the dashboard log view.
	EventLogTailStop    = "log_tail_stop"
	EventRecoveryPolicy = "recovery_policy"
	EventRepairRequest  = "repair_request"
	EventManagedRoutes  = "managed_routes"
	// EventCertUploadRequest asks the agent to upload a certificate bundle it
	// discovered on its host (#80). The payload is a proxymodel.CertUploadRequest.
	EventCertUploadRequest = "cert_upload_request"
	// EventUpgrade asks the agent to upgrade itself (#73). The payload is a
	// models.UpgradeCommand; progress comes back on the upgrade report endpoint.
	EventUpgrade = "upgrade"
	// EventProxyRestart asks the agent to restart its built-in proxy. It has no
	// payload. Only sent to agents that announced models.AgentFeatureProxyRestart.
	EventProxyRestart = "proxy_restart"
	// EventRecoveryWake tells the agent to fetch its recovery plans now, e.g.
	// after an operator confirmed one. No payload. Only sent to agents that
	// announced models.AgentFeatureRecoveryWake.
	EventRecoveryWake = "recovery_wake"
	// EventDetectNow asks the agent to drop its cached proxy detection and
	// report a fresh one. No payload. Only sent to agents that announced
	// models.AgentFeatureDetectNow.
	EventDetectNow = "detect_now"
	// EventIPRefresh asks a DDNS agent to look its public address up again
	// and send a heartbeat now: the orchestrator saw it from another address.
	// No payload. Only sent to agents that announced
	// models.AgentFeatureIPRefresh.
	EventIPRefresh = "ip_refresh"
	// EventReachProbe asks an agent to serve a one-time answer for a
	// reachability check (payload models.ReachProbeRequest). Only sent to an
	// agent that announced models.AgentFeatureReachProbe.
	EventReachProbe = "reach_probe"
	// EventReachProbeRun asks an agent to check another agent from its own
	// network (payload models.ReachProbeRun) and report over POST
	// .../reach/report. Only sent to an agent that announced
	// models.AgentFeatureReachProber.
	EventReachProbeRun = "reach_probe_run"
	// EventTunnel tells a tunnel edge which tunnel connector to run (payload
	// models.TunnelAssignment). Deliberately not part of the IntentSet, so
	// the root helper never sees it. Only sent to an agent that announced the
	// tunnel type's connector feature (models.AgentFeatureTunnelCloudflared).
	EventTunnel = "tunnel"
)

// maxStreamsPerAgent caps how many concurrent SSE streams a single agent may
// hold open. A legitimate agent keeps exactly one stream; the small surplus
// tolerates a reconnect racing a stale connection's teardown. Without a cap, a
// misbehaving or hostile agent could open unbounded streams, each costing a
// goroutine, a connection and fan-out work on every publish. When a new stream
// would exceed the cap, the oldest stream for that agent is evicted (its channel
// closed) so at most maxStreamsPerAgent remain.
const maxStreamsPerAgent = 2

// subscriber is one live connection for an agent.
type subscriber struct {
	ch  chan Event
	seq uint64 // monotonic registration order; lower == older
	// id names the connection to the agent (models.StreamIDHeader); since is
	// when it was registered. Both serve CheckReport.
	id     string
	since  time.Time
	origin Origin
	// mu serializes publishers on this connection, so replacing a queued
	// snapshot (offer) never interleaves with another publish.
	mu sync.Mutex
}

// isSnapshot reports whether events of type t carry the agent's complete
// desired state. Only the newest one matters, so a new one replaces any still
// queued instead of queueing behind it.
func isSnapshot(t string) bool {
	return t == EventRoutes || t == EventManagedRoutes
}

// offer enqueues ev without blocking and reports whether it fit. A snapshot
// first takes every older snapshot out of the queue; other events keep their
// order. The connection's reader may take events meanwhile, which only means
// it got them earlier.
func (s *subscriber) offer(ev Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if isSnapshot(ev.Type) {
		s.dropQueuedSnapshots()
	}
	select {
	case s.ch <- ev:
		return true
	default:
		return false
	}
}

func (s *subscriber) dropQueuedSnapshots() {
	queued := len(s.ch)
	if queued == 0 {
		return
	}
	kept := make([]Event, 0, queued)
	for i := 0; i < queued; i++ {
		var ev Event
		select {
		case ev = <-s.ch:
		default:
			i = queued // the reader took the rest
			continue
		}
		if !isSnapshot(ev.Type) {
			kept = append(kept, ev)
		}
	}
	// Fits: only this publisher adds, and it took out at least as many.
	for _, ev := range kept {
		s.ch <- ev
	}
}

func (h *Hub) PublishManagedIntentSet(agentID string, envelope helperprotocol.ManagedIntentSetEnvelope) bool {
	return h.PublishManagedIntentSetRev(agentID, envelope, "")
}

// PublishManagedIntentSetRev is PublishManagedIntentSet for the desired state
// with revision rev.
func (h *Hub) PublishManagedIntentSetRev(agentID string, envelope helperprotocol.ManagedIntentSetEnvelope, rev string) bool {
	if envelope.Validate() != nil {
		return false
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return false
	}
	return h.publishSnapshot(agentID, Event{Type: EventManagedRoutes, Data: data, ID: rev})
}

// Hub tracks live agent connections and fans events out to them. It is safe for
// concurrent use. An agent may briefly have more than one connection (e.g. a
// reconnect racing a stale connection's teardown), so subscribers are tracked
// as a set per agent and every one receives each event — up to a per-agent cap
// (maxStreamsPerAgent) that evicts the oldest stream to bound resource use.
type Hub struct {
	mu      sync.RWMutex
	subs    map[string]map[*subscriber]struct{} // agentID -> set of subscribers
	nextSeq uint64                              // monotonic counter for subscriber ordering
	// hist keeps per-agent stream history (reconnects, last disconnect) in
	// memory only; it starts empty with every orchestrator start.
	hist    map[string]*agentHistory
	now     func() time.Time
	started time.Time

	oversizeMu sync.Mutex
	oversized  map[string]Oversize // agents whose desired state is too large to send
	onOversize func(agentID string, o Oversize, over bool)
}

// Oversize says that an agent's desired state is longer than the agent reads,
// so the agent gets no change until it is smaller.
type Oversize struct {
	Bytes int       `json:"bytes"`
	Limit int       `json:"limit"`
	Since time.Time `json:"since"`
}

func (o Oversize) String() string {
	return fmt.Sprintf("the agent gets no changes and no renewed certificates: its configuration takes %d KiB and it reads at most %d KiB; use fewer or smaller error pages, or fewer domains on this agent",
		(o.Bytes+1023)>>10, o.Limit>>10)
}

// Oversized returns the state of an agent whose desired state was last refused
// as too large and not sent since. It starts empty with every orchestrator
// start and is filled again by the next push.
func (h *Hub) Oversized(agentID string) (Oversize, bool) {
	h.oversizeMu.Lock()
	defer h.oversizeMu.Unlock()
	o, ok := h.oversized[agentID]
	return o, ok
}

// OnOversize sets the function called when an agent's desired state becomes
// too large to send (over) and when one was sent again. Set it before the
// first push.
func (h *Hub) OnOversize(fn func(agentID string, o Oversize, over bool)) {
	h.oversizeMu.Lock()
	defer h.oversizeMu.Unlock()
	h.onOversize = fn
}

// noteOversize stores whether agentID's desired state is too large and reports
// a change of that.
func (h *Hub) noteOversize(agentID string, bytes int, over bool) {
	h.oversizeMu.Lock()
	o, was := h.oversized[agentID]
	if over {
		if !was {
			o.Since = h.now().UTC()
		}
		o.Bytes, o.Limit = bytes, proxymodel.MaxStreamLineBytes
		h.oversized[agentID] = o
	} else {
		delete(h.oversized, agentID)
	}
	fn := h.onOversize
	h.oversizeMu.Unlock()
	if over != was && fn != nil {
		fn(agentID, o, over)
	}
}

// New creates an empty Hub.
func New() *Hub {
	return newWithClock(time.Now)
}

func newWithClock(now func() time.Time) *Hub {
	return &Hub{subs: make(map[string]map[*subscriber]struct{}), hist: make(map[string]*agentHistory), oversized: make(map[string]Oversize), now: now, started: now()}
}

// Subscribe registers a new connection for agentID and returns its event channel
// plus an unsubscribe function that must be called when the connection ends. The
// channel is buffered so a slow consumer doesn't block publishers. A desired-state
// snapshot replaces an older one still queued, so snapshots cannot fill it; if
// other events do, further events for that connection are dropped and the
// reconciler's next periodic push restores the desired state.
func (h *Hub) Subscribe(agentID string) (<-chan Event, func()) {
	return h.SubscribeStream(agentID, "")
}

// SubscribeStream is Subscribe for a connection the agent knows as streamID.
func (h *Hub) SubscribeStream(agentID, streamID string) (<-chan Event, func()) {
	return h.SubscribeStreamFrom(agentID, streamID, Origin{})
}

// SubscribeStreamFrom is SubscribeStream for a connection that came from
// origin (shown by Connection).
func (h *Hub) SubscribeStreamFrom(agentID, streamID string, origin Origin) (<-chan Event, func()) {
	sub := &subscriber{ch: make(chan Event, 16), id: streamID, since: h.now(), origin: origin}

	h.mu.Lock()
	h.noteOpenLocked(agentID, sub.since)
	if h.subs[agentID] == nil {
		h.subs[agentID] = make(map[*subscriber]struct{})
	}
	sub.seq = h.nextSeq
	h.nextSeq++
	set := h.subs[agentID]
	// Cap concurrent streams per agent: evict the oldest until adding this one
	// leaves at most maxStreamsPerAgent. Eviction closes the stale channel so its
	// handler tears down; legitimate single-stream agents are never affected, and
	// a reconnect racing a not-yet-torn-down stale stream still fits.
	for len(set) >= maxStreamsPerAgent {
		var oldest *subscriber
		for s := range set {
			if oldest == nil || s.seq < oldest.seq {
				oldest = s
			}
		}
		delete(set, oldest)
		close(oldest.ch)
	}
	set[sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			set, ok := h.subs[agentID]
			_, stillMember := set[sub]
			if ok && stillMember {
				delete(set, sub)
				if len(set) == 0 {
					delete(h.subs, agentID)
					h.noteGoneLocked(agentID, h.now())
				}
			}
			h.mu.Unlock()
			// If we were evicted (no longer a member), the eviction path already
			// closed our channel — closing again would panic. Only close when we
			// removed ourselves.
			if stillMember {
				close(sub.ch)
			}
		})
	}

	return sub.ch, unsubscribe
}

// CheckReport compares an agent's heartbeat report of its stream with the
// connections held here. A connection the agent does not report (it has none,
// or a different one) is closed: nobody reads it, and events pushed into it
// would be lost while the agent looks connected. It returns true when the
// agent reports a stream this hub does not hold, so the agent should drop it
// and reconnect.
//
// Connections registered less than grace ago are left alone, and their
// presence keeps the agent from being told to reconnect: the heartbeat may
// have been put together before that connection was up.
func (h *Hub) CheckReport(agentID string, connected bool, streamID string, now time.Time, grace time.Duration) (closed int, agentStale bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.subs[agentID]
	held, young := false, false
	for sub := range set {
		if connected && streamID != "" && sub.id == streamID {
			held = true
			continue
		}
		if now.Sub(sub.since) < grace {
			young = true
			continue
		}
		if connected && streamID == "" {
			// The agent got no ID from us (stripped header): it cannot say
			// which connection it reads, so nothing is closed.
			continue
		}
		delete(set, sub)
		close(sub.ch)
		closed++
	}
	if len(set) == 0 {
		delete(h.subs, agentID)
		if closed > 0 {
			h.noteGoneLocked(agentID, now)
		}
	}
	return closed, connected && streamID != "" && !held && !young
}

// Connected reports whether the agent currently has at least one live connection.
func (h *Hub) Connected(agentID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs[agentID]) > 0
}

// Publish sends ev to every live connection for agentID. It never blocks: a
// connection whose buffer is full simply drops this event, and a snapshot
// replaces an older one still queued (offer). Returns true only if at least one
// live connection actually enqueued the event.
func (h *Hub) Publish(agentID string, ev Event) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()

	set := h.subs[agentID]
	if len(set) == 0 {
		return false
	}
	delivered := false
	for sub := range set {
		if sub.offer(ev) {
			delivered = true
		}
	}
	return delivered
}

// PublishIntents is a convenience wrapper that pushes a full intent-set snapshot
// (the agent's complete desired state) with no cert material. The agent renders
// each intent natively and reconciles its managed set against the snapshot
// (§3/B1).
func (h *Hub) PublishIntents(agentID string, intents []proxymodel.RouteIntent) bool {
	return h.PublishIntentSet(agentID, proxymodel.IntentSet{Intents: intents})
}

// PublishIntentSet pushes a full intent-set snapshot that may carry cert bundles
// alongside the intents (§5/§7). The orchestrator gathers/issues the certs first,
// then pushes them with the config in one "everything is ready, go live" message;
// the agent installs the certs (InstallCerts) before applying any referencing
// config (preflight ordering). Certs ride this agent-initiated stream — there is
// no inbound probe of the agent (invariant #2).
func (h *Hub) PublishIntentSet(agentID string, set proxymodel.IntentSet) bool {
	return h.PublishIntentSetRev(agentID, set, "")
}

// PublishIntentSetRev is PublishIntentSet for the desired state with
// revision rev.
func (h *Hub) PublishIntentSetRev(agentID string, set proxymodel.IntentSet, rev string) bool {
	data, err := json.Marshal(set)
	if err != nil {
		return false
	}
	return h.publishSnapshot(agentID, Event{Type: EventRoutes, Data: data, ID: rev})
}

// publishSnapshot publishes a desired state unless its line is longer than
// the agent reads. Sending it would end the agent's stream, and again after
// every reconnect; without it the agent keeps what it runs and stays reachable.
func (h *Hub) publishSnapshot(agentID string, ev Event) bool {
	if n := len("data: \n") + len(ev.Data); n > proxymodel.MaxStreamLineBytes {
		h.noteOversize(agentID, n, true)
		return false
	}
	if !h.Publish(agentID, ev) {
		return false
	}
	h.noteOversize(agentID, 0, false)
	return true
}

// PublishUpgrade pushes a self-update command. It reports whether a live
// stream accepted it.
func (h *Hub) PublishUpgrade(agentID string, cmd models.UpgradeCommand) bool {
	if cmd.Validate() != nil {
		return false
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		return false
	}
	return h.Publish(agentID, Event{Type: EventUpgrade, Data: data})
}

func (h *Hub) PublishRecoveryPolicy(agentID string, enabled bool) bool {
	envelope := proxymodel.RecoveryPolicyEnvelope{Policy: proxymodel.RecoveryPolicy{SafeAutoRepair: enabled}}
	data, err := json.Marshal(envelope)
	if err != nil {
		return false
	}
	return h.Publish(agentID, Event{Type: EventRecoveryPolicy, Data: data})
}

func (h *Hub) PublishRepairRequest(agentID string, request recoverymodel.RepairRequest) bool {
	envelope := proxymodel.RepairRequestEnvelope{Request: request}
	if err := envelope.Validate(); err != nil {
		return false
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return false
	}
	return h.Publish(agentID, Event{Type: EventRepairRequest, Data: data})
}
