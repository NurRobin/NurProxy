package agenthub

import (
	"time"
)

// Origin describes where an agent's stream came from, for display only. It
// never feeds a security decision (rate limits key on the transport peer).
type Origin struct {
	// Family is "ipv4", "ipv6" or "" when unknown.
	Family string
	// ViaProxy is set when the stream arrived through a reverse proxy in front
	// of the orchestrator.
	ViaProxy bool
}

// ConnState is what the hub knows about an agent's stream right now.
type ConnState struct {
	Connected bool
	// Since is when the newest stream was opened while connected, and when the
	// last one ended (or the hub started, if none was seen since) while not.
	Since time.Time
	// Origin of the newest stream; zero while not connected.
	Origin Origin
	// Reconnects counts streams opened within the last 24 h, not counting the
	// first one since the hub started.
	Reconnects int
	// CountingSince is set while the hub has run for less than 24 h: the
	// reconnect count only covers the time since then.
	CountingSince time.Time
}

const (
	reconnectWindow = 24 * time.Hour
	reconnectSlot   = 15 * time.Minute
	reconnectSlots  = int(reconnectWindow / reconnectSlot)
)

// reconnectRing counts stream opens per 15-minute slot over the last 24 h, so
// a flapping agent costs a fixed amount of memory.
type reconnectRing struct {
	slot  [reconnectSlots]int64 // slot number (unix time / reconnectSlot) a count belongs to
	count [reconnectSlots]int
}

func slotOf(t time.Time) int64 { return t.UnixNano() / int64(reconnectSlot) }

func (r *reconnectRing) add(now time.Time) {
	s := slotOf(now)
	i := int(s % int64(reconnectSlots))
	if r.slot[i] != s {
		r.slot[i], r.count[i] = s, 0
	}
	r.count[i]++
}

// total sums the slots that lie in the 24 h before now.
func (r *reconnectRing) total(now time.Time) int {
	cur := slotOf(now)
	n := 0
	for i := range r.slot {
		if s := r.slot[i]; s > cur-int64(reconnectSlots) && s <= cur {
			n += r.count[i]
		}
	}
	return n
}

// agentHistory outlives the agent's streams.
type agentHistory struct {
	opened     bool // a stream was opened since the hub started
	reconnects reconnectRing
	lastDown   time.Time
}

// history returns the agent's history, creating it. h.mu must be held.
func (h *Hub) history(agentID string) *agentHistory {
	hist := h.hist[agentID]
	if hist == nil {
		hist = &agentHistory{}
		h.hist[agentID] = hist
	}
	return hist
}

// noteOpenLocked records a new stream. h.mu must be held.
func (h *Hub) noteOpenLocked(agentID string, now time.Time) {
	hist := h.history(agentID)
	if hist.opened {
		hist.reconnects.add(now)
	}
	hist.opened = true
}

// noteGoneLocked records that the agent's last stream ended. h.mu must be held.
func (h *Hub) noteGoneLocked(agentID string, now time.Time) {
	h.history(agentID).lastDown = now
}

// Connection reports the state of agentID's stream.
func (h *Hub) Connection(agentID string) ConnState {
	now := h.now()
	h.mu.RLock()
	defer h.mu.RUnlock()
	var st ConnState
	var newest *subscriber
	for sub := range h.subs[agentID] {
		if newest == nil || sub.seq > newest.seq {
			newest = sub
		}
	}
	hist := h.hist[agentID]
	switch {
	case newest != nil:
		st.Connected, st.Since, st.Origin = true, newest.since, newest.origin
	case hist != nil && !hist.lastDown.IsZero():
		st.Since = hist.lastDown
	default:
		st.Since = h.started
	}
	if hist != nil {
		st.Reconnects = hist.reconnects.total(now)
	}
	if now.Sub(h.started) < reconnectWindow {
		st.CountingSince = h.started
	}
	return st
}
