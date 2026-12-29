// Package eventhub fans change hints out to the dashboard's event streams
// (GET /api/v1/events). An event names only what changed (a topic and an
// object id), never its contents: a browser that hears of a change reloads
// the object through the regular, authenticated endpoints.
//
// Publishing never blocks. A subscriber whose buffer is full loses the event
// and is marked for a resync instead, which tells the browser to reload
// everything it shows.
package eventhub

import (
	"errors"
	"sync"
)

// Topics the dashboard listens for.
const (
	TopicDomain    = "domain"
	TopicAgent     = "agent"
	TopicServer    = "server"
	TopicArtifact  = "artifact"
	TopicCert      = "cert"
	TopicRecovery  = "recovery"
	TopicAttention = "attention"
	TopicAudit     = "audit"
)

// Event is one change hint.
type Event struct {
	Topic string `json:"topic"`
	ID    string `json:"id,omitempty"`
}

// Defaults for New.
const (
	DefaultBuffer    = 64
	DefaultMaxPerKey = 4
	DefaultMaxTotal  = 256
)

// ErrLimit means the credential already holds the allowed number of streams.
var ErrLimit = errors.New("eventhub: too many event streams for this session")

// ErrFull means the hub holds its total number of streams.
var ErrFull = errors.New("eventhub: too many event streams")

// Options sizes a Hub. Zero values take the defaults.
type Options struct {
	// Buffer is the number of events a subscriber may lag behind before it is
	// marked for a resync.
	Buffer int
	// MaxPerKey bounds the streams one credential (session or API key) holds.
	MaxPerKey int
	// MaxTotal bounds all streams together.
	MaxTotal int
}

// Hub is safe for concurrent use. A nil *Hub publishes nothing.
type Hub struct {
	mu        sync.Mutex
	subs      map[*Subscription]struct{}
	perKey    map[string]int
	buffer    int
	maxPerKey int
	maxTotal  int
}

// New returns an empty hub.
func New(o Options) *Hub {
	if o.Buffer <= 0 {
		o.Buffer = DefaultBuffer
	}
	if o.MaxPerKey <= 0 {
		o.MaxPerKey = DefaultMaxPerKey
	}
	if o.MaxTotal <= 0 {
		o.MaxTotal = DefaultMaxTotal
	}
	return &Hub{
		subs:      make(map[*Subscription]struct{}),
		perKey:    make(map[string]int),
		buffer:    o.Buffer,
		maxPerKey: o.MaxPerKey,
		maxTotal:  o.MaxTotal,
	}
}

// Subscription is one open stream.
type Subscription struct {
	hub    *Hub
	key    string
	events chan Event
	resync chan struct{}
	done   chan struct{}
	once   sync.Once
}

// Subscribe opens a stream for the credential key. It fails with ErrLimit
// when key already holds MaxPerKey streams and with ErrFull when the hub
// holds MaxTotal. The caller must Close the subscription.
func (h *Hub) Subscribe(key string) (*Subscription, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perKey[key] >= h.maxPerKey {
		return nil, ErrLimit
	}
	if len(h.subs) >= h.maxTotal {
		return nil, ErrFull
	}
	s := &Subscription{
		hub:    h,
		key:    key,
		events: make(chan Event, h.buffer),
		resync: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	h.subs[s] = struct{}{}
	h.perKey[key]++
	return s, nil
}

// Events delivers the change hints in order.
func (s *Subscription) Events() <-chan Event { return s.events }

// Resync fires when events were lost; the stream then tells the browser to
// reload everything. Events still queued are superseded by it.
func (s *Subscription) Resync() <-chan struct{} { return s.resync }

// Done is closed when the subscription ends, by Close or by CloseKey.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Close ends the subscription. It is safe to call more than once.
func (s *Subscription) Close() {
	s.once.Do(func() {
		h := s.hub
		h.mu.Lock()
		if _, ok := h.subs[s]; ok {
			delete(h.subs, s)
			if h.perKey[s.key]--; h.perKey[s.key] <= 0 {
				delete(h.perKey, s.key)
			}
		}
		h.mu.Unlock()
		close(s.done)
	})
}

// Publish hands ev to every subscriber without blocking. A subscriber that
// cannot take it is marked for a resync.
func (h *Hub) Publish(ev Event) {
	if h == nil || ev.Topic == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		select {
		case s.events <- ev:
		default:
			select {
			case s.resync <- struct{}{}:
			default: // already marked
			}
		}
	}
}

// CloseKey ends every stream of the credential key, for a logout or a
// revoked API key.
func (h *Hub) CloseKey(key string) {
	h.CloseWhere(func(k string) bool { return k == key })
}

// CloseWhere ends every stream whose credential key matches.
func (h *Hub) CloseWhere(match func(key string) bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	var hit []*Subscription
	for s := range h.subs {
		if match(s.key) {
			hit = append(hit, s)
		}
	}
	h.mu.Unlock()
	for _, s := range hit {
		s.Close()
	}
}

// Len is the number of open streams.
func (h *Hub) Len() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
