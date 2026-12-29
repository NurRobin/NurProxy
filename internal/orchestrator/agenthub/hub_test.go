package agenthub

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func TestPublishRecoveryPolicyTyped(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()

	if !h.PublishRecoveryPolicy("a1", true) {
		t.Fatal("policy should be delivered")
	}
	ev := <-ch
	if ev.Type != EventRecoveryPolicy {
		t.Fatalf("event type = %q, want %q", ev.Type, EventRecoveryPolicy)
	}
	var got proxymodel.RecoveryPolicyEnvelope
	if err := json.Unmarshal(ev.Data, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Policy.SafeAutoRepair {
		t.Fatal("safe auto repair policy was not preserved")
	}
}

func TestPublishManagedIntentSetKeepsSignedDesiredStateAtomic(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()
	set := helperprotocol.NormalizeManagedIntentSet(proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{{ArtifactID: "dom-1", Backend: "nginx", Route: proxymodel.Route{Host: "app.example", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}}}}})
	now := time.Date(2026, 8, 29, 17, 0, 0, 0, time.UTC)
	revision, err := helperprotocol.Digest(set)
	if err != nil {
		t.Fatal(err)
	}
	intent := helperprotocol.ApplyIntent{AgentID: "a1", HelperInstanceID: "helper-1", OperationID: "apply-1", DesiredStateRevision: revision, Resources: []string{"dom-1"}, Artifacts: []helperprotocol.LogicalArtifact{}, DeletionSet: []helperprotocol.ManagedDeletion{}, Routes: set.Intents, CertificateKeep: []string{}, AuthorizationKind: helperprotocol.AuthorizationStoredConvergence, AuthorizationEventID: "event-1", IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := helperprotocol.Sign("key-1", private, helperprotocol.NewEnvelope(helperprotocol.MessageApplyIntent, intent))
	if err != nil {
		t.Fatal(err)
	}
	if !h.PublishManagedIntentSet("a1", helperprotocol.ManagedIntentSetEnvelope{IntentSet: set, Intent: signed}) {
		t.Fatal("managed intent set was not delivered")
	}
	event := <-ch
	if event.Type != EventManagedRoutes {
		t.Fatalf("event type = %q", event.Type)
	}
	var decoded helperprotocol.ManagedIntentSetEnvelope
	if err := json.Unmarshal(event.Data, &decoded); err != nil || decoded.Validate() != nil {
		t.Fatalf("invalid managed envelope: %v", err)
	}
}

func TestPublishRepairRequestTyped(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()
	now := time.Now().UTC()
	want := recoverymodel.RepairRequest{OperationID: "op-1", DiagnosticID: "diag-1", Action: recoverymodel.ActionRemoveManagedTemp, StartedAt: now, InitialStep: recoverymodel.Step{Name: "planned", State: recoverymodel.OperationStatePlanned, At: now}}

	if !h.PublishRepairRequest("a1", want) {
		t.Fatal("repair request should be delivered")
	}
	ev := <-ch
	if ev.Type != EventRepairRequest {
		t.Fatalf("event type = %q, want %q", ev.Type, EventRepairRequest)
	}
	var got proxymodel.RepairRequestEnvelope
	if err := json.Unmarshal(ev.Data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Request != want {
		t.Fatalf("request = %#v, want %#v", got.Request, want)
	}
	if h.PublishRepairRequest("a1", recoverymodel.RepairRequest{}) {
		t.Fatal("invalid repair request must fail closed")
	}
}

func TestPublishToSubscriber(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()

	if !h.Connected("a1") {
		t.Fatal("expected a1 connected after Subscribe")
	}

	if !h.Publish("a1", Event{Type: EventPing}) {
		t.Fatal("Publish should report delivery to a connected agent")
	}

	ev := <-ch
	if ev.Type != EventPing {
		t.Errorf("got event type %q, want %q", ev.Type, EventPing)
	}
}

func TestPublishToUnknownAgent(t *testing.T) {
	h := New()
	if h.Connected("ghost") {
		t.Fatal("unknown agent should not be connected")
	}
	if h.Publish("ghost", Event{Type: EventPing}) {
		t.Error("Publish to an unconnected agent should return false")
	}
}

func TestUnsubscribeRemovesAgent(t *testing.T) {
	h := New()
	_, unsub := h.Subscribe("a1")
	unsub()
	if h.Connected("a1") {
		t.Error("agent should be disconnected after unsubscribe")
	}
	// Unsubscribing twice must be safe (idempotent).
	unsub()
}

func TestMultipleSubscribersBothReceive(t *testing.T) {
	h := New()
	ch1, unsub1 := h.Subscribe("a1")
	defer unsub1()
	ch2, unsub2 := h.Subscribe("a1")
	defer unsub2()

	h.Publish("a1", Event{Type: EventPing})

	for i, ch := range []<-chan Event{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.Type != EventPing {
				t.Errorf("subscriber %d: got %q", i, ev.Type)
			}
		default:
			t.Errorf("subscriber %d did not receive the event", i)
		}
	}
}

func TestPublishIntents(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()

	intents := []proxymodel.RouteIntent{{
		ArtifactID: "dom-1",
		Backend:    "caddy",
		Route:      proxymodel.Route{Host: "app.example.com"},
	}}
	if !h.PublishIntents("a1", intents) {
		t.Fatal("PublishIntents should deliver")
	}

	ev := <-ch
	if ev.Type != EventRoutes {
		t.Fatalf("got type %q, want %q", ev.Type, EventRoutes)
	}
	var got proxymodel.IntentSet
	if err := json.Unmarshal(ev.Data, &got); err != nil {
		t.Fatalf("unmarshal intents: %v", err)
	}
	if len(got.Intents) != 1 {
		t.Fatalf("got %d intents, want 1", len(got.Intents))
	}
	if got.Intents[0].ArtifactID != "dom-1" || got.Intents[0].Route.Host != "app.example.com" {
		t.Errorf("unexpected intent: %+v", got.Intents[0])
	}
}

func TestSubscribeCapsConcurrentStreamsPerAgent(t *testing.T) {
	h := New()

	chans := make([]<-chan Event, 0, maxStreamsPerAgent+1)
	for i := 0; i < maxStreamsPerAgent+1; i++ {
		ch, unsub := h.Subscribe("a1")
		defer unsub()
		chans = append(chans, ch)
	}

	// Only maxStreamsPerAgent streams may remain registered.
	h.mu.RLock()
	got := len(h.subs["a1"])
	h.mu.RUnlock()
	if got != maxStreamsPerAgent {
		t.Fatalf("agent has %d streams, want cap of %d", got, maxStreamsPerAgent)
	}

	// The oldest stream (chans[0]) must have been evicted: its channel is closed.
	select {
	case _, ok := <-chans[0]:
		if ok {
			t.Fatal("oldest stream should be evicted (channel closed), got a value")
		}
	default:
		t.Fatal("oldest stream channel should be closed after eviction, but it blocked")
	}

	// The surviving (newest) stream still receives events.
	if !h.Publish("a1", Event{Type: EventPing}) {
		t.Fatal("Publish should deliver to surviving stream")
	}
	newest := chans[len(chans)-1]
	select {
	case ev := <-newest:
		if ev.Type != EventPing {
			t.Errorf("got %q, want %q", ev.Type, EventPing)
		}
	default:
		t.Fatal("newest stream did not receive the event")
	}
}

func TestSubscribeCapIsPerAgentIndependent(t *testing.T) {
	h := New()

	// Saturate a1's cap.
	for i := 0; i < maxStreamsPerAgent+2; i++ {
		_, unsub := h.Subscribe("a1")
		defer unsub()
	}
	// a2 is a different agent and must be unaffected by a1's eviction.
	ch2, unsub2 := h.Subscribe("a2")
	defer unsub2()

	h.mu.RLock()
	gotA1 := len(h.subs["a1"])
	gotA2 := len(h.subs["a2"])
	h.mu.RUnlock()
	if gotA1 != maxStreamsPerAgent {
		t.Errorf("a1 has %d streams, want cap of %d", gotA1, maxStreamsPerAgent)
	}
	if gotA2 != 1 {
		t.Errorf("a2 has %d streams, want 1 (independent of a1)", gotA2)
	}

	if !h.Publish("a2", Event{Type: EventPing}) {
		t.Fatal("Publish to a2 should deliver")
	}
	select {
	case ev := <-ch2:
		if ev.Type != EventPing {
			t.Errorf("a2: got %q, want %q", ev.Type, EventPing)
		}
	default:
		t.Fatal("a2 stream did not receive the event")
	}
}

func TestEvictedStreamUnsubscribeIsSafe(t *testing.T) {
	h := New()

	// First stream will be evicted by the (maxStreamsPerAgent+1)-th Subscribe.
	_, unsubEvicted := h.Subscribe("a1")
	for i := 0; i < maxStreamsPerAgent; i++ {
		_, unsub := h.Subscribe("a1")
		defer unsub()
	}

	// Calling unsubscribe on an already-evicted stream must not panic
	// (double-close) and must leave the surviving streams intact.
	unsubEvicted()
	unsubEvicted() // idempotent

	h.mu.RLock()
	got := len(h.subs["a1"])
	h.mu.RUnlock()
	if got != maxStreamsPerAgent {
		t.Fatalf("agent has %d streams after evicted unsubscribe, want %d", got, maxStreamsPerAgent)
	}
}

func TestPublishDoesNotBlockWhenBufferFull(t *testing.T) {
	h := New()
	// Subscribe but never drain — fill past the buffer to prove Publish drops
	// rather than blocks.
	_, unsub := h.Subscribe("a1")
	defer unsub()
	for i := 0; i < 100; i++ {
		h.Publish("a1", Event{Type: EventPing})
	}
}

func TestPublishReportsWhetherAnySubscriberActuallyEnqueued(t *testing.T) {
	h := New()
	first, unsubFirst := h.Subscribe("a1")
	defer unsubFirst()
	second, unsubSecond := h.Subscribe("a1")
	defer unsubSecond()

	for i := 0; i < cap(first); i++ {
		if !h.Publish("a1", Event{Type: EventPing}) {
			t.Fatalf("fill publish %d unexpectedly failed", i)
		}
	}
	if h.Publish("a1", Event{Type: EventPing}) {
		t.Fatal("publish with every subscriber buffer full reported delivery")
	}

	<-second
	if !h.Publish("a1", Event{Type: EventPing}) {
		t.Fatal("publish with one available subscriber did not report delivery")
	}
}

// A desired-state snapshot replaces an older one still queued; other events
// keep their place and order.
func TestPublishReplacesQueuedSnapshot(t *testing.T) {
	ev := func(typ, data string) Event { return Event{Type: typ, Data: json.RawMessage(data)} }
	cases := []struct {
		name string
		in   []Event
		want []string // type:data in queue order
	}{
		{"single snapshot", []Event{ev(EventRoutes, `1`)}, []string{"routes:1"}},
		{"last routes wins", []Event{ev(EventRoutes, `1`), ev(EventRoutes, `2`), ev(EventRoutes, `3`)}, []string{"routes:3"}},
		{"managed replaces routes", []Event{ev(EventRoutes, `1`), ev(EventManagedRoutes, `2`)}, []string{"managed_routes:2"}},
		{"other events keep order", []Event{ev(EventPing, `1`), ev(EventRoutes, `2`), ev(EventUpgrade, `3`), ev(EventRoutes, `4`), ev(EventPing, `5`)},
			[]string{"ping:1", "upgrade:3", "routes:4", "ping:5"}},
		{"non-snapshots are not coalesced", []Event{ev(EventPing, `1`), ev(EventPing, `2`)}, []string{"ping:1", "ping:2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := New()
			ch, unsub := h.Subscribe("a1")
			defer unsub()
			for _, e := range tc.in {
				if !h.Publish("a1", e) {
					t.Fatalf("publish %s not delivered", e.Type)
				}
			}
			var got []string
			for len(ch) > 0 {
				e := <-ch
				got = append(got, e.Type+":"+string(e.Data))
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("queue = %v, want %v", got, tc.want)
			}
		})
	}
}

// Snapshots never fill the buffer: a stream that is not read keeps exactly
// the newest one, and later events still fit.
func TestSnapshotsDoNotFillBuffer(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	defer unsub()
	for i := 0; i < 3*cap(ch); i++ {
		if !h.PublishIntentSet("a1", proxymodel.IntentSet{Keep: []string{strconv.Itoa(i)}}) {
			t.Fatalf("snapshot %d not delivered", i)
		}
	}
	if len(ch) != 1 {
		t.Fatalf("queue holds %d events, want 1", len(ch))
	}
	var set proxymodel.IntentSet
	if err := json.Unmarshal((<-ch).Data, &set); err != nil {
		t.Fatal(err)
	}
	if want := strconv.Itoa(3*cap(ch) - 1); len(set.Keep) != 1 || set.Keep[0] != want {
		t.Errorf("queued snapshot keep = %v, want [%s]", set.Keep, want)
	}
}

// Concurrent publishers and a reader: every non-snapshot arrives once, in
// publish order per publisher, and the last snapshot is the newest.
func TestConcurrentPublishWithReader(t *testing.T) {
	h := New()
	ch, unsub := h.Subscribe("a1")
	done := make(chan struct{})
	var pings int
	var lastRoutes string
	go func() {
		defer close(done)
		for e := range ch {
			switch e.Type {
			case EventPing:
				pings++
			case EventRoutes:
				lastRoutes = string(e.Data)
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			for !h.Publish("a1", Event{Type: EventPing}) {
				runtime.Gosched()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			for !h.Publish("a1", Event{Type: EventRoutes, Data: json.RawMessage(strconv.Itoa(i))}) {
				runtime.Gosched()
			}
		}
	}()
	wg.Wait()
	unsub()
	<-done
	if pings != 500 {
		t.Errorf("got %d pings, want 500", pings)
	}
	if lastRoutes != "499" {
		t.Errorf("last routes = %q, want 499", lastRoutes)
	}
}

func TestPublishWithRevisionSetsEventID(t *testing.T) {
	h := New()
	ch, unsubscribe := h.Subscribe("agent-1")
	defer unsubscribe()
	cases := []struct {
		name    string
		publish func() bool
		typ, id string
	}{
		{"intent set", func() bool { return h.PublishIntentSetRev("agent-1", proxymodel.IntentSet{}, "rev-1") }, EventRoutes, "rev-1"},
		{"intent set without revision", func() bool { return h.PublishIntentSet("agent-1", proxymodel.IntentSet{}) }, EventRoutes, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.publish() {
				t.Fatal("not delivered")
			}
			ev := <-ch
			if ev.Type != tc.typ || ev.ID != tc.id {
				t.Fatalf("event %s id %q, want %s id %q", ev.Type, ev.ID, tc.typ, tc.id)
			}
		})
	}
}

// CheckReport closes the connections an agent's heartbeat does not report and
// says whether the agent holds a stream unknown here. Young connections are
// kept and suppress the reconnect hint: the beat may predate them.
func TestCheckReport(t *testing.T) {
	const grace = 20 * time.Second
	tests := []struct {
		name       string
		streams    []string // IDs held, all older than grace unless "young:"
		connected  bool
		reportedID string
		wantClosed int
		wantStale  bool
		wantLeft   int
	}{
		{name: "agent reads the held stream", streams: []string{"a"}, connected: true, reportedID: "a", wantLeft: 1},
		{name: "agent has no stream", streams: []string{"a"}, connected: false, wantClosed: 1, wantLeft: 0},
		{name: "agent reads another stream", streams: []string{"a"}, connected: true, reportedID: "b", wantClosed: 1, wantStale: true, wantLeft: 0},
		{name: "stale duplicate next to the read one", streams: []string{"a", "b"}, connected: true, reportedID: "b", wantClosed: 1, wantLeft: 1},
		{name: "hub holds none, agent thinks it is connected", connected: true, reportedID: "a", wantStale: true},
		{name: "young stream kept, no reconnect hint", streams: []string{"young:b"}, connected: true, reportedID: "a", wantLeft: 1},
		{name: "young stream kept for a beat without stream", streams: []string{"young:b"}, connected: false, wantLeft: 1},
		{name: "agent got no stream ID", streams: []string{"a"}, connected: true, wantLeft: 1},
		{name: "nothing held, nothing reported", connected: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := New()
			now := time.Now()
			chans := map[string]<-chan Event{}
			for _, id := range tc.streams {
				young := strings.HasPrefix(id, "young:")
				id = strings.TrimPrefix(id, "young:")
				ch, unsubscribe := h.SubscribeStream("agent-1", id)
				defer unsubscribe()
				if !young {
					h.mu.Lock()
					for sub := range h.subs["agent-1"] {
						if sub.id == id {
							sub.since = now.Add(-time.Minute)
						}
					}
					h.mu.Unlock()
				}
				chans[id] = ch
			}
			closed, stale := h.CheckReport("agent-1", tc.connected, tc.reportedID, now, grace)
			if closed != tc.wantClosed || stale != tc.wantStale {
				t.Fatalf("CheckReport = (%d, %t), want (%d, %t)", closed, stale, tc.wantClosed, tc.wantStale)
			}
			left := 0
			for _, ch := range chans {
				select {
				case _, open := <-ch:
					if open {
						left++
					}
				default:
					left++
				}
			}
			if left != tc.wantLeft {
				t.Errorf("open streams = %d, want %d", left, tc.wantLeft)
			}
			if h.Connected("agent-1") != (tc.wantLeft > 0) {
				t.Errorf("Connected = %t with %d streams left", h.Connected("agent-1"), tc.wantLeft)
			}
		})
	}
}

// TestPublishSkipsOversizedSnapshot: an agent ends its stream over a line it
// cannot read, so a desired state that large is not sent at all.
func TestPublishSkipsOversizedSnapshot(t *testing.T) {
	set := func(n int) proxymodel.IntentSet {
		return proxymodel.IntentSet{Keep: []string{strings.Repeat("k", n)}}
	}
	h := New()
	ch, unsubscribe := h.Subscribe("a")
	defer unsubscribe()
	var events []bool
	h.OnOversize(func(id string, _ Oversize, over bool) {
		if id != "a" {
			t.Errorf("event for %q", id)
		}
		events = append(events, over)
	})
	for range 2 {
		if h.PublishIntentSet("a", set(proxymodel.MaxStreamLineBytes)) {
			t.Error("oversized set reported as published")
		}
	}
	if o, over := h.Oversized("a"); !over || o.Bytes <= o.Limit || o.Since.IsZero() {
		t.Errorf("Oversized = %+v, %t", o, over)
	}
	if len(ch) != 0 {
		t.Fatal("oversized set reached the stream")
	}
	if !h.PublishIntentSet("a", set(proxymodel.MaxStreamLineBytes-1024)) {
		t.Error("a set within the limit was not published")
	}
	if _, over := h.Oversized("a"); over {
		t.Error("still oversized after a push went out")
	}
	if !slices.Equal(events, []bool{true, false}) {
		t.Errorf("events = %v, want one per change", events)
	}
}
