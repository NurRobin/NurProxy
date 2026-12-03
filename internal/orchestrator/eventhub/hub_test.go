package eventhub

import (
	"errors"
	"reflect"
	"sync"
	"testing"
)

func recv(t *testing.T, s *Subscription) Event {
	t.Helper()
	select {
	case ev := <-s.Events():
		return ev
	default:
		t.Fatal("no event queued")
	}
	return Event{}
}

func TestPublishDeliversInOrder(t *testing.T) {
	h := New(Options{})
	s, err := h.Subscribe("session:a")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h.Publish(Event{Topic: TopicDomain, ID: "1"})
	h.Publish(Event{Topic: TopicAgent, ID: "edge"})
	h.Publish(Event{}) // no topic: dropped
	if got := recv(t, s); got != (Event{Topic: TopicDomain, ID: "1"}) {
		t.Fatalf("first = %+v", got)
	}
	if got := recv(t, s); got != (Event{Topic: TopicAgent, ID: "edge"}) {
		t.Fatalf("second = %+v", got)
	}
	select {
	case ev := <-s.Events():
		t.Fatalf("unexpected event %+v", ev)
	default:
	}
}

func TestFullBufferMarksResync(t *testing.T) {
	h := New(Options{Buffer: 2})
	slow, _ := h.Subscribe("session:slow")
	defer slow.Close()
	for i := 0; i < 5; i++ {
		h.Publish(Event{Topic: TopicDomain})
	}
	select {
	case <-slow.Resync():
	default:
		t.Fatal("overflow did not mark a resync")
	}
	// Marked once, not once per lost event.
	select {
	case <-slow.Resync():
		t.Fatal("resync fired twice")
	default:
	}
	if n := len(slow.Events()); n != 2 {
		t.Fatalf("queued = %d, want the 2 that fit", n)
	}
}

func TestPublishNeverBlocks(t *testing.T) {
	h := New(Options{Buffer: 1})
	s, _ := h.Subscribe("k")
	defer s.Close()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			h.Publish(Event{Topic: TopicCert})
		}
		close(done)
	}()
	<-done
}

func TestLimitPerKeyAndTotal(t *testing.T) {
	h := New(Options{MaxPerKey: 2, MaxTotal: 3})
	a1, err := h.Subscribe("session:a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Subscribe("session:a"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Subscribe("session:a"); !errors.Is(err, ErrLimit) {
		t.Fatalf("third stream of one session: err = %v, want ErrLimit", err)
	}
	if _, err := h.Subscribe("session:b"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Subscribe("session:c"); !errors.Is(err, ErrFull) {
		t.Fatalf("over total: err = %v, want ErrFull", err)
	}
	// Closing frees the slot, twice is harmless.
	a1.Close()
	a1.Close()
	if _, err := h.Subscribe("session:a"); err != nil {
		t.Fatalf("after close: %v", err)
	}
	if h.Len() != 3 {
		t.Fatalf("Len = %d, want 3", h.Len())
	}
}

func TestCloseUnsubscribes(t *testing.T) {
	h := New(Options{})
	s, _ := h.Subscribe("k")
	s.Close()
	select {
	case <-s.Done():
	default:
		t.Fatal("Done not closed")
	}
	h.Publish(Event{Topic: TopicDomain})
	if len(s.Events()) != 0 {
		t.Fatal("closed subscription still receives")
	}
	if h.Len() != 0 {
		t.Fatalf("Len = %d", h.Len())
	}
}

func TestCloseKeyEndsOnlyThatCredential(t *testing.T) {
	h := New(Options{})
	a, _ := h.Subscribe("session:a")
	a2, _ := h.Subscribe("session:a")
	b, _ := h.Subscribe("apikey:1")
	defer b.Close()
	h.CloseKey("session:a")
	for _, s := range []*Subscription{a, a2} {
		select {
		case <-s.Done():
		default:
			t.Fatal("logout left a stream open")
		}
	}
	select {
	case <-b.Done():
		t.Fatal("other credential closed")
	default:
	}
	// The slots are free again.
	for i := 0; i < DefaultMaxPerKey; i++ {
		if _, err := h.Subscribe("session:a"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNilHub(t *testing.T) {
	var h *Hub
	h.Publish(Event{Topic: TopicDomain})
	h.CloseKey("x")
	if h.Len() != 0 {
		t.Fatal("nil hub has streams")
	}
}

func TestConcurrentUse(t *testing.T) {
	h := New(Options{Buffer: 4, MaxPerKey: 100, MaxTotal: 1000})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s, err := h.Subscribe("k")
				if err != nil {
					continue
				}
				s.Close()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				h.Publish(Event{Topic: TopicAgent})
			}
		}()
	}
	wg.Wait()
	if h.Len() != 0 {
		t.Fatalf("Len = %d after all closed", h.Len())
	}
}

func TestFromAudit(t *testing.T) {
	tests := []struct {
		entity, id string
		want       []Event
	}{
		{"domain", "7", []Event{{Topic: TopicAudit}, {Topic: TopicDomain, ID: "7"}}},
		{"agent", "edge", []Event{{Topic: TopicAudit}, {Topic: TopicAgent, ID: "edge"}}},
		{"certificate", "a.example.com", []Event{{Topic: TopicAudit}, {Topic: TopicCert, ID: "a.example.com"}}},
		{"config_artifact", "dom-1", []Event{{Topic: TopicAudit}, {Topic: TopicArtifact, ID: "dom-1"}}},
		{"recovery_plan", "p", []Event{{Topic: TopicAudit}, {Topic: TopicRecovery, ID: "p"}}},
		{"server", "s1", []Event{{Topic: TopicAudit}, {Topic: TopicServer, ID: "s1"}}},
		{"setting", "acme_email", []Event{{Topic: TopicAudit}, {Topic: TopicAttention, ID: "acme_email"}}},
		{"system", "admin", []Event{{Topic: TopicAudit}}},
	}
	for _, tt := range tests {
		if got := FromAudit(tt.entity, tt.id); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("FromAudit(%q) = %+v, want %+v", tt.entity, got, tt.want)
		}
	}
}
