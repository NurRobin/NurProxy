package reachprobe

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

type fakeRoutes struct {
	mu      sync.Mutex
	mode    string
	fail    error
	routes  map[string]json.RawMessage
	removed []string
}

func (f *fakeRoutes) InsertRouteFirst(_ context.Context, route json.RawMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	var r struct {
		ID string `json:"@id"`
	}
	_ = json.Unmarshal(route, &r)
	f.routes[r.ID] = route
	return nil
}

func (f *fakeRoutes) RemoveRoute(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes, id)
	f.removed = append(f.removed, id)
	return nil
}

func (f *fakeRoutes) Mode() string { return f.mode }

func (f *fakeRoutes) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.routes)
}

const (
	testNonce  = "0123456789abcdef0123456789abcdef"
	testAnswer = "fedcba9876543210fedcba9876543210"
)

func newTest(t *testing.T, routes *fakeRoutes) (*Responder, chan models.ReachProbeReady) {
	t.Helper()
	ready := make(chan models.ReachProbeReady, 16)
	r := New(context.Background(), routes, func(_ context.Context, m models.ReachProbeReady) error {
		ready <- m
		return nil
	}, func() (int, int) { return 18080, 18443 })
	return r, ready
}

func waitReady(t *testing.T, ch chan models.ReachProbeReady) models.ReachProbeReady {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no ready message")
	}
	return models.ReachProbeReady{}
}

func TestRouteShape(t *testing.T) {
	var r struct {
		ID    string `json:"@id"`
		Match []struct {
			Path []string `json:"path"`
			Host []string `json:"host"`
		} `json:"match"`
		Handle []struct {
			Handler string `json:"handler"`
			Body    string `json:"body"`
		} `json:"handle"`
		Terminal bool `json:"terminal"`
	}
	if err := json.Unmarshal(Route(testNonce, testAnswer), &r); err != nil {
		t.Fatal(err)
	}
	if r.ID != RouteID(testNonce) || len(r.Match) != 1 || r.Match[0].Path[0] != models.ReachProbePath+testNonce ||
		len(r.Match[0].Host) != 0 || r.Handle[0].Handler != "static_response" || r.Handle[0].Body != testAnswer || !r.Terminal {
		t.Fatalf("route = %+v", r)
	}
}

func TestHandleBuiltIn(t *testing.T) {
	routes := &fakeRoutes{mode: "built-in", routes: map[string]json.RawMessage{}}
	r, ready := newTest(t, routes)
	r.Handle(models.ReachProbeRequest{Nonce: testNonce, Answer: testAnswer, TTL: models.ReachProbeMinTTL})
	m := waitReady(t, ready)
	if !m.Installed || m.Nonce != testNonce || m.HTTPPort != 18080 || m.HTTPSPort != 18443 || routes.count() != 1 {
		t.Fatalf("ready = %+v, routes = %d", m, routes.count())
	}

	// A route apply cleared every route; Reinstall puts the probe back.
	routes.mu.Lock()
	routes.routes = map[string]json.RawMessage{}
	routes.mu.Unlock()
	r.Reinstall(context.Background())
	if routes.count() != 1 {
		t.Fatal("probe route not restored after a route apply")
	}

	// The route goes away after the TTL.
	deadline := time.Now().Add(models.ReachProbeMinTTL*time.Second + 3*time.Second)
	for routes.count() != 0 || r.Active() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("probe route outlived its TTL")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestHandleExistingModeAddsNoRoute(t *testing.T) {
	routes := &fakeRoutes{mode: "existing", routes: map[string]json.RawMessage{}}
	r, ready := newTest(t, routes)
	r.Handle(models.ReachProbeRequest{Nonce: testNonce, Answer: testAnswer, TTL: 30})
	if m := waitReady(t, ready); m.Installed || m.Mode != "existing" || routes.count() != 0 || r.Active() != 0 {
		t.Fatalf("ready = %+v, routes = %d", m, routes.count())
	}
}

func TestHandleInsertFails(t *testing.T) {
	routes := &fakeRoutes{mode: "built-in", fail: errors.New("admin API down"), routes: map[string]json.RawMessage{}}
	r, ready := newTest(t, routes)
	r.Handle(models.ReachProbeRequest{Nonce: testNonce, Answer: testAnswer, TTL: 30})
	if m := waitReady(t, ready); m.Installed || m.Error == "" || r.Active() != 0 {
		t.Fatalf("ready = %+v", m)
	}
}

func TestHandleRejects(t *testing.T) {
	cases := []models.ReachProbeRequest{
		{Nonce: "short", Answer: testAnswer, TTL: 30},
		{Nonce: testNonce, Answer: "{env.HOME}aaaaaaaaaaaaaaaa", TTL: 30},
		{Nonce: "../../admin/aaaaaaaaaaaaaaaa", Answer: testAnswer, TTL: 30},
		{Nonce: testNonce, Answer: testNonce, TTL: 30},
		{Nonce: testNonce, Answer: testAnswer, TTL: 3600},
		{Nonce: testNonce, Answer: testAnswer, TTL: 0},
	}
	for _, req := range cases {
		routes := &fakeRoutes{mode: "built-in", routes: map[string]json.RawMessage{}}
		r, ready := newTest(t, routes)
		r.Handle(req)
		select {
		case m := <-ready:
			t.Errorf("%+v was accepted: %+v", req, m)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestHandleLimits(t *testing.T) {
	routes := &fakeRoutes{mode: "built-in", routes: map[string]json.RawMessage{}}
	r, ready := newTest(t, routes)
	nonce := func(i int) string { return testNonce[:30] + string(rune('a'+i/16)) + "0123456789abcdef"[i%16:i%16+1] }
	for i := range 6 {
		r.Handle(models.ReachProbeRequest{Nonce: nonce(i), Answer: testAnswer, TTL: 60})
	}
	for range maxActive {
		waitReady(t, ready)
	}
	select {
	case m := <-ready:
		t.Fatalf("more than %d probes at once: %+v", maxActive, m)
	case <-time.After(100 * time.Millisecond):
	}
	if routes.count() != maxActive {
		t.Fatalf("routes = %d", routes.count())
	}
}

func TestParseSimulation(t *testing.T) {
	sim, err := ParseSimulation(" v4:down, v6:up ")
	if err != nil || sim["v4"] != "down" || sim["v6"] != "up" {
		t.Fatalf("got %v, %v", sim, err)
	}
	if sim, err := ParseSimulation(""); err != nil || sim != nil {
		t.Fatalf("empty: %v, %v", sim, err)
	}
	for _, bad := range []string{"v5:up", "v4", "v4:maybe"} {
		if _, err := ParseSimulation(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
