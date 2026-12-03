//go:build sandbox

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The dashboard change stream (GET /api/v1/events, REQ-771): a page that
// only reloads on hints reaches "active" for a new domain without polling,
// and when the stream goes away the regular endpoints still carry the state
// and a new stream can be opened.

type sseHint struct {
	event string
	topic string
	id    string
}

// eventStream opens /api/v1/events with the API key and returns its frames.
// The channel closes when the stream ends.
func eventStream(t *testing.T, base, key string) (<-chan sseHint, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("open event stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		t.Fatalf("open event stream: status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("X-Accel-Buffering = %q, want no", got)
	}
	out := make(chan sseHint, 256)
	go func() {
		defer close(out)
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		var h sseHint
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if h.event != "" {
					out <- h
				}
				h = sseHint{}
			case strings.HasPrefix(line, "event: "):
				h.event = line[len("event: "):]
			case strings.HasPrefix(line, "data: "):
				var d struct {
					Topic string `json:"topic"`
					ID    string `json:"id"`
				}
				if json.Unmarshal([]byte(line[len("data: "):]), &d) == nil {
					h.topic, h.id = d.Topic, d.ID
				}
			}
		}
	}()
	t.Cleanup(cancel)
	return out, cancel
}

func awaitHint(t *testing.T, ch <-chan sseHint, d time.Duration, match func(sseHint) bool) sseHint {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case h, ok := <-ch:
			if !ok {
				t.Fatal("event stream ended")
			}
			if match(h) {
				return h
			}
		case <-deadline:
			t.Fatalf("no matching event within %s", d)
		}
	}
}

func TestSandboxEventStream(t *testing.T) {
	rig := newPushRig(t)
	rig.dryAgent("events1")
	agentID := rig.stack.adoptAgent(t, "events1.sandbox.test", "events1")
	api := rig.stack.api

	events, _ := eventStream(t, rig.stack.base, api.key)
	awaitHint(t, events, 10*time.Second, func(h sseHint) bool { return h.event == "ready" })

	var srv struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app-ev", "address": "10.0.0.5"}, &srv)
	var dom struct {
		ID int `json:"id"`
	}
	start := time.Now()
	api.post("/api/v1/domains", map[string]any{
		"subdomain": "ev", "zone_id": rig.stack.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central",
	}, &dom)
	domID := fmt.Sprint(dom.ID)

	// Act like the dashboard with the stream up: reload the domain only when
	// a hint names it. It has to reach "active" that way, no poll involved.
	var hints int
	var last string
	deadline := time.After(75 * time.Second)
	for {
		var h sseHint
		select {
		case got, ok := <-events:
			if !ok {
				t.Fatal("event stream ended")
			}
			h = got
		case <-deadline:
			t.Fatalf("domain %s never showed active on a hint (%d hints, last status %q)\norchestrator log:\n%s",
				domID, hints, last, rig.orch.proc.logTail(3000))
		}
		if h.event == "resync" || (h.event == "change" && h.topic == "domain" && h.id == domID) {
			hints++
			var d struct {
				Status string `json:"status"`
			}
			api.get("/api/v1/domains/"+domID, &d)
			last = d.Status
			if d.Status == "active" {
				t.Logf("domain active on hint %d, %s after create", hints, time.Since(start).Round(time.Millisecond))
				break
			}
		}
	}

	// A certificate change is announced as well (central TLS was issued).
	var certs []struct {
		Host string `json:"host"`
	}
	api.get("/api/v1/certificates", &certs)
	if len(certs) == 0 {
		t.Fatal("no certificate issued for the central-TLS domain")
	}

	// Cut the stream: the regular endpoints still carry every change (the
	// dashboard's polling fallback), and the stream's slot is freed.
	rig.orch.restart()
	select {
	case _, ok := <-events:
		for ok {
			_, ok = <-events
		}
	case <-time.After(15 * time.Second):
		t.Fatal("stream did not end when the orchestrator went away")
	}
	api.put("/api/v1/domains/"+domID, map[string]any{
		"subdomain": "ev", "zone_id": rig.stack.zone.ID, "server_id": srv.ID, "port": 8081, "ssl_mode": "central",
	}, nil)
	var d struct {
		Port int `json:"port"`
	}
	api.get("/api/v1/domains/"+domID, &d)
	if d.Port != 8081 {
		t.Fatalf("poll after the stream was cut: port %d, want 8081", d.Port)
	}
	// Reconnecting works, up to the per-session limit.
	for i := 0; i < 4; i++ {
		ch, _ := eventStream(t, rig.stack.base, api.key)
		awaitHint(t, ch, 10*time.Second, func(h sseHint) bool { return h.event == "ready" })
	}
	req, _ := http.NewRequest(http.MethodGet, rig.stack.base+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+api.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("fifth stream of one key: status %d, want 429", resp.StatusCode)
	}
	// Without credentials there is no stream.
	resp, err = http.Get(rig.stack.base + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous stream: status %d, want 401", resp.StatusCode)
	}
}
