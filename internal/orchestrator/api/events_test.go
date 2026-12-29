package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/eventhub"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// sseFrame is one parsed Server-Sent Events block.
type sseFrame struct {
	event, data, comment string
}

type sseStream struct {
	resp   *http.Response
	frames chan sseFrame
	cancel context.CancelFunc
}

func openEvents(t *testing.T, ts *httptest.Server, setAuth func(*http.Request)) (*sseStream, *http.Response) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if setAuth != nil {
		setAuth(req)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		return nil, resp
	}
	st := &sseStream{resp: resp, frames: make(chan sseFrame, 64), cancel: cancel}
	go func() {
		defer close(st.frames)
		sc := bufio.NewScanner(resp.Body)
		var f sseFrame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if f != (sseFrame{}) {
					st.frames <- f
				}
				f = sseFrame{}
			case strings.HasPrefix(line, ":"):
				f.comment = strings.TrimSpace(line[1:])
			case strings.HasPrefix(line, "event: "):
				f.event = line[len("event: "):]
			case strings.HasPrefix(line, "data: "):
				f.data = line[len("data: "):]
			}
		}
	}()
	t.Cleanup(st.close)
	return st, resp
}

func (st *sseStream) close() {
	st.cancel()
	st.resp.Body.Close()
}

// next returns the next frame that is not a retry-only block.
func (st *sseStream) next(t *testing.T) (sseFrame, bool) {
	t.Helper()
	select {
	case f, ok := <-st.frames:
		return f, ok
	case <-time.After(5 * time.Second):
		t.Fatal("no frame within 5s")
	}
	return sseFrame{}, false
}

// waitEvent skips frames until one named event arrives.
func (st *sseStream) waitEvent(t *testing.T, event string) sseFrame {
	t.Helper()
	for {
		f, ok := st.next(t)
		if !ok {
			t.Fatalf("stream closed before %q", event)
		}
		if f.event == event {
			return f
		}
	}
}

func withCookie(c *http.Cookie) func(*http.Request) { return func(r *http.Request) { r.AddCookie(c) } }
func withBearer(k string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+k) }
}

func TestEventsRequiresAuth(t *testing.T) {
	srv, database := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	setupAdmin(t, srv.Handler())
	const agentToken = "np_ag_eventsagenttoken0123456789012345678901234567"
	if err := database.CreateAgent(&models.Agent{ID: "agent-1", Name: "a", FQDN: "edge1.example.com",
		TokenHash: auth.HashToken(agentToken), DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}); err != nil {
		t.Fatal(err)
	}
	for name, auth := range map[string]func(*http.Request){
		"none":        nil,
		"bad cookie":  withCookie(&http.Cookie{Name: "nurproxy_session", Value: "forged.x.y"}),
		"bad key":     withBearer("np_ak_nope"),
		"agent token": withBearer(agentToken),
	} {
		if _, resp := openEvents(t, ts, auth); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, resp.StatusCode)
		}
	}
}

func TestEventsDeliversHintsWithProxyHeaders(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())

	st, resp := openEvents(t, ts, withCookie(cookie))
	if st == nil {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for k, want := range map[string]string{
		"Content-Type":      "text/event-stream",
		"X-Accel-Buffering": "no",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("ETag") != "" {
		t.Error("stream went through compression")
	}
	st.waitEvent(t, "ready")

	srv.EventHub().Publish(eventhub.Event{Topic: eventhub.TopicDomain, ID: "7"})
	f := st.waitEvent(t, "change")
	var ev eventhub.Event
	if err := json.Unmarshal([]byte(f.data), &ev); err != nil || ev != (eventhub.Event{Topic: "domain", ID: "7"}) {
		t.Fatalf("change data %q (%v)", f.data, err)
	}
}

func TestEventsKeepaliveAndExpiry(t *testing.T) {
	srv, _ := testServer(t)
	srv.eventsEvery = 50 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	st, resp := openEvents(t, ts, withCookie(cookie))
	if st == nil {
		t.Fatalf("status %d", resp.StatusCode)
	}
	st.waitEvent(t, "ready")
	if f, _ := st.next(t); f.comment != "keepalive" {
		t.Fatalf("idle stream sent %+v, want a keepalive comment", f)
	}

	// The session ends elsewhere (logout everywhere bumps the version and
	// closes the streams at once).
	srv.bumpSessionVersion()
	st.waitEvent(t, "expired")
	if _, ok := st.next(t); ok {
		t.Fatal("stream still open after the session ended")
	}
}

func TestEventsCheckSessionOnKeepalive(t *testing.T) {
	srv, _ := testServer(t)
	srv.eventsEvery = 50 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	st, _ := openEvents(t, ts, withCookie(cookie))
	st.waitEvent(t, "ready")
	// Revoke without the logout handler: only the keepalive check notices.
	token, err := srv.sessions.Verify(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	srv.revocations.revoke(token, cookie.Value)
	st.waitEvent(t, "expired")
}

func TestEventsLogoutClosesOnlyThatSession(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	other := loginCookie(t, srv.Handler())

	mine, _ := openEvents(t, ts, withCookie(cookie))
	theirs, _ := openEvents(t, ts, withCookie(other))
	mine.waitEvent(t, "ready")
	theirs.waitEvent(t, "ready")

	if w := doRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/logout", nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("logout %d", w.Code)
	}
	mine.waitEvent(t, "expired")
	srv.EventHub().Publish(eventhub.Event{Topic: eventhub.TopicAgent, ID: "a"})
	if f := theirs.waitEvent(t, "change"); !strings.Contains(f.data, `"agent"`) {
		t.Fatalf("other session got %+v", f)
	}
}

func TestEventsLimitPerSession(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	var open []*sseStream
	for i := 0; i < eventhub.DefaultMaxPerKey; i++ {
		st, resp := openEvents(t, ts, withCookie(cookie))
		if st == nil {
			t.Fatalf("stream %d: status %d", i+1, resp.StatusCode)
		}
		st.waitEvent(t, "ready")
		open = append(open, st)
	}
	if _, resp := openEvents(t, ts, withCookie(cookie)); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream over the limit: status %d, want 429", resp.StatusCode)
	}
	// Another session is not affected.
	if st, resp := openEvents(t, ts, withCookie(loginCookie(t, srv.Handler()))); st == nil {
		t.Fatalf("other session: status %d", resp.StatusCode)
	}
	// A closed stream frees its slot.
	open[0].close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, resp := openEvents(t, ts, withCookie(cookie))
		if st != nil {
			break
		}
		if resp.StatusCode != http.StatusTooManyRequests || time.Now().After(deadline) {
			t.Fatalf("after closing one: status %d", resp.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEventsResyncWhenBehind(t *testing.T) {
	srv, _ := testServer(t)
	srv.SetEventHub(eventhub.New(eventhub.Options{Buffer: 1}))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	st, _ := openEvents(t, ts, withCookie(cookie))
	st.waitEvent(t, "ready")
	for i := 0; i < 200; i++ {
		srv.EventHub().Publish(eventhub.Event{Topic: eventhub.TopicDomain})
	}
	st.waitEvent(t, "resync")
}

func TestEventsAPIKeyAndRevocation(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, http.MethodPost, "/api/v1/api-keys", map[string]string{"name": "wall"}, cookie)
	var created struct {
		ID     int64  `json:"id"`
		APIKey string `json:"api_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.APIKey == "" {
		t.Fatalf("create key: %d %s", w.Code, w.Body.String())
	}
	st, resp := openEvents(t, ts, withBearer(created.APIKey))
	if st == nil {
		t.Fatalf("api key stream: %d", resp.StatusCode)
	}
	st.waitEvent(t, "ready")
	if w := doRequest(t, h, http.MethodDelete, "/api/v1/api-keys/"+strconv.FormatInt(created.ID, 10), nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("revoke %d", w.Code)
	}
	st.waitEvent(t, "expired")
}

func TestAgentStreamPublishesAgentHint(t *testing.T) {
	srv, database := testServer(t)
	srv.SetAgentHub(agenthub.New(), nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cookie := setupAdmin(t, srv.Handler())
	const agentToken = "np_ag_eventsstreamtoken0123456789012345678901234567"
	if err := database.CreateAgent(&models.Agent{ID: "agent-1", Name: "a", FQDN: "edge1.example.com",
		TokenHash: auth.HashToken(agentToken), DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}); err != nil {
		t.Fatal(err)
	}
	dash, _ := openEvents(t, ts, withCookie(cookie))
	dash.waitEvent(t, "ready")

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/agents/agent-1/stream", nil)
	req.Header.Set("Authorization", "Bearer "+agentToken)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if f := dash.waitEvent(t, "change"); !strings.Contains(f.data, `"agent-1"`) {
		t.Fatalf("connect hint %+v", f)
	}
	cancel()
	resp.Body.Close()
	if f := dash.waitEvent(t, "change"); !strings.Contains(f.data, `"agent-1"`) {
		t.Fatalf("disconnect hint %+v", f)
	}
}
