package reachext

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// testAddr is from TEST-NET-3 (RFC 5737); the fake service never dials it.
var testAddr = netip.MustParseAddr("203.0.113.7")

const startOK = `{"ok":1,"request_id":"abc123","permanent_link":"https://check-host.net/check-report/abc123","nodes":{"de1.node.check-host.net":["de","Germany","Falkenstein","192.0.2.1","AS1"]}}`

// fakeService answers /check-tcp with start and /check-result/abc123 with
// results[i] on the i-th poll (the last one repeats).
func fakeService(t *testing.T, start string, startStatus int, results ...string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		switch {
		case r.URL.Path == "/check-tcp":
			if got := r.URL.Query().Get("host"); got != "203.0.113.7:443" {
				t.Errorf("host = %q", got)
			}
			if got := r.URL.Query().Get("max_nodes"); got != "3" {
				t.Errorf("max_nodes = %q", got)
			}
			w.WriteHeader(startStatus)
			_, _ = w.Write([]byte(start))
		case r.URL.Path == "/check-result/abc123":
			i := int(polls.Add(1)) - 1
			if i >= len(results) {
				i = len(results) - 1
			}
			_, _ = w.Write([]byte(results[i]))
		default:
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &polls
}

func client(srv *httptest.Server, wait time.Duration) *CheckHost {
	return &CheckHost{BaseURL: srv.URL, Client: srv.Client(), PollEvery: 5 * time.Millisecond, Wait: wait}
}

func TestCheckHostTCP(t *testing.T) {
	tests := []struct {
		name        string
		start       string
		startStatus int
		results     []string
		wait        time.Duration
		state       models.ReachState
		cause       string
		detail      string
	}{
		{
			name: "one node connects after a pending poll", start: startOK, startStatus: 200,
			results: []string{
				`{"a":null,"b":null,"c":null}`,
				`{"a":[{"time":0.03,"address":"203.0.113.7"}],"b":[{"error":"Connection timed out"}],"c":[{"error":"Connection timed out"}]}`,
			},
			state: models.ReachReachable, cause: models.ReachCauseTCPOpen, detail: "1 of 3 nodes connected",
		},
		{
			name: "all refused", start: startOK, startStatus: 200,
			results: []string{`{"a":[{"error":"Connection refused"}],"b":[{"error":"Connection refused"}],"c":[{"error":"Connection timed out"}]}`},
			state:   models.ReachUnreachable, cause: models.ReachCauseRefused, detail: "3 of 3 nodes failed: Connection refused",
		},
		{
			name: "all time out", start: startOK, startStatus: 200,
			results: []string{`{"a":[{"error":"Connection timed out"}],"b":[{"error":"Connection timed out"}]}`},
			state:   models.ReachUnreachable, cause: models.ReachCauseTimeout,
		},
		{
			name: "other error is unroutable", start: startOK, startStatus: 200,
			results: []string{`{"a":[{"error":"No route to host"}],"b":[{"error":"No route to host"}]}`},
			state:   models.ReachUnreachable, cause: models.ReachCauseUnroutable,
		},
		{
			name: "a single failed node is not enough", start: startOK, startStatus: 200,
			results: []string{`{"a":[{"error":"Connection timed out"}]}`},
			state:   models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "too few nodes",
		},
		{
			name: "nodes never finish", start: startOK, startStatus: 200,
			results: []string{`{"a":null,"b":[{"error":"Connection refused"}],"c":null}`},
			wait:    80 * time.Millisecond,
			state:   models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "no result within the time limit",
		},
		{
			name: "service rate limit", start: `{"error":"limit"}`, startStatus: 429,
			state: models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "too many checks",
		},
		{
			name: "service error status", start: `oops`, startStatus: 502,
			state: models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "HTTP 502",
		},
		{
			name: "service refuses the host", start: `{"error":"invalid_url"}`, startStatus: 200,
			state: models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "invalid_url",
		},
		{
			name: "broken start answer", start: `{"ok":1,"request_id":`, startStatus: 200,
			state: models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "unreadable answer",
		},
		{
			name: "request id that does not belong in a URL", start: `{"ok":1,"request_id":"../x"}`, startStatus: 200,
			state: models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "unexpected answer",
		},
		{
			name: "broken result answer", start: startOK, startStatus: 200,
			results: []string{`[1,2`},
			state:   models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "unreadable answer",
		},
		{
			name: "garbage node entries count as failed", start: startOK, startStatus: 200,
			results: []string{`{"a":"x","b":[null],"c":[{}]}`},
			state:   models.ReachUnreachable, cause: models.ReachCauseUnroutable,
		},
		{
			name: "answer too large", start: startOK, startStatus: 200,
			results: []string{`{"a":"` + strings.Repeat("x", checkHostMaxBody) + `"}`},
			state:   models.ReachUnknown, cause: models.ReachCauseExternalFailed, detail: "too large",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := tt.results
			if len(results) == 0 {
				results = []string{`{}`}
			}
			srv, _ := fakeService(t, tt.start, tt.startStatus, results...)
			wait := tt.wait
			if wait == 0 {
				wait = 5 * time.Second
			}
			got := client(srv, wait).CheckTCP(context.Background(), testAddr, 443)
			if got.State != tt.state || got.Cause != tt.cause {
				t.Fatalf("got %s/%s (%s), want %s/%s", got.State, got.Cause, got.Detail, tt.state, tt.cause)
			}
			if !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("detail %q does not contain %q", got.Detail, tt.detail)
			}
		})
	}
}

func TestCheckHostSlowService(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(block); srv.Close() })
	start := time.Now()
	got := client(srv, 100*time.Millisecond).CheckTCP(context.Background(), testAddr, 443)
	if got.State != models.ReachUnknown || got.Cause != models.ReachCauseExternalFailed {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got.Detail, "time limit") {
		t.Errorf("detail = %q", got.Detail)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestCheckHostNoRequestForUnsupported(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(srv.Close)
	c := client(srv, time.Second)
	if c.Supports("v6") || !c.Supports("v4") {
		t.Fatal("check-host.net checks IPv4 only")
	}
	got := c.CheckTCP(context.Background(), netip.MustParseAddr("2001:db8::1"), 443)
	if got.Cause != models.ReachCauseExternalUnsupported {
		t.Errorf("v6: %+v", got)
	}
	got = c.CheckTCP(context.Background(), testAddr, 22)
	if got.State != models.ReachUnknown || got.Cause != models.ReachCauseNotDialed {
		t.Errorf("port 22: %+v", got)
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests to the service", calls.Load())
	}
}

func TestCheckHostVantage(t *testing.T) {
	c := NewCheckHost()
	if !models.IsExternalVantage(c.Vantage()) || c.Name() != "check-host.net" {
		t.Errorf("vantage %q name %q", c.Vantage(), c.Name())
	}
	sim := Simulated{c}
	if r := sim.CheckTCP(context.Background(), testAddr, 80); r.State != models.ReachReachable || !strings.Contains(r.Detail, "simulated") {
		t.Errorf("simulated: %+v", r)
	}
}
