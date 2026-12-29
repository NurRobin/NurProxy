package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func TestDetectPublicIPTrimsWhitespace(t *testing.T) {
	expectedIP := "203.0.113.42"
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(expectedIP + "\n"))
	}))
	defer mock.Close()

	ip, err := detectPublicIPFromServices(context.Background(), []string{mock.URL}, wantIPv4)
	if err != nil {
		t.Fatalf("detectPublicIPFromServices failed: %v", err)
	}
	if ip != expectedIP {
		t.Errorf("ip = %q, want %q", ip, expectedIP)
	}
}

func TestDetectPublicIPWithTestHelper(t *testing.T) {
	expectedIP := "198.51.100.1"
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(expectedIP))
	}))
	defer mock.Close()

	// Test using detectPublicIPFromServices to test the core logic.
	ip, err := detectPublicIPFromServices(context.Background(), []string{mock.URL}, wantIPv4)
	if err != nil {
		t.Fatalf("detectPublicIPFromServices failed: %v", err)
	}

	if ip != expectedIP {
		t.Errorf("ip = %q, want %q", ip, expectedIP)
	}
}

func TestDetectPublicIPAllFail(t *testing.T) {
	// Create a mock server that always returns an error.
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer mock.Close()

	_, err := detectPublicIPFromServices(context.Background(), []string{mock.URL}, wantIPv4)
	if err == nil {
		t.Fatal("expected error when all services fail, got nil")
	}
}

func TestDetectPublicIPFirstFailsSecondSucceeds(t *testing.T) {
	expectedIP := "192.0.2.1"
	callCount := 0

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(expectedIP))
	}))
	defer mock.Close()

	ip, err := detectPublicIPFromServices(context.Background(), []string{mock.URL, mock.URL}, wantIPv4)
	if err != nil {
		t.Fatalf("detectPublicIPFromServices failed: %v", err)
	}

	if ip != expectedIP {
		t.Errorf("ip = %q, want %q", ip, expectedIP)
	}
}

func TestDetectPublicIPCancelled(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("1.2.3.4"))
	}))
	defer mock.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately.

	_, err := detectPublicIPFromServices(ctx, []string{mock.URL}, wantIPv4)
	if err == nil {
		t.Fatal("expected error with canceled context, got nil")
	}
}

func TestDetectPublicIP6_acceptsIPv6_rejectsIPv4(t *testing.T) {
	v6 := "2001:db8::1"
	mockV6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(v6 + "\n"))
	}))
	defer mockV6.Close()

	ip, err := detectPublicIPFromServices(context.Background(), []string{mockV6.URL}, wantIPv6)
	if err != nil {
		t.Fatalf("wantIPv6 on a v6 response: %v", err)
	}
	if ip != v6 {
		t.Errorf("ip = %q, want %q", ip, v6)
	}

	// An IPv4 response must NOT satisfy a wantIPv6 query (a dual-stack endpoint
	// returning v4 would otherwise be published as an AAAA record).
	mockV4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("203.0.113.7"))
	}))
	defer mockV4.Close()
	if _, err := detectPublicIPFromServices(context.Background(), []string{mockV4.URL}, wantIPv6); err == nil {
		t.Fatal("wantIPv6 must reject an IPv4 response")
	}
}

func TestDetectPublicIP_rejectsGarbage(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>error</html>"))
	}))
	defer mock.Close()

	if _, err := detectPublicIPFromServices(context.Background(), []string{mock.URL}, wantIPv4); err == nil {
		t.Fatal("a non-IP response must be rejected, not published verbatim")
	}
}

func TestHeartbeatAdvertisesRecoveryCapabilityAndAppliesEffectivePolicy(t *testing.T) {
	var payload heartbeatPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = w.Write([]byte("203.0.113.4"))
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode: %v", err)
		}
		_, _ = w.Write([]byte(`{"safe_auto_repair_effective":true}`))
	}))
	defer server.Close()
	old4, old6 := defaultServices, defaultServices6
	defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
	defer func() { defaultServices, defaultServices6 = old4, old6 }()

	policy := false
	h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
	h.SetRecoveryCapabilityFn(func() *recoverymodel.Capability {
		return &recoverymodel.Capability{Stage: 1, Actions: []recoverymodel.Action{recoverymodel.ActionRemoveManagedTemp}}
	})
	h.SetRecoveryPolicyFn(func(enabled bool) { policy = enabled })
	h.sendHeartbeat(context.Background())
	if payload.RecoveryCapability == nil || payload.RecoveryCapability.Stage != 1 || !policy {
		t.Fatalf("payload=%+v policy=%t", payload.RecoveryCapability, policy)
	}
}

func TestHeartbeatPolicyRemainsFailClosedForMissingOrMalformedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			_, _ = w.Write([]byte("203.0.113.4"))
			return
		}
		_, _ = w.Write([]byte(`{"safe_auto_repair_effective":"yes"}`))
	}))
	defer server.Close()
	old4, old6 := defaultServices, defaultServices6
	defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
	defer func() { defaultServices, defaultServices6 = old4, old6 }()
	called := false
	h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
	h.SetRecoveryPolicyFn(func(bool) { called = true })
	h.sendHeartbeat(context.Background())
	if called {
		t.Fatal("malformed policy response changed fail-closed state")
	}
}

// The probe results ride the beat, and the orchestrator's answer names what
// to check next. An orchestrator that predates the feature names nothing, and
// an agent that was never asked sends no results (not an empty list).
func TestHeartbeatBackendProbes(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		results     []models.BackendProbe // nil = not asked yet
		response    string
		wantSent    string // the backend_probes JSON the orchestrator receives, "" = field absent
		wantTargets []models.ProbeTarget
		wantCalled  bool
	}{
		{
			name:       "old orchestrator names no targets",
			response:   `{"status":"adopted"}`,
			wantCalled: false,
		},
		{
			name:        "targets arrive, nothing checked yet",
			response:    `{"probe_targets":[{"address":"10.0.0.5","port":3000}]}`,
			wantTargets: []models.ProbeTarget{{Address: "10.0.0.5", Port: 3000}},
			wantCalled:  true,
		},
		{
			name:       "asked with nothing to check sends an empty list",
			results:    []models.BackendProbe{},
			response:   `{"probe_targets":[]}`,
			wantSent:   `[]`,
			wantCalled: true,
		},
		{
			name:       "results are sent",
			results:    []models.BackendProbe{{Address: "10.0.0.5", Port: 3000, OK: false, CheckedAt: now, Error: "connection refused"}},
			response:   `{"probe_targets":[]}`,
			wantSent:   `[{"address":"10.0.0.5","port":3000,"ok":false,"checked_at":"2026-11-30T12:00:00Z","error":"connection refused"}]`,
			wantCalled: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ip" {
					_, _ = w.Write([]byte("203.0.113.4"))
					return
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode: %v", err)
				}
				_, _ = w.Write([]byte(tc.response))
			}))
			defer server.Close()
			old4, old6 := defaultServices, defaultServices6
			defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
			defer func() { defaultServices, defaultServices6 = old4, old6 }()

			called := false
			var got []models.ProbeTarget
			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			h.SetFeatures(models.AgentFeatureBackendProbes)
			h.SetBackendProbes(func() []models.BackendProbe { return tc.results }, func(ts []models.ProbeTarget) { called, got = true, ts })
			h.sendHeartbeat(context.Background())

			if sent := string(body["backend_probes"]); sent != tc.wantSent {
				t.Errorf("backend_probes sent = %s, want %s", sent, tc.wantSent)
			}
			if string(body["features"]) != `["backend_probes"]` {
				t.Errorf("features sent = %s", body["features"])
			}
			if called != tc.wantCalled || len(got) != len(tc.wantTargets) || (len(got) > 0 && got[0] != tc.wantTargets[0]) {
				t.Errorf("targets callback: called=%v got=%v, want called=%v %v", called, got, tc.wantCalled, tc.wantTargets)
			}
		})
	}
}

// TestHeartbeatLogsOnlyChanges: a steady heartbeat logs "Heartbeat sent" once;
// a changed address or the first success after a failure logs again.
func TestHeartbeatLogsOnlyChanges(t *testing.T) {
	type beat struct {
		ip      string
		status  int
		wantLog bool
	}
	tests := []struct {
		name  string
		beats []beat
	}{
		{name: "steady", beats: []beat{{"203.0.113.4", 200, true}, {"203.0.113.4", 200, false}, {"203.0.113.4", 200, false}}},
		{name: "address change", beats: []beat{{"203.0.113.4", 200, true}, {"203.0.113.5", 200, true}, {"203.0.113.5", 200, false}}},
		{name: "after failure", beats: []beat{{"203.0.113.4", 200, true}, {"203.0.113.4", 500, false}, {"203.0.113.4", 200, true}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ip atomic.Value
			var status atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ip" {
					_, _ = w.Write([]byte(ip.Load().(string)))
					return
				}
				w.WriteHeader(int(status.Load()))
			}))
			defer server.Close()
			old4, old6 := defaultServices, defaultServices6
			defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
			defer func() { defaultServices, defaultServices6 = old4, old6 }()
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)

			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			// Each beat looks the address up again.
			clock := time.Now()
			h.now = func() time.Time { clock = clock.Add(ipRefresh); return clock }
			for i, b := range tc.beats {
				ip.Store(b.ip)
				status.Store(int32(b.status))
				buf.Reset()
				h.sendHeartbeat(context.Background())
				if got := strings.Contains(buf.String(), "Heartbeat sent"); got != b.wantLog {
					t.Errorf("beat %d: logged %v, want %v (log %q)", i, got, b.wantLog, buf.String())
				}
			}
		})
	}
}

// The public addresses are looked up at most every 5 minutes, a missing
// IPv6 every 30 minutes, and a failed IPv4 lookup again on the next beat.
func TestHeartbeatPublicIPCache(t *testing.T) {
	type beat struct {
		at          time.Duration
		fail4       bool
		want4       string
		lookups4    int
		lookups6    int
		ip6Reported string
	}
	tests := []struct {
		name  string
		has6  bool
		beats []beat
	}{
		{
			name: "IPv4 only host",
			beats: []beat{
				{at: 0, want4: "203.0.113.1", lookups4: 1, lookups6: 1},
				{at: 30 * time.Second, want4: "203.0.113.1", lookups4: 1, lookups6: 1},
				{at: 4 * time.Minute, want4: "203.0.113.1", lookups4: 1, lookups6: 1},
				{at: 5 * time.Minute, want4: "203.0.113.1", lookups4: 2, lookups6: 1},
				{at: 29 * time.Minute, want4: "203.0.113.1", lookups4: 3, lookups6: 1},
				{at: 30 * time.Minute, want4: "203.0.113.1", lookups4: 3, lookups6: 2},
			},
		},
		{
			name: "dual stack host",
			has6: true,
			beats: []beat{
				{at: 0, want4: "203.0.113.1", lookups4: 1, lookups6: 1, ip6Reported: "2001:db8::1"},
				{at: 30 * time.Second, want4: "203.0.113.1", lookups4: 1, lookups6: 1, ip6Reported: "2001:db8::1"},
				{at: 5 * time.Minute, want4: "203.0.113.1", lookups4: 2, lookups6: 2, ip6Reported: "2001:db8::1"},
			},
		},
		{
			name: "failed IPv4 lookup is retried on the next beat",
			beats: []beat{
				{at: 0, fail4: true, want4: "", lookups4: 1, lookups6: 1},
				{at: 30 * time.Second, want4: "203.0.113.1", lookups4: 2, lookups6: 1},
				{at: time.Minute, want4: "203.0.113.1", lookups4: 2, lookups6: 1},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
			var now time.Time
			lookups4, lookups6 := 0, 0
			fail4 := false
			h := New("http://unused", "agent-1", "token", "v1", time.Hour, nil)
			h.now = func() time.Time { return now }
			h.lookupIP4 = func(context.Context) (string, error) {
				lookups4++
				if fail4 {
					return "", fmt.Errorf("offline")
				}
				return "203.0.113.1", nil
			}
			h.lookupIP6 = func(context.Context) (string, error) {
				lookups6++
				if !tt.has6 {
					return "", fmt.Errorf("no IPv6")
				}
				return "2001:db8::1", nil
			}
			for i, b := range tt.beats {
				now, fail4 = start.Add(b.at), b.fail4
				ip4, ip6 := h.publicIPs(context.Background())
				if ip4 != b.want4 || ip6 != b.ip6Reported || lookups4 != b.lookups4 || lookups6 != b.lookups6 {
					t.Fatalf("beat %d: ip4=%q ip6=%q lookups=%d/%d, want %q %q %d/%d",
						i, ip4, ip6, lookups4, lookups6, b.want4, b.ip6Reported, b.lookups4, b.lookups6)
				}
			}
		})
	}
}

// Detection and capabilities ride the beat only when they changed since the
// last accepted beat, or the last one is 10 minutes old. A beat the
// orchestrator refused does not count as delivered.
func TestHeartbeatSendsChangedReportsOnly(t *testing.T) {
	type beat struct {
		at        time.Duration
		kind      string
		status    int
		wantSent  bool
		wantCaps  bool
		capsRatel bool
	}
	beats := []beat{
		{at: 0, kind: "nginx", status: 200, wantSent: true, wantCaps: true},
		{at: 30 * time.Second, kind: "nginx", status: 200},
		{at: time.Minute, kind: "apache", status: 200, wantSent: true},
		{at: 2 * time.Minute, kind: "apache", status: 200, capsRatel: true, wantCaps: true},
		{at: 12 * time.Minute, kind: "apache", status: 200, capsRatel: true, wantSent: true, wantCaps: true},
		{at: 13 * time.Minute, kind: "caddy", status: 500, capsRatel: true, wantSent: true},
		{at: 14 * time.Minute, kind: "caddy", status: 200, capsRatel: true, wantSent: true},
		{at: 15 * time.Minute, kind: "caddy", status: 200, capsRatel: true},
	}
	var got heartbeatPayload
	status := 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = heartbeatPayload{}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	var now time.Time
	kind, ratelimit := "", false
	h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
	h.now = func() time.Time { return now }
	h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
	h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
	h.SetDetectionFn(func() *models.ProxyDetection { return &models.ProxyDetection{Installed: true, Kind: kind} })
	h.SetCapabilitiesFn(func() *models.ProxyCapabilities {
		return &models.ProxyCapabilities{ReverseProxy: true, RateLimit: ratelimit}
	})
	for i, b := range beats {
		now, kind, ratelimit, status = start.Add(b.at), b.kind, b.capsRatel, b.status
		h.sendHeartbeat(context.Background())
		if sent := got.ProxyDetection != nil; sent != b.wantSent {
			t.Fatalf("beat %d: detection sent = %t, want %t", i, sent, b.wantSent)
		}
		if b.wantSent && got.ProxyDetection.Kind != b.kind {
			t.Fatalf("beat %d: sent kind %q, want %q", i, got.ProxyDetection.Kind, b.kind)
		}
		if sent := got.ProxyCapabilities != nil; sent != b.wantCaps {
			t.Fatalf("beat %d: capabilities sent = %t, want %t", i, sent, b.wantCaps)
		}
	}
}

// The orchestrator announces its stream features in the heartbeat answer;
// one that predates them announces none, and the agent keeps polling.
func TestHeartbeatOrchestratorFeatures(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     bool
	}{
		{"new orchestrator", `{"status":"adopted","features":["recovery_wake","detect_now"]}`, true},
		{"old orchestrator", `{"status":"adopted"}`, false},
		{"empty answer", ``, false},
		{"other features only", `{"features":["something_else"]}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.response))
			}))
			defer server.Close()
			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
			h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
			if h.OrchestratorSupports(models.AgentFeatureRecoveryWake) {
				t.Fatal("feature known before the first answer")
			}
			h.sendHeartbeat(context.Background())
			if got := h.OrchestratorSupports(models.AgentFeatureRecoveryWake); got != tt.want {
				t.Fatalf("OrchestratorSupports = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestHeartbeatSyncReport(t *testing.T) {
	tests := []struct {
		name string
		rep  *SyncReport // nil = no SetSyncStateFn
		want map[string]string
	}{
		{"not wired", nil, map[string]string{}},
		{"nothing applied", &SyncReport{}, map[string]string{}},
		{"applied", &SyncReport{AppliedRevision: "rev-1"}, map[string]string{"applied_revision": `"rev-1"`}},
		{"resync", &SyncReport{AppliedRevision: "rev-1", Resync: true, ResyncReason: "cert gone"},
			map[string]string{"applied_revision": `"rev-1"`, "resync": "true", "resync_reason": `"cert gone"`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ip" {
					_, _ = w.Write([]byte("203.0.113.4"))
					return
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			old4, old6 := defaultServices, defaultServices6
			defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
			defer func() { defaultServices, defaultServices6 = old4, old6 }()

			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			if tc.rep != nil {
				rep := *tc.rep
				h.SetSyncStateFn(func() SyncReport { return rep })
			}
			h.sendHeartbeat(context.Background())
			for _, k := range []string{"applied_revision", "resync", "resync_reason"} {
				if got, want := string(body[k]), tc.want[k]; got != want {
					t.Errorf("%s = %s, want %q", k, got, want)
				}
			}
		})
	}
}

// The beat carries the stream report; an orchestrator answer with
// stream_reconnect for a connected stream drops exactly that stream. An older
// orchestrator (no field, or unknown fields) changes nothing.
func TestHeartbeatStreamReport(t *testing.T) {
	since := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		report    models.AgentStreamReport
		response  string
		wantStale string // stream ID passed to onStale; "-" = not called
	}{
		{"connected, orchestrator agrees", models.AgentStreamReport{Connected: true, ID: "s1", Since: &since}, `{"status":"adopted"}`, "-"},
		{"connected, orchestrator does not hold it", models.AgentStreamReport{Connected: true, ID: "s1", Since: &since}, `{"stream_reconnect":true}`, "s1"},
		{"not connected, reconnect hint ignored", models.AgentStreamReport{}, `{"stream_reconnect":true}`, "-"},
		{"older orchestrator with unknown fields", models.AgentStreamReport{Connected: true, ID: "s1", Since: &since}, `{"status":"adopted","some_future_field":{"x":1}}`, "-"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, _ = w.Write([]byte(tc.response))
			}))
			defer server.Close()
			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
			h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
			stale := "-"
			h.SetStreamFn(func() models.AgentStreamReport { return tc.report }, func(id string) { stale = id })
			h.sendHeartbeat(context.Background())

			var got models.AgentStreamReport
			if err := json.Unmarshal(body["stream"], &got); err != nil {
				t.Fatalf("stream field %s: %v", body["stream"], err)
			}
			if got.Connected != tc.report.Connected || got.ID != tc.report.ID {
				t.Errorf("reported stream = %+v, want %+v", got, tc.report)
			}
			if stale != tc.wantStale {
				t.Errorf("onStale called with %q, want %q", stale, tc.wantStale)
			}
		})
	}
}

// Refresh makes the next beat look both addresses up again although the
// cached ones are fresh: a reconnect is the likeliest moment for a new IP.
func TestHeartbeatRefreshForgetsIPs(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	lookups4, lookups6 := 0, 0
	h := New("http://unused", "agent-1", "token", "v1", time.Hour, nil)
	h.now = func() time.Time { return now }
	h.lookupIP4 = func(context.Context) (string, error) { lookups4++; return "203.0.113.1", nil }
	h.lookupIP6 = func(context.Context) (string, error) { lookups6++; return "2001:db8::1", nil }

	steps := []struct {
		refresh      bool
		want4, want6 int
	}{
		{false, 1, 1},
		{false, 1, 1},
		{true, 2, 2},
		{false, 2, 2},
	}
	for i, st := range steps {
		if st.refresh {
			h.Refresh()
		}
		now = now.Add(10 * time.Second)
		h.publicIPs(context.Background())
		if lookups4 != st.want4 || lookups6 != st.want6 {
			t.Fatalf("step %d: lookups %d/%d, want %d/%d", i, lookups4, lookups6, st.want4, st.want6)
		}
	}
	select {
	case <-h.kick:
	default:
		t.Fatal("Refresh did not ask for a beat now")
	}
}

// The orchestrator's ip_refresh_seconds sets the lookup interval, bounded to
// [30 s, 5 min]; an answer without it (older orchestrator, or one that sees
// the agent's address) keeps or restores the default.
func TestHeartbeatIPRefreshSeconds(t *testing.T) {
	tests := []struct {
		name    string
		answers []string
		want    time.Duration
	}{
		{"older orchestrator", []string{`{"status":"adopted"}`}, 0},
		{"asked for 60 s", []string{`{"ip_refresh_seconds":60}`}, time.Minute},
		{"too short is raised", []string{`{"ip_refresh_seconds":1}`}, minIPRefresh},
		{"too long is capped", []string{`{"ip_refresh_seconds":86400}`}, ipRefresh},
		{"negative is ignored", []string{`{"ip_refresh_seconds":-5}`}, 0},
		{"dropped again", []string{`{"ip_refresh_seconds":60}`, `{"status":"adopted"}`}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var beat atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.answers[int(beat.Add(1))-1]))
			}))
			defer server.Close()
			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
			h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
			for range tt.answers {
				h.sendHeartbeat(context.Background())
			}
			if h.ipRefreshEvery != tt.want {
				t.Fatalf("ipRefreshEvery = %s, want %s", h.ipRefreshEvery, tt.want)
			}
		})
	}
}

// With a shorter interval asked for, the address is looked up that often.
func TestHeartbeatShortIPRefresh(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	lookups := 0
	h := New("http://unused", "agent-1", "token", "v1", time.Hour, nil)
	h.now = func() time.Time { return now }
	h.lookupIP4 = func(context.Context) (string, error) { lookups++; return "203.0.113.1", nil }
	h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
	h.ipRefreshEvery = time.Minute
	for i := 0; i < 5; i++ {
		h.publicIPs(context.Background())
		now = now.Add(30 * time.Second)
	}
	// Beats at 0, 30 s, 60 s, 90 s, 120 s: lookups at 0, 60 s and 120 s.
	if lookups != 3 {
		t.Fatalf("lookups = %d, want 3", lookups)
	}
}

// The offline_start report rides every beat until one is accepted; a refused
// beat keeps it for the next.
func TestHeartbeatOfflineStart(t *testing.T) {
	since := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)
	status := http.StatusInternalServerError
	var bodies []map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.WriteHeader(status)
	}))
	defer server.Close()

	report := &models.OfflineStart{Since: since, ServedSeconds: 5400}
	var delivered []*models.OfflineStart
	successes := 0
	h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
	h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
	h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
	h.SetOnSuccess(func() { successes++ })
	h.SetOnSuccess(func() { successes += 10 })
	h.SetOfflineStartFn(func() *models.OfflineStart { return report }, func(r *models.OfflineStart) {
		delivered = append(delivered, r)
		report = nil
	})

	h.sendHeartbeat(context.Background()) // refused
	status = http.StatusOK
	h.sendHeartbeat(context.Background()) // accepted
	h.sendHeartbeat(context.Background()) // nothing left to report

	if len(bodies) != 3 {
		t.Fatalf("beats sent = %d", len(bodies))
	}
	for i, want := range []bool{true, true, false} {
		_, has := bodies[i]["offline_start"]
		if has != want {
			t.Errorf("beat %d carries offline_start = %t, want %t", i, has, want)
		}
	}
	var sent models.OfflineStart
	if err := json.Unmarshal(bodies[1]["offline_start"], &sent); err != nil || !sent.Since.Equal(since) || sent.ServedSeconds != 5400 {
		t.Errorf("offline_start sent = %s (%v)", bodies[1]["offline_start"], err)
	}
	if len(delivered) != 1 || delivered[0].ServedSeconds != 5400 {
		t.Errorf("delivered = %+v, want the report once", delivered)
	}
	if successes != 22 {
		t.Errorf("success callbacks ran %d, want both on each of 2 accepted beats (22)", successes)
	}
}

// The tunnel field rides a beat while a tunnel is assigned and is absent
// otherwise.
func TestHeartbeatTunnelReport(t *testing.T) {
	var bodies []map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
	}))
	defer server.Close()

	report := &models.TunnelReport{Type: "cloudflare", TunnelID: "t1", State: models.TunnelConnectorConnected, Connections: 4, Version: "2026.11.2"}
	h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
	h.lookupIP4 = func(context.Context) (string, error) { return "203.0.113.1", nil }
	h.lookupIP6 = func(context.Context) (string, error) { return "", fmt.Errorf("no IPv6") }
	h.SetTunnelFn(func() *models.TunnelReport { return report })

	h.sendHeartbeat(context.Background())
	report = nil
	h.sendHeartbeat(context.Background())

	if len(bodies) != 2 {
		t.Fatalf("beats sent = %d", len(bodies))
	}
	var sent models.TunnelReport
	if err := json.Unmarshal(bodies[0]["tunnel"], &sent); err != nil || sent != (models.TunnelReport{Type: "cloudflare", TunnelID: "t1", State: "connected", Connections: 4, Version: "2026.11.2"}) {
		t.Errorf("tunnel sent = %s (%v)", bodies[0]["tunnel"], err)
	}
	if _, has := bodies[1]["tunnel"]; has {
		t.Errorf("beat without a tunnel carries %s", bodies[1]["tunnel"])
	}
}

// The beat carries the effective certificate directory and the instance
// name; both are left out when unset, so an older orchestrator sees the same
// body as before.
func TestHeartbeatCertDirAndInstance(t *testing.T) {
	tests := []struct {
		name     string
		certDir  func() string
		instance string
		want     map[string]string // field -> value, "" = field absent
	}{
		{name: "unset", want: map[string]string{"cert_dir": "", "instance": ""}},
		{
			name:     "named instance in helper mode",
			certDir:  func() string { return "/var/lib/nurproxy-agent/instances/edge2/certs" },
			instance: "edge2",
			want:     map[string]string{"cert_dir": "/var/lib/nurproxy-agent/instances/edge2/certs", "instance": "edge2"},
		},
		{
			name:    "default instance",
			certDir: func() string { return "/var/lib/nurproxy-agent/state/certs" },
			want:    map[string]string{"cert_dir": "/var/lib/nurproxy-agent/state/certs", "instance": ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ip" {
					_, _ = w.Write([]byte("203.0.113.4"))
					return
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, _ = w.Write([]byte(`{"status":"adopted"}`))
			}))
			defer server.Close()
			old4, old6 := defaultServices, defaultServices6
			defaultServices, defaultServices6 = []string{server.URL + "/ip"}, nil
			defer func() { defaultServices, defaultServices6 = old4, old6 }()

			h := New(server.URL, "agent-1", "token", "v1", time.Hour, nil)
			if tt.certDir != nil {
				h.SetCertDirFn(tt.certDir)
			}
			h.SetInstance(tt.instance)
			h.sendHeartbeat(context.Background())
			for field, want := range tt.want {
				raw, ok := body[field]
				if want == "" {
					if ok {
						t.Errorf("%s sent as %s, want it left out", field, raw)
					}
					continue
				}
				var got string
				if err := json.Unmarshal(raw, &got); err != nil || got != want {
					t.Errorf("%s = %s, want %q", field, raw, want)
				}
			}
		})
	}
}
