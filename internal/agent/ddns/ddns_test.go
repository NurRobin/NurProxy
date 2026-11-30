package ddns

import (
	"bytes"
	"context"
	"encoding/json"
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
