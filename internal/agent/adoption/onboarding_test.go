package adoption

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeOrchestrator records register, heartbeat and status requests. status
// answers the status requests; nil answers "pending" at once.
type fakeOrchestrator struct {
	mu         sync.Mutex
	registered []registerRequest
	heartbeats []map[string]string
	statusQs   []string
	status     func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeOrchestrator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/agents/register":
		var req registerRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.registered = append(f.registered, req)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	case strings.HasSuffix(r.URL.Path, "/heartbeat"):
		var hb map[string]string
		_ = json.NewDecoder(r.Body).Decode(&hb)
		f.mu.Lock()
		f.heartbeats = append(f.heartbeats, hb)
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	case strings.HasSuffix(r.URL.Path, "/status"):
		f.mu.Lock()
		f.statusQs = append(f.statusQs, r.URL.RawQuery)
		status := f.status
		f.mu.Unlock()
		if status == nil {
			_, _ = w.Write([]byte(`{"status":"pending"}`))
			return
		}
		status(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newOnboardingManager(t *testing.T, f *fakeOrchestrator) *Manager {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatal(err)
	}
	m.SetVersion("0.8.0-test")
	return m
}

// blockingDetector answers ip once release is closed, or "" when ctx ends.
func blockingDetector(ip string, release <-chan struct{}) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		select {
		case <-release:
			return ip, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func instant(ip string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return ip, nil }
}

// TestRegister_ipBudget: a slow address lookup no longer holds up the
// registration. What misses the budget is registered empty and reported by
// exactly one heartbeat once found; nothing is sent when the lookup finds
// nothing new or the agent was adopted in the meantime.
func TestRegister_ipBudget(t *testing.T) {
	tests := []struct {
		name          string
		v4, v6        string
		v4Slow        bool
		v6Slow        bool
		adoptedBefore bool
		wantReg4      string
		wantReg6      string
		wantBeat      map[string]string
	}{
		{name: "both fast", v4: "203.0.113.9", v6: "2001:db8::9",
			wantReg4: "203.0.113.9", wantReg6: "2001:db8::9"},
		{name: "v6 slow is reported late", v4: "203.0.113.9", v6: "2001:db8::9", v6Slow: true,
			wantReg4: "203.0.113.9",
			wantBeat: map[string]string{"public_ip6": "2001:db8::9", "version": "0.8.0-test"}},
		{name: "both slow", v4: "203.0.113.9", v6: "2001:db8::9", v4Slow: true, v6Slow: true,
			wantBeat: map[string]string{"public_ip": "203.0.113.9", "public_ip6": "2001:db8::9", "version": "0.8.0-test"}},
		{name: "slow lookup finds nothing", v4: "203.0.113.9", v6: "", v6Slow: true,
			wantReg4: "203.0.113.9"},
		{name: "adopted before the late address", v4: "203.0.113.9", v6: "2001:db8::9", v6Slow: true,
			adoptedBefore: true, wantReg4: "203.0.113.9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOrchestrator{}
			m := newOnboardingManager(t, f)
			m.ipBudget = 50 * time.Millisecond
			release := make(chan struct{})
			v4, v6 := instant(tc.v4), instant(tc.v6)
			if tc.v4Slow {
				v4 = blockingDetector(tc.v4, release)
			}
			if tc.v6Slow {
				v6 = blockingDetector(tc.v6, release)
			}
			m.WithIPDetectors(v4, v6)

			start := time.Now()
			if err := m.Register(context.Background()); err != nil {
				t.Fatalf("Register: %v", err)
			}
			if d := time.Since(start); d > time.Second {
				t.Fatalf("Register took %s with a hanging lookup, want about the budget", d)
			}
			f.mu.Lock()
			reg := f.registered[0]
			f.mu.Unlock()
			if reg.PublicIP != tc.wantReg4 || reg.PublicIP6 != tc.wantReg6 {
				t.Errorf("registered v4 %q v6 %q, want %q %q", reg.PublicIP, reg.PublicIP6, tc.wantReg4, tc.wantReg6)
			}

			if tc.adoptedBefore {
				m.adopted.Store(true)
			}
			close(release)
			if m.lateIPs != nil {
				select {
				case <-m.lateIPs:
				case <-time.After(5 * time.Second):
					t.Fatal("late address report did not finish")
				}
			} else if tc.v4Slow || tc.v6Slow {
				t.Fatal("a lookup missed the budget but no late report was started")
			}
			f.mu.Lock()
			beats := f.heartbeats
			f.mu.Unlock()
			if tc.wantBeat == nil {
				if len(beats) != 0 {
					t.Errorf("heartbeats = %v, want none", beats)
				}
				return
			}
			if len(beats) != 1 {
				t.Fatalf("heartbeats = %d, want 1", len(beats))
			}
			for k, v := range tc.wantBeat {
				if beats[0][k] != v {
					t.Errorf("heartbeat %s = %q, want %q (beat %v)", k, beats[0][k], v, beats[0])
				}
			}
			if len(beats[0]) != len(tc.wantBeat) {
				t.Errorf("heartbeat carries %v, want only %v", beats[0], tc.wantBeat)
			}
		})
	}
}

// TestRegisterIfUnknown: an agent the orchestrator already knows does not
// register and does not look up its addresses; an unknown one does both.
func TestRegisterIfUnknown(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		wantReg    bool
	}{
		{name: "adopted agent restarts", statusCode: http.StatusOK},
		{name: "unknown agent registers", statusCode: http.StatusUnauthorized, wantReg: true},
		{name: "deleted agent registers", statusCode: http.StatusNotFound, wantReg: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOrchestrator{status: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(`{"status":"adopted"}`))
			}}
			m := newOnboardingManager(t, f)
			var lookups atomic.Int32
			count := func(context.Context) (string, error) { lookups.Add(1); return "", nil }
			m.WithIPDetectors(count, count)
			if err := m.RegisterIfUnknown(context.Background()); err != nil {
				t.Fatalf("RegisterIfUnknown: %v", err)
			}
			f.mu.Lock()
			regs := len(f.registered)
			f.mu.Unlock()
			if (regs == 1) != tc.wantReg {
				t.Errorf("registrations = %d, want registered %v", regs, tc.wantReg)
			}
			if got := lookups.Load() > 0; got != tc.wantReg {
				t.Errorf("address lookups ran = %v, want %v", got, tc.wantReg)
			}
		})
	}
}

// TestWaitForAdoption_longPoll: the agent asks with ?wait=25 and returns as
// soon as the orchestrator answers "adopted", without a poll interval.
func TestWaitForAdoption_longPoll(t *testing.T) {
	adopt := make(chan struct{})
	f := &fakeOrchestrator{status: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("wait") != "" {
			select {
			case <-adopt:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte(`{"status":"adopted"}`))
	}}
	m := newOnboardingManager(t, f)
	m.pollInterval = time.Hour

	done := make(chan error, 1)
	go func() { done <- m.WaitForAdoption(context.Background()) }()
	time.Sleep(1200 * time.Millisecond) // longer than ignoredWait: a real long-poll
	adoptedAt := time.Now()
	close(adopt)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("WaitForAdoption: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitForAdoption did not return after the adoption")
	}
	if d := time.Since(adoptedAt); d > 100*time.Millisecond {
		t.Errorf("adoption noticed after %s, want under 100ms", d)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.statusQs) != 1 || f.statusQs[0] != "wait=25" {
		t.Errorf("status queries = %q, want one long-poll with wait=25", f.statusQs)
	}
	if !m.adopted.Load() {
		t.Error("adopted flag not set")
	}
}

// TestWaitForAdoption_oldOrchestrator: an orchestrator that answers "pending"
// at once ignores ?wait; the agent falls back to plain polling every
// adoptionPoll instead of hammering it.
func TestWaitForAdoption_oldOrchestrator(t *testing.T) {
	var n atomic.Int32
	f := &fakeOrchestrator{status: func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 4 {
			_, _ = w.Write([]byte(`{"status":"pending"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"adopted"}`))
	}}
	m := newOnboardingManager(t, f)
	m.pollInterval = 20 * time.Millisecond

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.WaitForAdoption(ctx); err != nil {
		t.Fatalf("WaitForAdoption: %v", err)
	}
	if d := time.Since(start); d < 3*m.pollInterval {
		t.Errorf("returned after %s: the fallback must wait the poll interval between checks", d)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	want := []string{"wait=25", "", "", ""}
	if strings.Join(f.statusQs, ",") != strings.Join(want, ",") {
		t.Errorf("status queries = %q, want %q", f.statusQs, want)
	}
}
