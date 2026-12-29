package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// New must generate a token + agent id on first run and then REUSE the persisted
// values on subsequent runs (so an agent keeps its identity across restarts).
func TestManager_New_generatesAndPersistsIdentity(t *testing.T) {
	dir := t.TempDir()

	m1, err := New("http://orch:8080", "edge1.example.com", dir, 8780)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if m1.Token() == "" || m1.AgentID() == "" {
		t.Fatal("expected a generated token and agent id")
	}

	// Both must be persisted to disk...
	for _, name := range []string{"token", "agent-id"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("expected %s to be written: %v", name, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s mode = %v, want 0600 (identity is sensitive)", name, info.Mode().Perm())
		}
	}

	// ...and reused by a second Manager over the same data dir.
	m2, err := New("http://orch:8080", "edge1.example.com", dir, 8780)
	if err != nil {
		t.Fatalf("New (reload): %v", err)
	}
	if m2.Token() != m1.Token() {
		t.Error("token not persisted: second New generated a different token")
	}
	if m2.AgentID() != m1.AgentID() {
		t.Error("agent id not persisted: second New generated a different id")
	}
}

// checkStatus is the core of WaitForAdoption: it reads the agent's status from
// the orchestrator and returns it, erroring on a non-200.
func TestManager_checkStatus(t *testing.T) {
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte(`{"status":"adopted"}`))
	}))
	defer server.Close()

	m, err := New(server.URL, "edge1.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	status, err := m.checkStatus(context.Background(), server.URL+"/api/v1/agents/x/status")
	if err != nil {
		t.Fatalf("checkStatus: %v", err)
	}
	if status != "adopted" {
		t.Errorf("status = %q, want adopted", status)
	}
	if gotAuth != "Bearer "+m.Token() {
		t.Errorf("checkStatus must authenticate with the agent token, got %q", gotAuth)
	}
}

func TestManager_checkStatus_non200_errors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	m, err := New(server.URL, "edge1.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := m.checkStatus(context.Background(), server.URL+"/x"); err == nil {
		t.Fatal("expected an error on a non-200 status response")
	}
}

// isValidPublicIPv4 must accept only routable public IPv4 addresses, rejecting
// malformed input, the wrong family (IPv6), and non-public ranges — otherwise a
// rogue/garbage detection response would become A-record content.
func TestIsValidPublicIPv4(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"public v4", "203.0.113.7", true},
		{"another public v4", "8.8.8.8", true},
		{"empty", "", false},
		{"garbage", "not-an-ip", false},
		{"html error page", "<html>error</html>", false},
		{"trailing junk", "203.0.113.7 extra", false},
		{"ipv6 wrong family", "2606:4700:4700::1111", false},
		{"ipv4-mapped ipv6", "::ffff:203.0.113.7", false},
		{"private 10/8", "10.0.0.5", false},
		{"private 192.168/16", "192.168.1.1", false},
		{"private 172.16/12", "172.16.0.1", false},
		{"loopback", "127.0.0.1", false},
		{"link-local", "169.254.1.1", false},
		{"unspecified", "0.0.0.0", false},
		{"multicast", "224.0.0.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isValidPublicIPv4(tt.in); got != tt.want {
				t.Errorf("isValidPublicIPv4(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// detectPublicIPSimple must skip a service that returns a non-public or malformed
// address and accept the first valid public IPv4. Without validation, the garbage
// body from the first stub would be returned verbatim.
func TestDetectPublicIPSimple_validatesSource(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    string
		wantErr bool
	}{
		{"valid public", "203.0.113.7", "203.0.113.7", false},
		{"private rejected", "192.168.0.10", "", true},
		{"garbage rejected", "<html>oops</html>", "", true},
		{"ipv6 rejected", "2606:4700:4700::1111", "", true},
	}

	orig := detectPublicIPv4Services
	defer func() { detectPublicIPv4Services = orig }()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(tt.body))
			}))
			defer server.Close()

			detectPublicIPv4Services = []string{server.URL}

			got, err := detectPublicIPSimple(context.Background())
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error for body %q, got %q", tt.body, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("detectPublicIPSimple() = %q, want %q", got, tt.want)
			}
		})
	}
}

// detectPublicIPSimple must fall through a bad source to a later good one rather
// than returning the bad body.
func TestDetectPublicIPSimple_fallsThroughToValid(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("garbage"))
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("203.0.113.7"))
	}))
	defer good.Close()

	orig := detectPublicIPv4Services
	defer func() { detectPublicIPv4Services = orig }()
	detectPublicIPv4Services = []string{bad.URL, good.URL}

	got, err := detectPublicIPSimple(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "203.0.113.7" {
		t.Errorf("detectPublicIPSimple() = %q, want 203.0.113.7", got)
	}
}

// TestRegister_sendsDetectedIPs unit-tests Register end to end against an
// httptest orchestrator with stubbed IP detectors — previously impossible
// because Register was hard-coupled to live public-IP lookups (#76).
func TestRegister_sendsDetectedIPs(t *testing.T) {
	var got registerRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/register" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decoding register request: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m.WithIPDetectors(
		func(context.Context) (string, error) { return "203.0.113.9", nil },
		func(context.Context) (string, error) { return "2001:db8::9", nil },
	)

	if err := m.Register(context.Background()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got.FQDN != "edge.example.com" || got.PublicIP != "203.0.113.9" || got.PublicIP6 != "2001:db8::9" {
		t.Errorf("register request = %+v, want stubbed IPs + fqdn", got)
	}
	if got.APIURL != "http://203.0.113.9:8780" {
		t.Errorf("api_url = %q, want the detected-IP form", got.APIURL)
	}
	if got.Token == "" || got.ID == "" {
		t.Error("register request must carry the generated token + agent id")
	}
}

// TestRegister_status maps the orchestrator's answer: 409 means this agent is
// already known and is reported as ErrAlreadyRegistered, not as a failure.
func TestRegister_status(t *testing.T) {
	tests := []struct {
		name      string
		code      int
		wantErr   bool
		wantKnown bool
	}{
		{name: "created", code: http.StatusCreated},
		{name: "ok", code: http.StatusOK},
		{name: "already registered", code: http.StatusConflict, wantErr: true, wantKnown: true},
		{name: "server error", code: http.StatusInternalServerError, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.code)
			}))
			defer srv.Close()
			m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
			if err != nil {
				t.Fatal(err)
			}
			noIP := func(context.Context) (string, error) { return "", nil }
			m.WithIPDetectors(noIP, noIP)
			err = m.Register(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Register err = %v, want error %v", err, tc.wantErr)
			}
			if errors.Is(err, ErrAlreadyRegistered) != tc.wantKnown {
				t.Errorf("errors.Is(%v, ErrAlreadyRegistered) = %v, want %v", err, !tc.wantKnown, tc.wantKnown)
			}
		})
	}
}

// TestWaitForAdoption_checksImmediately: an adopted agent returns without
// waiting a poll interval; a pending one returns once the status flips.
func TestWaitForAdoption_checksImmediately(t *testing.T) {
	tests := []struct {
		name     string
		statuses []string
		wantReqs int
	}{
		{name: "already adopted", statuses: []string{"active"}, wantReqs: 1},
		{name: "adopted on second poll", statuses: []string{"pending", "active"}, wantReqs: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var reqs atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n := int(reqs.Add(1)) - 1
				if n >= len(tc.statuses) {
					n = len(tc.statuses) - 1
				}
				_ = json.NewEncoder(w).Encode(statusResponse{Status: tc.statuses[n]})
			}))
			defer srv.Close()
			m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
			if err != nil {
				t.Fatal(err)
			}
			// A long interval: only the immediate check can finish in time.
			m.pollInterval = time.Hour
			if len(tc.statuses) > 1 {
				m.pollInterval = 10 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := m.WaitForAdoption(ctx); err != nil {
				t.Fatalf("WaitForAdoption: %v", err)
			}
			if got := int(reqs.Load()); got != tc.wantReqs {
				t.Errorf("status requests = %d, want %d", got, tc.wantReqs)
			}
		})
	}
}

// TestWaitForAdoption_registersAgain: when the first registration never
// reached the orchestrator, the status check answers 401 (or 404) forever.
// WaitForAdoption must register again (no sooner than the retry wait) so the
// agent appears; any other error must not trigger a registration.
func TestWaitForAdoption_registersAgain(t *testing.T) {
	tests := []struct {
		name         string
		unknownCode  int
		wantRegister bool
	}{
		{name: "401 registers again", unknownCode: http.StatusUnauthorized, wantRegister: true},
		{name: "404 registers again", unknownCode: http.StatusNotFound, wantRegister: true},
		{name: "500 keeps polling only", unknownCode: http.StatusInternalServerError, wantRegister: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var registered atomic.Bool
			var registers atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/agents/register" {
					registers.Add(1)
					registered.Store(true)
					w.WriteHeader(http.StatusCreated)
					return
				}
				if !registered.Load() {
					w.WriteHeader(tc.unknownCode)
					return
				}
				_ = json.NewEncoder(w).Encode(statusResponse{Status: "adopted"})
			}))
			defer srv.Close()

			m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
			if err != nil {
				t.Fatal(err)
			}
			m.WithIPDetectors(
				func(context.Context) (string, error) { return "", errors.New("offline") },
				func(context.Context) (string, error) { return "", errors.New("offline") },
			)
			m.pollInterval = 5 * time.Millisecond
			// The first registration failed a moment ago: a retry must wait
			// for the retry interval, not fire on the first 401.
			var clock atomic.Int64
			start := time.Unix(1_700_000_000, 0)
			m.now = func() time.Time { return start.Add(time.Duration(clock.Load())) }
			m.lastRegister = start

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- m.WaitForAdoption(ctx) }()

			time.Sleep(50 * time.Millisecond)
			if n := registers.Load(); n != 0 {
				t.Fatalf("registered %d times inside the retry wait, want 0", n)
			}
			clock.Store(int64(defaultRegisterRetryMin))

			err = <-done
			if tc.wantRegister {
				if err != nil {
					t.Fatalf("WaitForAdoption: %v", err)
				}
				if n := registers.Load(); n != 1 {
					t.Errorf("registrations = %d, want 1", n)
				}
				return
			}
			if err == nil {
				t.Fatal("WaitForAdoption returned without the agent being known")
			}
			if n := registers.Load(); n != 0 {
				t.Errorf("registrations = %d on status %d, want 0", n, tc.unknownCode)
			}
		})
	}
}

// TestRegisterAgain_backoff: the wait between registration retries starts at
// registerRetryMin, doubles after every attempt that fails and stops at
// registerRetryMax, so a retrying agent stays inside the registration rate
// limit.
func TestRegisterAgain_backoff(t *testing.T) {
	var registers atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		registers.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatal(err)
	}
	m.WithIPDetectors(
		func(context.Context) (string, error) { return "", errors.New("offline") },
		func(context.Context) (string, error) { return "", errors.New("offline") },
	)
	now := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return now }
	m.lastRegister = now

	steps := []struct {
		advance   time.Duration
		wantTotal int32
		wantWait  time.Duration
	}{
		{advance: 29 * time.Second, wantTotal: 0, wantWait: 30 * time.Second},
		{advance: time.Second, wantTotal: 1, wantWait: time.Minute},
		{advance: 59 * time.Second, wantTotal: 1, wantWait: time.Minute},
		{advance: time.Second, wantTotal: 2, wantWait: 2 * time.Minute},
		{advance: 2 * time.Minute, wantTotal: 3, wantWait: 4 * time.Minute},
		{advance: 4 * time.Minute, wantTotal: 4, wantWait: 5 * time.Minute},
		{advance: 5 * time.Minute, wantTotal: 5, wantWait: 5 * time.Minute},
	}
	for i, st := range steps {
		now = now.Add(st.advance)
		m.registerAgain(context.Background())
		if got := registers.Load(); got != st.wantTotal {
			t.Errorf("step %d: registrations = %d, want %d", i, got, st.wantTotal)
		}
		if m.registerRetry != st.wantWait {
			t.Errorf("step %d: retry wait = %s, want %s", i, m.registerRetry, st.wantWait)
		}
	}
}

// TestWaitForAdoption_returnsOnCancel: a context that ends while a status
// check is in flight ends the wait, instead of looping without a pause.
func TestWaitForAdoption_returnsOnCancel(t *testing.T) {
	tests := []struct {
		name string
		code int
	}{
		{"server error", http.StatusInternalServerError},
		{"unknown agent", http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The check is still in flight when the context ends, so the
			// failed request is the cancellation itself.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-time.After(time.Second):
				}
				w.WriteHeader(tc.code)
			}))
			defer srv.Close()
			m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
			if err != nil {
				t.Fatal(err)
			}
			m.pollInterval = time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- m.WaitForAdoption(ctx) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("WaitForAdoption = %v, want deadline exceeded", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("WaitForAdoption did not return after the context ended")
			}
		})
	}
}

// OnPending runs for every "pending" answer and never for an error or the
// adopted answer.
func TestWaitForAdoption_onPending(t *testing.T) {
	statuses := []int{http.StatusServiceUnavailable, 0, 0, http.StatusOK}
	var reqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := min(int(reqs.Add(1))-1, len(statuses)-1)
		switch statuses[n] {
		case http.StatusServiceUnavailable:
			w.WriteHeader(http.StatusServiceUnavailable)
		case http.StatusOK:
			_ = json.NewEncoder(w).Encode(statusResponse{Status: "adopted"})
		default:
			_ = json.NewEncoder(w).Encode(statusResponse{Status: "pending"})
		}
	}))
	defer srv.Close()
	m, err := New(srv.URL, "edge.example.com", t.TempDir(), 8780)
	if err != nil {
		t.Fatal(err)
	}
	m.pollInterval = 5 * time.Millisecond
	var pending atomic.Int32
	m.OnPending(func() { pending.Add(1) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.WaitForAdoption(ctx); err != nil {
		t.Fatal(err)
	}
	if got := pending.Load(); got != 2 {
		t.Errorf("OnPending ran %d times, want 2", got)
	}
}
