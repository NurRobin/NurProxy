package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/failover"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

// fileServer builds a server on a file-backed database, the way the
// orchestrator runs: only then is there a data dir for the setup token.
func fileServer(t *testing.T, dir string) (*Server, *db.DB) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(filepath.Join(dir, "nurproxy.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return NewServer(database, "test"), database
}

func readSetupToken(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, setupTokenFile))
	if err != nil {
		t.Fatalf("reading setup token: %v", err)
	}
	return strings.TrimSpace(string(raw))
}

type setupReq struct {
	remote  string
	headers map[string]string
	token   string
}

func doSetup(t *testing.T, h http.Handler, sr setupReq) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"password": "testpassword123", "setup_token": sr.token})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = sr.remote
	for k, v := range sr.headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func authStatus(t *testing.T, h http.Handler, remote string, headers map[string]string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSetupToken(t *testing.T) {
	const remote = "192.0.2.10:5000"
	const local = "127.0.0.1:5000"
	tests := []struct {
		name       string
		req        func(token string) setupReq
		wantStatus int
		wantCode   string
	}{
		// Loopback is no exception: a proxy on the same host that sets no
		// forwarding header (nginx proxy_pass without proxy_set_header, socat,
		// ssh -R) looks exactly like a local browser.
		{"loopback without token", func(string) setupReq { return setupReq{remote: local} }, http.StatusForbidden, "setup_token_required"},
		{"ipv6 loopback without token", func(string) setupReq { return setupReq{remote: "[::1]:5000"} }, http.StatusForbidden, "setup_token_required"},
		{"loopback with wrong token", func(string) setupReq { return setupReq{remote: local, token: "AAAA-BBBB-CCCC-DDDD"} }, http.StatusForbidden, "setup_token_invalid"},
		{"loopback with token", func(tok string) setupReq { return setupReq{remote: local, token: tok} }, http.StatusOK, ""},
		{"remote without token", func(string) setupReq { return setupReq{remote: remote} }, http.StatusForbidden, "setup_token_required"},
		{"remote with wrong token", func(string) setupReq { return setupReq{remote: remote, token: "AAAA-BBBB-CCCC-DDDD"} }, http.StatusForbidden, "setup_token_invalid"},
		{"remote with token", func(tok string) setupReq { return setupReq{remote: remote, token: tok} }, http.StatusOK, ""},
		{"remote with token in lower case without dashes", func(tok string) setupReq {
			return setupReq{remote: remote, token: strings.ToLower(strings.ReplaceAll(tok, "-", ""))}
		}, http.StatusOK, ""},
		{"loopback through a proxy without token", func(string) setupReq {
			return setupReq{remote: local, headers: map[string]string{"X-Forwarded-For": "198.51.100.7"}}
		}, http.StatusForbidden, "setup_token_required"},
		{"loopback through a proxy with token", func(tok string) setupReq {
			return setupReq{remote: local, token: tok, headers: map[string]string{"X-Real-IP": "198.51.100.7"}}
		}, http.StatusOK, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			srv, _ := fileServer(t, dir)
			h := srv.Handler()
			tok := readSetupToken(t, dir)
			if info, err := os.Stat(filepath.Join(dir, setupTokenFile)); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("token file mode = %v (%v), want 0600", info.Mode().Perm(), err)
			}
			sr := tt.req(tok)
			st := authStatus(t, h, sr.remote, sr.headers)
			if got := st["setup_token_required"]; got != true {
				t.Fatalf("status setup_token_required = %v, want true", got)
			}
			w := doSetup(t, h, sr)
			if w.Code != tt.wantStatus {
				t.Fatalf("setup = %d %s, want %d", w.Code, w.Body.String(), tt.wantStatus)
			}
			if tt.wantCode != "" {
				var body map[string]string
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				if body["code"] != tt.wantCode || !strings.Contains(body["error"], filepath.Join(dir, setupTokenFile)) {
					t.Fatalf("error body = %v, want code %s naming the token file", body, tt.wantCode)
				}
				return
			}
			if _, err := os.Stat(filepath.Join(dir, setupTokenFile)); !os.IsNotExist(err) {
				t.Fatalf("token file still there after setup: %v", err)
			}
			// The token is single use: it no longer opens anything.
			if srv.setupToken.matches(tok) {
				t.Fatal("token still valid after setup")
			}
		})
	}
}

func TestSetupToken_SurvivesRestartAndCleansUpAfterSetup(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	open := func() *db.DB {
		d, err := db.Open(filepath.Join(dir, "nurproxy.db"), key)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	d1 := open()
	NewServer(d1, "test")
	first := readSetupToken(t, dir)
	_ = d1.Close()

	d2 := open()
	srv := NewServer(d2, "test")
	if got := readSetupToken(t, dir); got != first {
		t.Fatalf("token changed across restart: %q → %q", first, got)
	}
	if w := doSetup(t, srv.Handler(), setupReq{remote: "192.0.2.10:1", token: first}); w.Code != http.StatusOK {
		t.Fatalf("setup with the logged token = %d %s", w.Code, w.Body.String())
	}
	_ = d2.Close()

	// A leftover file from a crash between setup and delete goes on next start.
	if err := os.WriteFile(filepath.Join(dir, setupTokenFile), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	d3 := open()
	t.Cleanup(func() { _ = d3.Close() })
	srv3 := NewServer(d3, "test")
	if _, err := os.Stat(filepath.Join(dir, setupTokenFile)); !os.IsNotExist(err) {
		t.Fatalf("leftover token file not removed: %v", err)
	}
	if st := authStatus(t, srv3.Handler(), "192.0.2.10:1", nil); st["setup_token_required"] != nil {
		t.Fatalf("status after setup = %v, want no setup_token_required", st)
	}
}

func TestSystemInfo_ReportsDataDir(t *testing.T) {
	dir := t.TempDir()
	srv, _ := fileServer(t, dir)
	h := srv.Handler()
	if w := doSetup(t, h, setupReq{remote: "127.0.0.1:1", token: readSetupToken(t, dir)}); w.Code != http.StatusOK {
		t.Fatalf("setup = %d", w.Code)
	}
	cookie := loginCookie(t, h)
	w := doRequest(t, h, http.MethodGet, "/api/v1/system", nil, cookie)
	var info struct {
		DataDir         string            `json:"data_dir"`
		SettingDefaults map[string]string `json:"setting_defaults"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &info)
	if w.Code != http.StatusOK || info.DataDir != dir {
		t.Fatalf("system = %d %v, want data_dir %s", w.Code, info, dir)
	}
	// The defaults are what the code falls back to, in the units the
	// settings are stored in.
	want := map[string]string{
		"agent_offline_timeout":   strconv.Itoa(int(failover.DefaultOfflineTimeout.Seconds())),
		"session_expiry_hours":    strconv.Itoa(int(srv.sessionDuration().Hours())),
		"failover_grace":          strconv.Itoa(int(failover.DefaultGrace.Seconds())),
		"failover_failback":       strconv.FormatBool(failover.LoadPolicy(emptySettings{}).Failback),
		"failover_failback_delay": strconv.Itoa(int(failover.LoadPolicy(emptySettings{}).FailbackAfter.Seconds())),
		"failover_settle":         strconv.Itoa(int(failover.LoadPolicy(emptySettings{}).Settle.Seconds())),
		"audit_retention_days":    strconv.Itoa(db.DefaultAuditRetentionDays),
	}
	if len(info.SettingDefaults) != len(want) {
		t.Errorf("setting_defaults = %v, want %v", info.SettingDefaults, want)
	}
	for k, v := range want {
		if info.SettingDefaults[k] != v {
			t.Errorf("setting_defaults[%s] = %q, want %q", k, info.SettingDefaults[k], v)
		}
	}
	for k, v := range map[string]string{"agent_offline_timeout": "90", "session_expiry_hours": "168", "failover_grace": "30",
		"failover_failback": "true", "failover_failback_delay": "300", "failover_settle": "90"} {
		if info.SettingDefaults[k] != v {
			t.Errorf("setting_defaults[%s] = %q, documented default is %q", k, info.SettingDefaults[k], v)
		}
	}
	if w := doRequest(t, h, http.MethodGet, "/api/v1/system", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("system without auth = %d, want 401", w.Code)
	}
}

func loginCookie(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	w := doRequest(t, h, http.MethodPost, "/api/v1/auth/login", map[string]string{"password": "testpassword123"})
	c := sessionCookie(w.Result())
	if c == nil {
		t.Fatalf("login = %d %s", w.Code, w.Body.String())
	}
	return c
}

// emptySettings is a settings store with nothing in it, so every read falls
// back to the built-in default.
type emptySettings struct{}

func (emptySettings) GetSetting(string) (string, error) { return "", nil }

// Without an active setup token, first-run setup over the API is refused
// instead of being left open (the token could not be created, or setup was
// already done when the orchestrator started).
func TestSetupToken_NoTokenRefusesSetup(t *testing.T) {
	srv, database := testServer(t)
	srv.setupToken = nil
	h := srv.Handler()

	for _, tok := range []string{"", testSetupToken} {
		w := doSetup(t, h, setupReq{remote: "127.0.0.1:5000", token: tok})
		if w.Code != http.StatusForbidden {
			t.Fatalf("token %q: got %d, want 403: %s", tok, w.Code, w.Body.String())
		}
		var body map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if body["code"] != "setup_token_unavailable" || !strings.Contains(body["error"], "nurproxy auth setup") {
			t.Fatalf("token %q: unexpected body %v", tok, body)
		}
	}
	if hash, _ := database.GetSetting("admin_password_hash"); hash != "" {
		t.Fatal("refused setup must not store a password")
	}
	if st := authStatus(t, h, "127.0.0.1:5000", nil); st["setup_token_required"] != true {
		t.Fatalf("auth status must still ask for a token: %v", st)
	}
}

// An in-memory database has no data dir for the token file; the server still
// guards setup with a token that only goes to the log.
func TestSetupToken_InMemoryDatabaseStillHasToken(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	srv := NewServer(database, "test")
	if !srv.setupToken.active() {
		t.Fatal("expected an active in-memory setup token")
	}
	if w := doSetup(t, srv.Handler(), setupReq{remote: "127.0.0.1:5000"}); w.Code != http.StatusForbidden {
		t.Fatalf("setup without token: got %d, want 403", w.Code)
	}
}
