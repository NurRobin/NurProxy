package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

func TestAuditQuery(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		problems bool
		since    string
		limit    int
		want     map[string]string
		wantErr  bool
	}{
		{"defaults", false, "", 50, map[string]string{"limit": "50"}, false},
		{"problems last day", true, "24h", 20, map[string]string{"result": "error", "since": "2026-11-28T12:00:00Z", "limit": "20"}, false},
		{"days", false, "7d", 50, map[string]string{"since": "2026-11-22T12:00:00Z"}, false},
		{"rfc3339", false, "2026-11-01T00:00:00Z", 50, map[string]string{"since": "2026-11-01T00:00:00Z"}, false},
		{"bad since", false, "yesterday", 50, nil, true},
		{"bad limit", false, "", 0, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, err := auditQuery("", "", "", tt.since, "", "", tt.problems, tt.limit, now)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			u, _ := url.Parse(path)
			if u.Path != "/api/v1/audit-log" {
				t.Errorf("path = %s", u.Path)
			}
			for k, v := range tt.want {
				if got := u.Query().Get(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
}

func TestResetAdminPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, dbFileName)
	key, _ := crypto.GenerateKey()
	database, err := db.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := resetAdminPassword(path, "newpassword1", time.Now()); !errors.Is(err, errNoAdmin) {
		t.Fatalf("before setup: err = %v, want errNoAdmin", err)
	}
	old, _ := auth.HashPassword("oldpassword1")
	if _, err := database.InitializeAdminPassword(old); err != nil {
		t.Fatal(err)
	}
	_ = database.SetSetting("session_version", "3")

	if err := resetAdminPassword(path, "short", time.Now()); err == nil {
		t.Error("short password accepted")
	}
	if err := resetAdminPassword(path, "newpassword1", time.Now()); err != nil {
		t.Fatalf("reset: %v", err)
	}
	hash, _ := database.GetSetting("admin_password_hash")
	if auth.CheckPassword(hash, "newpassword1") != nil {
		t.Error("new password does not match the stored hash")
	}
	if v, _ := database.GetSetting("session_version"); v != "4" {
		t.Errorf("session_version = %q, want 4 (sessions signed out)", v)
	}
	entries, _, err := database.QueryAuditLog(db.AuditFilter{Limit: 10, Q: "reset_password"})
	if err != nil || len(entries) == 0 {
		t.Errorf("no audit entry (err %v)", err)
	}
	database.Close()

	if err := resetAdminPassword(filepath.Join(dir, "missing.db"), "newpassword1", time.Now()); err == nil {
		t.Error("missing database accepted")
	}
}

func TestServerDeleteConflict(t *testing.T) {
	body := []byte(`{"error":"server is in use by 2 domain(s)","reason":"in_use","cascade":true,
		"refs":[{"id":3,"name":"app1.sandbox.test"},{"id":4,"name":"app2.sandbox.test"}],
		"backup_refs":[{"id":7,"name":"app7.sandbox.test"}]}`)
	got := serverDeleteConflict(body, "srv-1")
	for _, want := range []string{"in use by 2", "app1.sandbox.test (id 3)", "backup for app7.sandbox.test", "--cascade srv-1"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	routes := serverDeleteConflict([]byte(`{"error":"server is the upstream of path routes","reason":"path_routes","cascade":false,"refs":[{"id":5,"name":"x.test"}]}`), "srv-2")
	if strings.Contains(routes, "--cascade") || !strings.Contains(routes, "path route on x.test") {
		t.Errorf("path-route conflict output:\n%s", routes)
	}
}

func TestAuthStatusLogsIn(t *testing.T) {
	srv, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request, rec *capturedReq) {
		switch r.URL.Path {
		case "/api/v1/auth/status":
			_, _ = w.Write([]byte(`{"setup_required":false,"authenticated":false}`))
		case "/api/v1/auth/login":
			var body struct{ Password string }
			_ = json.Unmarshal([]byte(rec.body), &body)
			if body.Password != "right-password" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "nurproxy_session", Value: "s"})
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/api-keys":
			_, _ = w.Write([]byte(`[]`))
		}
	})
	tests := []struct {
		password string
		want     bool
	}{{"right-password", true}, {"wrong-password", false}}
	for _, tt := range tests {
		st, err := authStatus(newClient(srv.URL, "", tt.password, false))
		if err != nil {
			t.Fatal(err)
		}
		if st["authenticated"] != tt.want {
			t.Errorf("%s: authenticated = %v, want %v (%v)", tt.password, st["authenticated"], tt.want, st)
		}
	}
	st, _ := authStatus(newClient(srv.URL, "", "", false))
	if st["method"] != nil || st["authenticated"] != false {
		t.Errorf("without credentials: %v", st)
	}
}

func TestCertRow(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	row := certRow(certInfo{Host: "app1.test", State: "valid", Issuer: "(STAGING) Ersatz Edamame E1", Staging: true,
		ExpiresAt: now.Add(30 * 24 * time.Hour).Format(time.RFC3339), Domains: []string{"app1.test"}}, now)
	if !strings.Contains(row[2], "in 30 d") || row[3] != "acme staging" || !strings.Contains(row[4], "untrusted") {
		t.Errorf("row = %v", row)
	}
	backoff := certRow(certInfo{Host: "app2.test", State: "backoff", NextAttemptAt: now.Add(time.Hour).Format(time.RFC3339), LastError: "rate limited"}, now)
	if !strings.Contains(backoff[1], "next try") || backoff[6] != "rate limited" {
		t.Errorf("backoff row = %v", backoff)
	}
}

func TestCertSource(t *testing.T) {
	tests := []struct {
		ct   certInfo
		want string
	}{
		{certInfo{Source: "acme"}, "acme"},
		{certInfo{Source: "acme", Staging: true}, "acme staging"},
		{certInfo{Source: "imported"}, "uploaded"},
		{certInfo{Source: "imported", KeepImported: true}, "uploaded, kept"},
		{certInfo{Source: "adopted"}, "adopted"},
		{certInfo{Source: "dryrun"}, "dry-run"},
	}
	for _, tc := range tests {
		if got := certSource(tc.ct); got != tc.want {
			t.Errorf("certSource(%+v) = %q, want %q", tc.ct, got, tc.want)
		}
	}
}

func TestDownloadName(t *testing.T) {
	tests := []struct {
		disposition, host, part, want string
	}{
		{`attachment; filename="app.test-privkey.pem"`, "app.test", "key", "app.test-privkey.pem"},
		{`attachment; filename="../../etc/passwd"`, "app.test", "key", "passwd"},
		{"", "app.test", "fullchain", "app.test-fullchain.pem"},
		{"", "*.test", "key", "_wildcard.test-privkey.pem"},
		{"", "app.test", "zip", "app.test-certificate.zip"},
		{"", "*.test", "zip", "_wildcard.test-certificate.zip"},
		{`attachment; filename="app.test-certificate.zip"`, "app.test", "zip", "app.test-certificate.zip"},
	}
	for _, tc := range tests {
		if got := downloadName(tc.disposition, tc.host, tc.part); got != tc.want {
			t.Errorf("downloadName(%q) = %q, want %q", tc.disposition, got, tc.want)
		}
	}
}

func TestResetPasswordInput(t *testing.T) {
	stdin := func(t *testing.T, content string) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "stdin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	tests := []struct {
		name      string
		flag      string
		fromStdin bool
		in        string
		want      string
		wantErr   string
		wantWarn  bool
	}{
		{name: "stdin line", fromStdin: true, in: "s3cret-pass\nignored\n", want: "s3cret-pass"},
		{name: "stdin without newline", fromStdin: true, in: "s3cret-pass", want: "s3cret-pass"},
		{name: "stdin crlf", fromStdin: true, in: "s3cret-pass\r\n", want: "s3cret-pass"},
		{name: "empty stdin", fromStdin: true, in: "", wantErr: "no password on stdin"},
		{name: "both flags", flag: "x", fromStdin: true, in: "y\n", wantErr: "not both"},
		{name: "flag warns", flag: "flag-pass-1", want: "flag-pass-1", wantWarn: true},
		{name: "prompt", in: "prompt-pass\nprompt-pass\n", want: "prompt-pass"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			got, err := resetPasswordInput(tt.flag, tt.fromStdin, stdin(t, tt.in), &out)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
			if warned := strings.Contains(out.String(), "warning: --password"); warned != tt.wantWarn {
				t.Fatalf("warning printed = %v, want %v (%q)", warned, tt.wantWarn, out.String())
			}
		})
	}
}
