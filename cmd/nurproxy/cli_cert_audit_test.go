package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"
	"time"
)

type fakeAuditObjects map[string][]auditCandidate

func (f fakeAuditObjects) objects(t string) []auditCandidate { return f[t] }

func TestResolveAuditEntity(t *testing.T) {
	objs := fakeAuditObjects{
		"agent": {
			{"agent", "a-1", "edge1"}, {"agent", "a-1", "edge1.example.com"},
			{"agent", "a-2", "shared"},
		},
		"domain": {{"domain", "7", "app1.example.com"}},
		"server": {{"server", "s-1", "shared"}, {"server", "s-2", "7"}, {"server", "s-3", "twin"}, {"server", "s-4", "twin"}},
	}
	tests := []struct {
		name, typ, ref   string
		wantType, wantID string
		wantErr          string
	}{
		{name: "agent name", ref: "edge1", wantType: "agent", wantID: "a-1"},
		{name: "agent fqdn, any case", ref: "EDGE1.example.com", wantType: "agent", wantID: "a-1"},
		{name: "domain fqdn", ref: "app1.example.com", wantType: "domain", wantID: "7"},
		{name: "id wins over a name", ref: "7", wantType: "domain", wantID: "7"},
		{name: "ambiguous name", ref: "shared", wantErr: "agent a-2 and server s-1; add --type"},
		{name: "same name twice in one type", typ: "server", ref: "twin", wantErr: "use the ID"},
		{name: "type narrows", typ: "server", ref: "shared", wantType: "server", wantID: "s-1"},
		{name: "unknown passes through", typ: "certificate", ref: "app1.example.com", wantType: "certificate", wantID: "app1.example.com"},
		{name: "no match keeps the reference", ref: "gone-id", wantType: "", wantID: "gone-id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			typ, id, err := resolveAuditEntity(objs, tt.typ, tt.ref)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to mention %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if typ != tt.wantType || id != tt.wantID {
				t.Errorf("got %q/%q, want %q/%q", typ, id, tt.wantType, tt.wantID)
			}
		})
	}
}

func TestRenewConflict(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{"imported", `{"error":"x","code":"imported"}`, "nurproxy cert renew --replace app.example.com"},
		{"rate limited", `{"error":"rate limited","next_attempt_at":"2026-12-01T10:00:00Z"}`, "tries again at"},
		{"other", `{"error":"nothing to renew"}`, "nothing to renew"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := renewConflict([]byte(tt.body), "app.example.com"); !strings.Contains(got, tt.want) {
				t.Errorf("renewConflict = %q, want %q in it", got, tt.want)
			}
		})
	}
}

func TestRenewNote(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	exp := now.Add(89 * 24 * time.Hour).Format(time.RFC3339)
	certs := []certInfo{
		{Host: "early.example.com", State: "valid", ExpiresAt: exp, RenewAfter: now.Add(59 * 24 * time.Hour).Format(time.RFC3339)},
		{Host: "due.example.com", State: "valid", ExpiresAt: exp, RenewAfter: now.Add(-time.Hour).Format(time.RFC3339)},
		{Host: "failed.example.com", State: "failed", ExpiresAt: exp, RenewAfter: now.Add(59 * 24 * time.Hour).Format(time.RFC3339)},
	}
	if got := renewNote(certs, "early.example.com", false, now); !strings.Contains(got, "89 more days") {
		t.Errorf("early renewal note = %q", got)
	}
	certs = append(certs,
		certInfo{Host: "dry.example.com", Source: "dryrun", State: "valid", ExpiresAt: exp, RenewAfter: now.Add(59 * 24 * time.Hour).Format(time.RFC3339)},
		certInfo{Host: "up.example.com", Source: "imported", State: "valid", ExpiresAt: exp, RenewAfter: now.Add(59 * 24 * time.Hour).Format(time.RFC3339)})
	if got := renewNote(certs, "up.example.com", true, now); got == "" {
		t.Error("replacing an upload early gets no note")
	}
	for _, host := range []string{"due.example.com", "failed.example.com", "unknown.example.com", "dry.example.com", "up.example.com"} {
		if got := renewNote(certs, host, false, now); got != "" {
			t.Errorf("renewNote(%s) = %q, want none", host, got)
		}
	}
}

// TestClientFlagUsageHidesSecrets guards against printing the password or API
// key from the environment in the usage text every flag error shows.
func TestClientFlagUsageHidesSecrets(t *testing.T) {
	t.Setenv("NP_API_PASSWORD", "hunter2-secret")
	t.Setenv("NP_API_KEY", "key-secret")
	t.Setenv("NP_API_URL", "http://orch:9000")
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	var out bytes.Buffer
	fs.SetOutput(&out)
	u, k, p, j := registerClientFlags(fs)
	if err := fs.Parse([]string{"--bogus"}); err == nil {
		t.Fatal("expected a flag error")
	}
	usage := out.String()
	for _, secret := range []string{"hunter2-secret", "key-secret"} {
		if strings.Contains(usage, secret) {
			t.Errorf("usage prints %q:\n%s", secret, usage)
		}
	}
	for _, want := range []string{"NP_API_PASSWORD, set", "NP_API_KEY, set", "NP_API_URL"} {
		if !strings.Contains(usage, want) {
			t.Errorf("usage lacks %q:\n%s", want, usage)
		}
	}
	c := clientFromFlags(*u, *k, *p, *j)
	if c.password != "hunter2-secret" || c.apiKey != "key-secret" || c.baseURL != "http://orch:9000" {
		t.Errorf("env fallback not applied: %+v", c)
	}
	if c := clientFromFlags("http://flag", "k2", "p2", false); c.password != "p2" || c.apiKey != "k2" || c.baseURL != "http://flag" {
		t.Errorf("flags must win over the environment: %+v", c)
	}
}

func TestServerDeleteConflictBackupIDs(t *testing.T) {
	got := serverDeleteConflict([]byte(`{"error":"server is a backup for 2 domain(s)","backup_domains":[4,9]}`), "srv-3")
	for _, want := range []string{"backup for 2", "backup for domain id 4", "backup for domain id 9"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}
