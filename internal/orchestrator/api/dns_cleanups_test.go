package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestListDNSCleanups(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)

	if w := doRequest(t, h, "GET", "/api/v1/dns/cleanups", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d, want 401", w.Code)
	}
	w := doRequest(t, h, "GET", "/api/v1/dns/cleanups", nil, cookie)
	if got := strings.TrimSpace(w.Body.String()); got != `{"cleanups":[],"failing":0,"pending":0}` {
		t.Fatalf("empty queue = %s", got)
	}

	const token = "cf-token-0123456789abcdef"
	if err := database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "cloudflare-main", Config: `{"api_token":"` + token + `"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"}); err != nil {
		t.Fatal(err)
	}
	// edge-gone is deleted with its record still to remove; edge2 was renamed.
	for _, a := range []models.Agent{
		{ID: "a-gone", Name: "edge-gone", FQDN: "edge-gone.example.com"},
		{ID: "a-2", Name: "edge2", FQDN: "edge-old.example.com"},
	} {
		a.DNSMode, a.Status = models.DNSModeStatic, models.AgentStatusAdopted
		if err := database.CreateAgent(&a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.SetAgentAnchorRecord("a-gone", "edge-gone.example.com", "A", "rec-a", "zone-1", true, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteAgent("a-gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetAgentAnchorRecord("a-2", "edge-new.example.com", "AAAA", "rec-aaaa", "zone-1", true, ""); !strings.Contains(errString(err), "changed") {
		t.Fatalf("stale anchor: %v", err)
	}
	if err := database.CreateServer(&models.Server{ID: "srv-1", AgentID: "a-2", Name: "app", Address: "10.0.0.5"}); err != nil {
		t.Fatal(err)
	}
	dom := &models.Domain{Subdomain: "app", ZoneID: "zone-1", ServerID: "srv-1", Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	if err := database.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}
	for _, c := range []db.DomainDNSCleanup{
		{DomainID: dom.ID, FQDN: "app-old.example.com", RecordID: "rec-cname", Owned: true, ZoneID: "zone-1"},
		{DomainID: dom.ID, FQDN: "app-older.example.com", RecordID: "rec-done", Owned: true, ZoneID: "zone-1"},
	} {
		if err := database.QueueDomainDNSRecord(c); err != nil {
			t.Fatal(err)
		}
	}
	domainRows, _ := database.ListDomainDNSCleanups()
	for _, c := range domainRows {
		switch c.RecordID {
		case "rec-cname":
			long := "403 Forbidden for token " + token + ": " + strings.Repeat("x", 400)
			if err := database.RecordDomainDNSCleanupFailure(c.ID, long); err != nil {
				t.Fatal(err)
			}
		case "rec-done":
			if err := database.MarkDomainDNSCleanupDeleted(c.ID); err != nil {
				t.Fatal(err)
			}
		}
	}

	w = doRequest(t, h, "GET", "/api/v1/dns/cleanups", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), token) {
		t.Fatalf("the provider token left the server: %s", w.Body.String())
	}
	var got struct {
		Pending  int          `json:"pending"`
		Failing  int          `json:"failing"`
		Cleanups []dnsCleanup `json:"cleanups"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Pending != 3 || got.Failing != 1 || len(got.Cleanups) != 3 {
		t.Fatalf("pending/failing/len = %d/%d/%d, want 3/1/3: %s", got.Pending, got.Failing, len(got.Cleanups), w.Body.String())
	}
	tests := []struct {
		kind, fqdn, recordType, owner, reason string
		attempts                              int
	}{
		// The failing one comes first although it was queued last.
		{"domain", "app-old.example.com", "CNAME", "app.example.com", "rename", 1},
		{"agent", "edge-gone.example.com", "A", "", "delete", 0},
		{"agent", "edge-new.example.com", "AAAA", "edge2", "stale", 0},
	}
	for i, tt := range tests {
		c := got.Cleanups[i]
		if c.Kind != tt.kind || c.FQDN != tt.fqdn || c.RecordType != tt.recordType || c.Owner != tt.owner ||
			c.Reason != tt.reason || c.Attempts != tt.attempts {
			t.Errorf("cleanups[%d] = %+v, want %+v", i, c, tt)
		}
		if c.Zone != "example.com" || c.Provider != "cloudflare-main" || c.QueuedAt.IsZero() {
			t.Errorf("cleanups[%d]: zone/provider/queued_at = %q/%q/%v", i, c.Zone, c.Provider, c.QueuedAt)
		}
	}
	if e := got.Cleanups[0].LastError; len([]rune(e)) != maxCleanupError || !strings.Contains(e, "[redacted]") {
		t.Errorf("last_error = %q (%d runes), want it redacted and cut to %d", e, len([]rune(e)), maxCleanupError)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestCleanupError(t *testing.T) {
	tests := []struct {
		name    string
		msg     string
		secrets []string
		want    string
	}{
		{"plain", "403 Forbidden", nil, "403 Forbidden"},
		{"token cut out", "bad token abcdefgh1234", []string{"abcdefgh1234"}, "bad token [redacted]"},
		{"short config values stay", "zone eu is true", configSecrets(`{"region":"eu","flag":"true"}`), "zone eu is true"},
		{"config string values", "auth abcdefgh1234 failed", configSecrets(`{"account":"abcdefgh1234","n":5}`), "auth [redacted] failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cleanupError(tt.msg, tt.secrets); got != tt.want {
				t.Errorf("cleanupError = %q, want %q", got, tt.want)
			}
		})
	}
}
