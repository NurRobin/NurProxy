package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestNotificationEnricher(t *testing.T) {
	_, database := testServer(t)
	if err := database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"t"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAgent(&models.Agent{ID: "agent-1", Name: "edge2", FQDN: "edge2.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "nas", Address: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	d := &models.Domain{Subdomain: "app1", ZoneID: "zone-1", ServerID: "srv-1", Port: 80}
	if err := database.CreateDomain(d); err != nil {
		t.Fatal(err)
	}
	domainID := strconv.FormatInt(d.ID, 10)

	enrich := NotificationEnricher(database)
	tests := []struct {
		name     string
		ev       notifier.Event
		base     string
		wantName string
		wantLink string
	}{
		{"agent without dashboard url has no link", notifier.Event{EntityType: "agent", EntityID: "agent-1", Action: "status_change"}, "", "edge2", ""},
		{"agent", notifier.Event{EntityType: "agent", EntityID: "agent-1", Action: "status_change"}, "https://np.example.com/", "edge2", "https://np.example.com/agents?agent=edge2"},
		{"domain", notifier.Event{EntityType: "domain", EntityID: domainID, Action: "dns_update_failed"}, "https://np.example.com", "app1.example.com", "https://np.example.com/domains?edit=" + domainID},
		{"server", notifier.Event{EntityType: "server", EntityID: "srv-1", Action: "delete"}, "https://np.example.com", "nas", "https://np.example.com/servers?edit=srv-1"},
		{"unknown agent keeps id", notifier.Event{EntityType: "agent", EntityID: "gone", Action: "status_change"}, "https://np.example.com", "", "https://np.example.com/agents"},
		{"ca check", notifier.Event{EntityType: "system", EntityID: "acme", Action: "cert_ca_unreachable"}, "https://np.example.com", "", "https://np.example.com/certificates"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := database.SetSetting(dashboardURLSetting, tt.base); err != nil {
				t.Fatal(err)
			}
			ev := tt.ev
			enrich(&ev)
			if ev.EntityName != tt.wantName || ev.Link != tt.wantLink {
				t.Errorf("got name %q link %q, want %q %q", ev.EntityName, ev.Link, tt.wantName, tt.wantLink)
			}
		})
	}
}

func TestLoginRemembersDashboardURL(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	setupAdmin(t, handler)
	_ = database.SetSetting(dashboardURLSetting, "")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", jsonReader(t, map[string]string{"password": "testpassword123"}))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://proxy.example.com")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	if got, _ := database.GetSetting(dashboardURLSetting); got != "https://proxy.example.com" {
		t.Errorf("dashboard_url = %q", got)
	}

	// An operator-set value is never overwritten by a later login.
	_ = database.SetSetting(dashboardURLSetting, "https://np.lan")
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", jsonReader(t, map[string]string{"password": "testpassword123"}))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://other.example.com")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got, _ := database.GetSetting(dashboardURLSetting); got != "https://np.lan" {
		t.Errorf("dashboard_url overwritten: %q", got)
	}
}

func TestDashboardURLSettingValidated(t *testing.T) {
	for _, tt := range []struct {
		value string
		ok    bool
	}{{"", true}, {"https://np.example.com", true}, {"http://10.0.0.2:8080", true}, {"np.example.com", false}, {"ftp://x", false}} {
		if _, err := validateSetting(dashboardURLSetting, tt.value); (err == nil) != tt.ok {
			t.Errorf("%q: err = %v, want ok=%v", tt.value, err, tt.ok)
		}
	}
}

func jsonReader(t *testing.T, v any) io.Reader {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}
