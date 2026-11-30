package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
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

func webhookView(t *testing.T, h http.Handler, cookie *http.Cookie) (last *webhookDelivery, defaults []string) {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/notifications/webhook", nil, cookie)
	var got struct {
		LastDelivery  *webhookDelivery `json:"last_delivery"`
		DefaultEvents []string         `json:"default_events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("webhook view: %v: %s", err, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"last_delivery"`) {
		t.Fatalf("last_delivery missing: %s", w.Body.String())
	}
	return got.LastDelivery, got.DefaultEvents
}

func healthNotifications(t *testing.T, h http.Handler) (check, since string, body string) {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/health", nil)
	var got struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
		Since  map[string]string `json:"since"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "ok" {
		t.Errorf("health status = %q; a failing webhook must not degrade it", got.Status)
	}
	return got.Checks["notifications"], got.Since["notifications"], w.Body.String()
}

// Failing deliveries are counted, audited once, shown in /health without the
// error text, and cleared by the next success or by changing the webhook.
func TestWebhookDeliveryState(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	record := func(ev notifier.Event, err error) { WebhookDeliveryRecorder(database)(ev)(err) }
	const hookURL = "https://ntfy.example.com/topic-s3cr3t-9f2"
	auditActions := func() []string {
		t.Helper()
		entries, _, err := database.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"system"}, EntityID: "webhook"})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for i := len(entries) - 1; i >= 0; i-- {
			out = append(out, entries[i].Action+"|"+entries[i].Details+"|"+entries[i].Severity)
		}
		return out
	}

	// Without a URL nothing is delivered, so nothing is recorded.
	record(notifier.Event{Action: "status_change"}, nil)
	if last, defaults := webhookView(t, h, cookie); last != nil {
		t.Fatalf("no webhook: last_delivery = %+v, want null", last)
	} else {
		for _, want := range []string{"caddy_state", "backend_down", "backend_recovered"} {
			if !slices.Contains(defaults, want) {
				t.Errorf("default_events lacks %s: %v", want, defaults)
			}
		}
	}

	if w := doRequest(t, h, "PUT", "/api/v1/settings/webhook_url", map[string]string{"value": hookURL}, cookie); w.Code != http.StatusOK {
		t.Fatalf("set url: %d %s", w.Code, w.Body.String())
	}
	if last, _ := webhookView(t, h, cookie); last != nil {
		t.Fatalf("nothing delivered yet: last_delivery = %+v, want null", last)
	}

	unauthorized := &webhook.StatusError{Code: http.StatusUnauthorized}
	record(notifier.Event{Action: "status_change"}, unauthorized)
	record(notifier.Event{Action: "renew_failed"}, unauthorized)
	last, _ := webhookView(t, h, cookie)
	if last == nil || last.OK || last.FailedCount != 2 || last.Error != "401 Unauthorized" || last.Action != "renew_failed" || last.FailingSince == nil {
		t.Fatalf("after two failures: last_delivery = %+v", last)
	}
	if got, want := auditActions(), []string{"webhook_delivery_failed|401 Unauthorized (event: status_change)|error"}; !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}
	check, since, body := healthNotifications(t, h)
	if check != "last delivery failed" || since != last.FailingSince.UTC().Format(time.RFC3339) {
		t.Errorf("health: notifications = %q since %q", check, since)
	}
	if strings.Contains(body, "401") || strings.Contains(body, "s3cr3t") {
		t.Errorf("health tells an anonymous caller about the receiver: %s", body)
	}
	w := doRequest(t, h, "GET", "/api/v1/settings", nil, cookie)
	if strings.Contains(w.Body.String(), webhookDeliveryStateSetting) {
		t.Errorf("GET /settings lists the internal state: %s", w.Body.String())
	}
	if w := doRequest(t, h, "PUT", "/api/v1/settings/"+webhookDeliveryStateSetting, map[string]string{"value": "{}"}, cookie); w.Code != http.StatusBadRequest {
		t.Errorf("writing the internal state: %d, want 400", w.Code)
	}

	record(notifier.Event{Action: "renewed"}, nil)
	last, _ = webhookView(t, h, cookie)
	if last == nil || !last.OK || last.Action != "renewed" || last.Error != "" || last.FailedCount != 0 || last.FailingSince != nil {
		t.Fatalf("after a success: last_delivery = %+v", last)
	}
	if got := auditActions(); len(got) != 2 || got[1] != "webhook_delivered|delivery works again (event: renewed)|info" {
		t.Errorf("audit = %v", got)
	}
	if check, _, _ := healthNotifications(t, h); check != "" {
		t.Errorf("health still has notifications = %q", check)
	}
	record(notifier.Event{Action: "renewed"}, nil)
	if got := auditActions(); len(got) != 2 {
		t.Errorf("a second success was audited: %v", got)
	}

	// Changing where notifications go forgets what was seen for the old place.
	record(notifier.Event{Action: "status_change"}, unauthorized)
	for _, change := range []struct{ key, value string }{
		{"webhook_format", "ntfy"}, {"webhook_secret", "hunter2hunter2"}, {"webhook_url", hookURL + "-new"},
	} {
		record(notifier.Event{Action: "status_change"}, unauthorized)
		if last, _ := webhookView(t, h, cookie); last == nil || last.OK {
			t.Fatalf("before changing %s: last_delivery = %+v", change.key, last)
		}
		if w := doRequest(t, h, "PUT", "/api/v1/settings/"+change.key, map[string]string{"value": change.value}, cookie); w.Code != http.StatusOK {
			t.Fatalf("set %s: %d %s", change.key, w.Code, w.Body.String())
		}
		if last, _ := webhookView(t, h, cookie); last != nil {
			t.Errorf("after changing %s: last_delivery = %+v, want null", change.key, last)
		}
		if check, _, _ := healthNotifications(t, h); check != "" {
			t.Errorf("after changing %s: health notifications = %q", change.key, check)
		}
	}
}

// A delivery can hang for up to 30 seconds. When the operator changes the
// webhook meanwhile, its outcome belongs to the old configuration: it must
// not be shown, audited or counted for the new one, nor hide a successful
// test of the new one.
func TestWebhookDeliveryOutcomeOfChangedConfigIsDropped(t *testing.T) {
	const oldURL, newURL = "https://old.example.com/hook", "https://new.example.com/hook"
	tests := []struct {
		name string
		// change is the setting written while the delivery is under way.
		key, value string
		wantKept   bool
	}{
		{"nothing changes", "", "", true},
		{"url changed", "webhook_url", newURL, false},
		{"format changed", "webhook_format", "ntfy", false},
		{"secret changed", "webhook_secret", "hunter2hunter2", false},
		{"webhook removed", "webhook_url", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			if err := database.SetSetting("webhook_url", oldURL); err != nil {
				t.Fatal(err)
			}
			done := WebhookDeliveryRecorder(database)(notifier.Event{Action: "status_change"})
			tested := webhook.Config{URL: oldURL}
			if tt.key != "" {
				if w := doRequest(t, h, "PUT", "/api/v1/settings/"+tt.key, map[string]string{"value": tt.value}, cookie); w.Code != http.StatusOK {
					t.Fatalf("set %s: %d %s", tt.key, w.Code, w.Body.String())
				}
				tested.URL, _ = database.GetSetting("webhook_url")
				tested.Format, _ = database.GetSetting("webhook_format")
				tested.Secret, _ = database.GetSetting("webhook_secret")
			}
			// The new configuration was tested and works.
			recordWebhookTest(database, tested)
			done(&webhook.StatusError{Code: http.StatusBadGateway})

			last, _ := webhookView(t, h, cookie)
			entries, _, err := database.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"system"}, EntityID: "webhook"})
			if err != nil {
				t.Fatal(err)
			}
			check, _, _ := healthNotifications(t, h)
			if tt.wantKept {
				if last == nil || last.OK || last.Error != "502 Bad Gateway" || len(entries) != 1 || check == "" {
					t.Errorf("unchanged webhook: last_delivery = %+v, audit = %d, health = %q; want the failure recorded", last, len(entries), check)
				}
				return
			}
			if tested.URL == "" {
				if last != nil {
					t.Errorf("no webhook: last_delivery = %+v, want null", last)
				}
			} else if last == nil || !last.OK || last.Action != "test" {
				t.Errorf("last_delivery = %+v, want the successful test of the new webhook", last)
			}
			if len(entries) != 0 || check != "" {
				t.Errorf("the old webhook's failure reached the new one: audit = %+v, health = %q", entries, check)
			}
		})
	}
}

// A successful test of the stored webhook counts as a working delivery; a
// failed one and a test of an unsaved URL change nothing.
func TestWebhookTestUpdatesDeliveryState(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	status := http.StatusOK
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer sink.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	if err := database.SetSetting("webhook_url", sink.URL+"/hook"); err != nil {
		t.Fatal(err)
	}
	record := func(ev notifier.Event, err error) { WebhookDeliveryRecorder(database)(ev)(err) }
	record(notifier.Event{Action: "status_change"}, &webhook.StatusError{Code: 500})

	test := func(body map[string]string) {
		t.Helper()
		if w := doRequest(t, h, "POST", "/api/v1/notifications/webhook/test", body, cookie); w.Code != http.StatusOK {
			t.Fatalf("test: %d %s", w.Code, w.Body.String())
		}
	}
	status = http.StatusForbidden
	test(map[string]string{})
	if last, _ := webhookView(t, h, cookie); last == nil || last.OK || last.Action != "status_change" {
		t.Errorf("after a failed test: %+v, want the failure unchanged", last)
	}
	test(map[string]string{"url": other.URL})
	if last, _ := webhookView(t, h, cookie); last == nil || last.OK {
		t.Errorf("after testing an unsaved URL: %+v, want the failure unchanged", last)
	}
	status = http.StatusOK
	test(map[string]string{})
	if last, _ := webhookView(t, h, cookie); last == nil || !last.OK || last.Action != "test" {
		t.Errorf("after a successful test: %+v, want ok with action test", last)
	}
}

func TestDeliveryErrorText(t *testing.T) {
	const hookURL = "https://discord.example.com/api/webhooks/123456/tok-s3cr3t?wait=true"
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"status", &webhook.StatusError{Code: 401}, "401 Unauthorized"},
		{"unknown status", &webhook.StatusError{Code: 799}, "HTTP 799"},
		{"wrapped status", fmt.Errorf("retrying: %w", &webhook.StatusError{Code: 503}), "503 Service Unavailable"},
		{"timeout", fmt.Errorf("webhook: delivering: %w", context.DeadlineExceeded), "timeout"},
		{"refused", fmt.Errorf("webhook: delivering: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), "connection refused"},
		{"dns", fmt.Errorf("webhook: delivering: %w", &net.DNSError{Err: "no such host", Name: "discord.example.com", IsNotFound: true}), "host not found"},
		{"url quoted in the text", errors.New(`webhook: delivering: Post "` + hookURL + `": tls: handshake failure`), `Post "discord.example.com": tls: handshake failure`},
		{"path quoted on its own", errors.New("webhook: building request: bad path /api/webhooks/123456/tok-s3cr3t"), "building request: bad path …"},
		{"long", errors.New(strings.Repeat("x", 500)), strings.Repeat("x", maxDeliveryError-1) + "…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := deliveryErrorText(tt.err, hookURL)
			if got != tt.want {
				t.Errorf("deliveryErrorText = %q, want %q", got, tt.want)
			}
			if strings.Contains(got, "s3cr3t") || len([]rune(got)) > maxDeliveryError {
				t.Errorf("stored text %q leaks the URL or is too long", got)
			}
		})
	}
}
