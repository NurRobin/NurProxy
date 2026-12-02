package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestErrorPageSetting(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodGet, "/api/v1/settings/error-page", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	var got errorPageResponse
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.Mode != errorpage.ModeBuiltin || got.DefaultHTML != errorpage.Default() || got.MaxBytes != proxymodel.MaxErrorPageBytes {
		t.Fatalf("default setting = %+v", got.Setting)
	}

	const secretish = "<p>marker-in-the-page</p>"
	w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/error-page", errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: secretish}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	page, err := database.GlobalErrorPage()
	if err != nil || page == nil || page.HTML != secretish {
		t.Fatalf("stored page = %+v, %v", page, err)
	}

	// The audit names size and digest, never the HTML.
	entries, _, err := database.QueryAuditLog(db.AuditFilter{Limit: 10, EntityID: errorpage.SettingKey})
	if err != nil || len(entries) == 0 {
		t.Fatalf("no audit entry: %v", err)
	}
	if d := entries[0].Details; strings.Contains(d, "marker-in-the-page") || !strings.Contains(d, "custom page") {
		t.Fatalf("audit details = %q", d)
	}

	// The generic settings list and PUT do not carry the page.
	w = doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, cookie)
	if strings.Contains(w.Body.String(), "marker-in-the-page") {
		t.Fatal("GET /settings lists the error page")
	}
	w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/"+errorpage.SettingKey, map[string]string{"value": `{"enabled":false}`}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("generic PUT of the error page: %d, want 400", w.Code)
	}

	for name, body := range map[string]any{
		"too large":    errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: strings.Repeat("a", proxymodel.MaxErrorPageBytes+1)},
		"empty custom": errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: " "},
		"unknown mode": map[string]any{"enabled": true, "mode": "template"},
	} {
		w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/error-page", body, cookie)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if page, _ := database.GlobalErrorPage(); page == nil || page.HTML != secretish {
		t.Fatalf("a refused PUT changed the page: %+v", page)
	}

	w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/error-page", errorpage.Setting{Enabled: false, Mode: errorpage.ModeBuiltin, HTML: secretish}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("turn off: %d %s", w.Code, w.Body.String())
	}
	if page, _ := database.GlobalErrorPage(); page != nil {
		t.Fatalf("off setting still yields a page: %+v", page)
	}
	if s, _ := database.ErrorPageSetting(); s.HTML != secretish {
		t.Fatalf("turning the page off dropped the custom HTML: %+v", s)
	}
}
