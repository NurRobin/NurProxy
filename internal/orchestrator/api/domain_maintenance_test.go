package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestDomainMaintenanceAPI(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	domID, _ := seedDomainTopology(t, srv, cookie)
	path := fmt.Sprintf("/api/v1/domains/%d/maintenance", domID)

	decode := func(w interface{ Bytes() []byte }) domainMaintenanceResponse {
		t.Helper()
		var got domainMaintenanceResponse
		if err := json.Unmarshal(w.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	w := doRequest(t, handler, http.MethodGet, path, nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	got := decode(w.Body)
	if got.Enabled || got.Active || got.Page.Set || got.DefaultHTML != errorpage.DefaultMaintenance() || len(got.Allow) != 0 {
		t.Fatalf("initial = %+v", got)
	}
	// The seeded agent has not announced the capability.
	if len(got.UnsupportedAgents) != 1 || got.UnsupportedAgents[0] != "Agent" {
		t.Fatalf("unsupported agents = %v", got.UnsupportedAgents)
	}

	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	w = doRequest(t, handler, http.MethodPut, path, map[string]any{
		"enabled": true, "until": until.Format(time.RFC3339), "allow": []string{"192.0.2.7", " 10.0.0.0/8"},
		"html": "<p>marker-of-the-maintenance-page</p>",
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	got = decode(w.Body)
	if !got.Enabled || !got.Active || got.Until == nil || !got.Until.Equal(until) ||
		strings.Join(got.Allow, ",") != "192.0.2.7,10.0.0.0/8" || !got.Page.Set || got.Page.HTML != "<p>marker-of-the-maintenance-page</p>" {
		t.Fatalf("after PUT = %+v", got)
	}

	// The domain itself shows the mode, never the page.
	w = doRequest(t, handler, http.MethodGet, fmt.Sprintf("/api/v1/domains/%d", domID), nil, cookie)
	var dom models.Domain
	if err := json.Unmarshal(w.Body.Bytes(), &dom); err != nil {
		t.Fatal(err)
	}
	if !dom.Maintenance.Enabled || strings.Contains(w.Body.String(), "marker-of-the-maintenance-page") {
		t.Fatalf("domain GET = %s", w.Body.String())
	}

	entries, _, err := database.QueryAuditLog(db.AuditFilter{Limit: 10, EntityID: fmt.Sprint(domID)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.Contains(e.Details, "marker-of-the-maintenance-page") {
			t.Fatalf("audit carries the HTML: %q", e.Details)
		}
		found = found || (e.Action == "maintenance_set" && strings.Contains(e.Details, "off, standard page → on, until"))
	}
	if !found {
		t.Fatalf("no maintenance_set audit: %+v", entries)
	}

	for name, tc := range map[string]struct {
		body  map[string]any
		field string
	}{
		"end time in the past": {map[string]any{"until": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}, "until"},
		"end time no date":     {map[string]any{"until": "soon"}, "until"},
		"bad allow entry":      {map[string]any{"allow": []string{"192.0.2.0/40"}}, "allow"},
		"empty page":           {map[string]any{"html": " "}, "html"},
		"page not a string":    {map[string]any{"html": 7}, "html"},
	} {
		w = doRequest(t, handler, http.MethodPut, path, tc.body, cookie)
		var resp map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != http.StatusBadRequest || resp["field"] != tc.field {
			t.Errorf("%s: %d %s, want 400 on %s", name, w.Code, w.Body.String(), tc.field)
		}
	}

	// Off: the end time goes, the allow list and page stay for next time.
	w = doRequest(t, handler, http.MethodPut, path, map[string]any{"enabled": false}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT off: %d %s", w.Code, w.Body.String())
	}
	got = decode(w.Body)
	if got.Enabled || got.Active || got.Until != nil || len(got.Allow) != 2 || !got.Page.Set {
		t.Fatalf("after off = %+v", got)
	}

	if w = doRequest(t, handler, http.MethodPut, "/api/v1/domains/9999/maintenance", map[string]any{"enabled": true}, cookie); w.Code != http.StatusNotFound {
		t.Fatalf("unknown domain: %d", w.Code)
	}
}
