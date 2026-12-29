package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestAuditLog_FiltersSeverityAndNames(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)

	for _, e := range []models.AuditLogEntry{
		{EntityType: "certificate", EntityID: "app.example.com", Action: "renew_failed", Source: "system", Details: "acme: rate limited"},
		{EntityType: "config_artifact", EntityID: "dom-1", Action: "drifted", Source: "agent"},
		{EntityType: "setting", EntityID: "acme_email", Action: "update", Source: "ui"},
	} {
		e := e
		if err := database.InsertAuditLog(&e); err != nil {
			t.Fatal(err)
		}
	}

	type resp struct {
		Entries []models.AuditLogEntry `json:"entries"`
		Total   int                    `json:"total"`
	}
	get := func(t *testing.T, query string, wantCode int) resp {
		t.Helper()
		w := doRequest(t, h, "GET", "/api/v1/audit-log"+query, nil, cookie)
		if w.Code != wantCode {
			t.Fatalf("GET %s: %d %s", query, w.Code, w.Body.String())
		}
		var r resp
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return r
	}

	tests := []struct {
		name     string
		query    string
		code     int
		wantSevs []string
	}{
		{"problems only", "?result=error", http.StatusOK, []string{"warn", "error"}},
		{"errors only", "?severity=error", http.StatusOK, []string{"error"}},
		{"bad result", "?result=maybe", http.StatusBadRequest, nil},
		{"bad severity", "?severity=fatal", http.StatusBadRequest, nil},
		{"bad since", "?since=yesterday", http.StatusBadRequest, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := get(t, tc.query, tc.code)
			if tc.code != http.StatusOK {
				return
			}
			if len(r.Entries) != len(tc.wantSevs) || r.Total != len(tc.wantSevs) {
				t.Fatalf("got %d entries (total %d), want %d", len(r.Entries), r.Total, len(tc.wantSevs))
			}
			for i, e := range r.Entries {
				if e.Severity != tc.wantSevs[i] {
					t.Errorf("entry %d (%s) severity %q, want %q", i, e.Action, e.Severity, tc.wantSevs[i])
				}
			}
		})
	}

	r := get(t, "?entity_type=certificate,setting&since="+time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), http.StatusOK)
	if r.Total != 2 {
		t.Fatalf("type filter: total %d, want 2", r.Total)
	}
	for _, e := range r.Entries {
		if e.EntityName != e.EntityID {
			t.Errorf("%s: entity_name %q, want %q", e.EntityType, e.EntityName, e.EntityID)
		}
	}
}

func TestHealth_CAFailingSince(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	first := time.Date(2026, 11, 29, 14, 20, 0, 0, time.UTC)
	st := tls.CAStatus{OK: false, Detail: "dial tcp: i/o timeout", CheckedAt: first}
	srv.SetCAStatus(func() tls.CAStatus { return st })

	since := func() string {
		t.Helper()
		w := doRequest(t, h, "GET", "/api/v1/health", nil)
		var body struct {
			Since map[string]string `json:"since"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body.Since["acme_ca"]
	}

	if got := since(); got != "2026-11-29T14:20:00Z" {
		t.Fatalf("first failing probe: since = %q", got)
	}
	st.CheckedAt = first.Add(5 * time.Minute) // still down: the start stays
	if got := since(); got != "2026-11-29T14:20:00Z" {
		t.Fatalf("still failing: since = %q", got)
	}
	st = tls.CAStatus{OK: true, CheckedAt: first.Add(10 * time.Minute)}
	if got := since(); got != "" {
		t.Fatalf("recovered: since = %q, want none", got)
	}
	st = tls.CAStatus{OK: false, Detail: "x", CheckedAt: first.Add(15 * time.Minute)}
	if got := since(); got != "2026-11-29T14:35:00Z" {
		t.Fatalf("new outage: since = %q", got)
	}
}

// A domain's history includes the outages of the backend it is served from,
// matched by server and port, and the total agrees with the page.
func TestAuditLog_DomainHistoryIncludesItsBackend(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv) // domain 1: srv-1 (10.0.0.5), port 8080
	if err := database.CreateDomain(&models.Domain{Subdomain: "other", ZoneID: "zone-1", ServerID: "srv-idle", Port: 9000, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}); err != nil {
		t.Fatal(err)
	}

	for _, e := range []models.AuditLogEntry{
		{EntityType: "domain", EntityID: "1", Action: "create", Source: "ui", Details: "app"},
		{EntityType: "server", EntityID: "srv-1", Action: "backend_down", Source: "agent", Details: "10.0.0.5:8080 unreachable from edge1: connection refused"},
		{EntityType: "server", EntityID: "srv-1", Action: "backend_recovered", Source: "agent", Details: "10.0.0.5:8080 reachable again from edge1 (down for 4m30s)"},
		// Same server, a port this domain does not use (and one it is a prefix of).
		{EntityType: "server", EntityID: "srv-1", Action: "backend_down", Source: "agent", Details: "10.0.0.5:9000 unreachable from edge1: connection refused"},
		{EntityType: "server", EntityID: "srv-1", Action: "backend_down", Source: "agent", Details: "10.0.0.5:80800 unreachable from edge1: connection refused"},
		// Another server on the domain's port.
		{EntityType: "server", EntityID: "srv-idle", Action: "backend_down", Source: "agent", Details: "10.0.0.6:8080 unreachable from edge1: connection refused"},
		// Other events of the server are the server's history, not the domain's.
		{EntityType: "server", EntityID: "srv-1", Action: "update", Source: "ui", Details: "app (on edge1)"},
	} {
		if err := database.InsertAuditLog(&e); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name        string
		query       string
		wantActions []string // newest first
	}{
		{"domain on srv-1:8080", "?entity_type=domain&entity_id=1", []string{"backend_recovered", "backend_down", "create"}},
		{"domain on srv-idle:9000", "?entity_type=domain&entity_id=2", nil},
		{"only its problems", "?entity_type=domain&entity_id=1&severity=error", []string{"backend_down"}},
		{"server history is unchanged", "?entity_type=server&entity_id=srv-idle", []string{"backend_down"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := doRequest(t, h, "GET", "/api/v1/audit-log"+tt.query, nil, cookie)
			var got struct {
				Entries []models.AuditLogEntry `json:"entries"`
				Total   int                    `json:"total"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			var actions []string
			for _, e := range got.Entries {
				actions = append(actions, e.Action)
			}
			if !slices.Equal(actions, tt.wantActions) {
				t.Errorf("actions = %v, want %v", actions, tt.wantActions)
			}
			if got.Total != len(tt.wantActions) {
				t.Errorf("total = %d, want %d", got.Total, len(tt.wantActions))
			}
		})
	}

	// After a failover the domain is served from another server: its history
	// follows the active one.
	if err := database.SaveDomainFailover(models.DomainFailoverState{DomainID: 1, ActiveServerID: "srv-idle"}); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, h, "GET", "/api/v1/audit-log?entity_type=domain&entity_id=1&severity=error", nil, cookie)
	var got struct {
		Entries []models.AuditLogEntry `json:"entries"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if len(got.Entries) != 1 || got.Entries[0].EntityID != "srv-idle" {
		t.Errorf("after failover to srv-idle: entries = %+v, want its 10.0.0.6:8080 outage", got.Entries)
	}
}
