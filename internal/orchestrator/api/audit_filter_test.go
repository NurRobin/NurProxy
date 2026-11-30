package api

import (
	"encoding/json"
	"net/http"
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
