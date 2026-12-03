package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestDomainErrorPageAPI(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	domID, _ := seedDomainTopology(t, srv, cookie)
	path := fmt.Sprintf("/api/v1/domains/%d/error-page", domID)

	get := func() domainErrorPageResponse {
		t.Helper()
		w := doRequest(t, handler, http.MethodGet, path, nil, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("GET: %d %s", w.Code, w.Body.String())
		}
		var got domainErrorPageResponse
		if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := get()
	if got.Set || got.HTML != "" || got.MaxBytes != proxymodel.MaxErrorPageBytes {
		t.Fatalf("initial = %+v", got)
	}
	// The seeded nginx agent has not announced the capability.
	if len(got.UnsupportedAgents) != 1 || got.UnsupportedAgents[0] != "Agent" {
		t.Fatalf("unsupported agents = %v", got.UnsupportedAgents)
	}

	const page = "<p>marker-in-the-domain-page {env.HOME}</p>"
	w := doRequest(t, handler, http.MethodPut, path, map[string]any{"html": page}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body.String())
	}
	got = get()
	if !got.Set || got.HTML != page || got.Size != len(page) || got.Digest != proxymodel.ErrorPageDigest(page) {
		t.Fatalf("after PUT = %+v", got)
	}

	// Domain GET and list show size and digest, never the HTML.
	for _, p := range []string{fmt.Sprintf("/api/v1/domains/%d", domID), "/api/v1/domains"} {
		w = doRequest(t, handler, http.MethodGet, p, nil, cookie)
		body := w.Body.String()
		if strings.Contains(body, "marker-in-the-domain-page") {
			t.Fatalf("%s carries the page HTML", p)
		}
		if !strings.Contains(body, got.Digest) {
			t.Fatalf("%s lacks the page digest: %s", p, body)
		}
	}

	// The audit names size and digest, never the HTML.
	entries, _, err := database.QueryAuditLog(db.AuditFilter{Limit: 10, EntityID: fmt.Sprint(domID)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.Contains(e.Details, "marker-in-the-domain-page") {
			t.Fatalf("audit carries the HTML: %q", e.Details)
		}
		if e.Action == "error_page_set" && strings.Contains(e.Details, got.Digest[:12]) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no error_page_set audit with the digest: %+v", entries)
	}

	for name, body := range map[string]any{
		"too large":   map[string]any{"html": strings.Repeat("a", proxymodel.MaxErrorPageBytes+1)},
		"empty":       map[string]any{"html": "  "},
		"no html key": map[string]any{},
		"not string":  map[string]any{"html": 7},
	} {
		w = doRequest(t, handler, http.MethodPut, path, body, cookie)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if got := get(); got.HTML != page {
		t.Fatalf("a refused PUT changed the page: %+v", got)
	}

	// null removes the page.
	w = doRequest(t, handler, http.MethodPut, path, map[string]any{"html": nil}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT null: %d %s", w.Code, w.Body.String())
	}
	if got := get(); got.Set {
		t.Fatalf("null left the page: %+v", got)
	}

	// DELETE removes it too, and deleting the domain drops the row.
	if w = doRequest(t, handler, http.MethodPut, path, map[string]any{"html": page}, cookie); w.Code != http.StatusOK {
		t.Fatalf("PUT again: %d", w.Code)
	}
	if w = doRequest(t, handler, http.MethodDelete, path, nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("DELETE: %d", w.Code)
	}
	if _, _, err := database.DomainErrorPage(domID); err != db.ErrNoDomainErrorPage {
		t.Fatalf("DELETE left the page: %v", err)
	}
	if _, err := database.SetDomainErrorPage(domID, page); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteDomain(domID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.DomainErrorPage(domID); err != db.ErrNoDomainErrorPage {
		t.Fatalf("deleting the domain left its page: %v", err)
	}
}

// TestDomainErrorPageAgentBudget: one agent holds at most
// proxymodel.MaxErrorPagesBytes of distinct pages; a page that would cross
// it is refused, a page another domain already uses costs nothing.
func TestDomainErrorPageAgentBudget(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	firstID, _ := seedDomainTopology(t, srv, cookie)

	big := func(i int) string {
		return fmt.Sprintf("<p>%02d</p>", i) + strings.Repeat("x", proxymodel.MaxErrorPageBytes-9)
	}
	ids := []int64{firstID}
	for i := 1; i < 18; i++ {
		dom := &models.Domain{Subdomain: fmt.Sprintf("d%02d", i), ZoneID: "zone-1", ServerID: "srv-1", Port: 9000 + i, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
		if err := database.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, dom.ID)
	}
	put := func(id int64, html string) int {
		t.Helper()
		return doRequest(t, handler, http.MethodPut, fmt.Sprintf("/api/v1/domains/%d/error-page", id), map[string]any{"html": html}, cookie).Code
	}
	for i := range 16 {
		if code := put(ids[i], big(i)); code != http.StatusOK {
			t.Fatalf("page %d: %d, want 200", i, code)
		}
	}
	if code := put(ids[16], big(16)); code != http.StatusConflict {
		t.Fatalf("17th distinct page: %d, want 409", code)
	}
	// Sharing a page already on the agent fits.
	if code := put(ids[16], big(3)); code != http.StatusOK {
		t.Fatalf("shared page: %d, want 200", code)
	}
	// Replacing a domain's own page frees its old size.
	if code := put(ids[0], big(17)); code != http.StatusOK {
		t.Fatalf("replacing a page: %d, want 200", code)
	}
}
