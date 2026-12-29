package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestAuditSource_UIAndFilter(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)

	// A session-authenticated action that writes an audit entry.
	if w := doRequest(t, h, "POST", "/api/v1/api-key", nil, cookie); w.Code != http.StatusCreated {
		t.Fatalf("generate api key: %d %s", w.Code, w.Body.String())
	}

	type auditResp struct {
		Entries []models.AuditLogEntry `json:"entries"`
		Total   int                    `json:"total"`
	}

	// Filtered to source=ui: must contain the action, all entries source "ui".
	w := doRequest(t, h, "GET", "/api/v1/audit-log?source=ui", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("audit-log?source=ui: %d", w.Code)
	}
	var ui auditResp
	if err := json.Unmarshal(w.Body.Bytes(), &ui); err != nil {
		t.Fatal(err)
	}
	if len(ui.Entries) == 0 {
		t.Fatal("expected at least one ui-sourced audit entry")
	}
	foundKey := false
	for _, e := range ui.Entries {
		if e.Source != models.AuditSourceUI {
			t.Errorf("entry source = %q, want ui", e.Source)
		}
		if e.Action == "generate_api_key" {
			foundKey = true
		}
	}
	if !foundKey {
		t.Error("expected the generate_api_key action under source=ui")
	}

	// Filtered to source=mcp: nothing happened over MCP here.
	w = doRequest(t, h, "GET", "/api/v1/audit-log?source=mcp", nil, cookie)
	var mcp auditResp
	_ = json.Unmarshal(w.Body.Bytes(), &mcp)
	if mcp.Total != 0 || len(mcp.Entries) != 0 {
		t.Errorf("expected no mcp-sourced entries, got total=%d len=%d", mcp.Total, len(mcp.Entries))
	}
}

func TestAuditSource_AgentRegister(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)

	// Agent registration is a no-auth endpoint that records source "agent".
	body := map[string]string{"id": "a1", "fqdn": "edge1.example.com", "token": "tok"}
	if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/register", body, ""); w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}

	w := doRequest(t, h, "GET", "/api/v1/audit-log?source=agent", nil, cookie)
	var resp struct {
		Entries []models.AuditLogEntry `json:"entries"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	found := false
	for _, e := range resp.Entries {
		if e.Action == "register" && e.Source == models.AuditSourceAgent {
			found = true
		}
	}
	if !found {
		t.Error("expected an agent-sourced register entry")
	}
}

// auditedActions collects every audit action the orchestrator writes as a
// string literal: the second-to-last argument of a call to an audit helper
// (audit, auditAs, auditDNS, auditEvent, …, whose last two parameters are
// always action and details) and the Action field of an AuditLogEntry literal.
func auditedActions(t *testing.T, root string) map[string]string {
	t.Helper()
	found := map[string]string{}
	lit := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(b.Value)
		return s, err == nil && s != ""
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				var name string
				switch fn := n.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				if strings.HasPrefix(strings.ToLower(name), "audit") && len(n.Args) >= 2 {
					if s, ok := lit(n.Args[len(n.Args)-2]); ok {
						found[s] = fset.Position(n.Pos()).String()
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := n.Key.(*ast.Ident); ok && k.Name == "Action" {
					if s, ok := lit(n.Value); ok {
						found[s] = fset.Position(n.Pos()).String()
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Every action that can show up in the activity log, and every action a
// webhook delivers by default, has a label in both dashboard languages, so
// no row falls back to the raw key ("Dns update failed").
func TestAuditActionsHaveDashboardLabels(t *testing.T) {
	actions := auditedActions(t, "..")
	if len(actions) < 40 {
		t.Fatalf("found only %d audited actions; the scan no longer matches how actions are written", len(actions))
	}
	for _, a := range notifier.DefaultEvents {
		if _, ok := actions[a]; !ok {
			actions[a] = "notifier.DefaultEvents"
		}
	}
	// Written as "upgrade_" + state.
	for _, st := range []models.AgentUpgradeState{models.UpgradeRequested, models.UpgradeDownloading, models.UpgradeInstalled,
		models.UpgradeRestarting, models.UpgradeDone, models.UpgradeFailed, models.UpgradeRolledBack} {
		actions["upgrade_"+string(st)] = "agent_upgrade.go"
	}
	// Written through discoverysvc's transition list.
	actions["discovery_found"] = "discoverysvc"
	actions["discovery_missing"] = "discoverysvc"
	// Notification test deliveries are not audit rows the dashboard lists.
	delete(actions, "test")

	for _, lang := range []string{"en", "de"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", "locales", lang+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var loc struct {
			Overview struct {
				Event map[string]any `json:"event"`
			} `json:"overview"`
		}
		if err := json.Unmarshal(raw, &loc); err != nil {
			t.Fatal(err)
		}
		// i18next reads a dot in a key as nesting: "admin_op.ack" is event.admin_op.ack.
		label := func(action string) string {
			var cur any = loc.Overview.Event
			for _, part := range strings.Split(action, ".") {
				m, ok := cur.(map[string]any)
				if !ok {
					return ""
				}
				cur = m[part]
			}
			s, _ := cur.(string)
			return strings.TrimSpace(s)
		}
		var missing []string
		for a, where := range actions {
			if label(a) == "" {
				missing = append(missing, a+" ("+where+")")
			}
		}
		slices.Sort(missing)
		if len(missing) > 0 {
			t.Errorf("%s.json: overview.event has no label for %d audited action(s):\n  %s", lang, len(missing), strings.Join(missing, "\n  "))
		}
	}
}

func TestSettingChangeDetails(t *testing.T) {
	cases := []struct {
		key, before, after, want string
	}{
		{"reconciler_interval", "60", "120", "60 → 120"},
		{"acme_email", "", "ops@example.com", "– → ops@example.com"},
		{"acme_email", "ops@example.com", "", "ops@example.com → –"},
		{"webhook_secret", "", "s3cret", "set"},
		{"webhook_secret", "old", "new", "replaced"},
		{"webhook_secret", "old", "", "cleared"},
		{"webhook_url", "", "https://discord.com/api/webhooks/1/tok", "– → discord.com"},
		{"webhook_url", "https://discord.com/api/webhooks/1/a", "https://discord.com/api/webhooks/1/b", "replaced"},
	}
	for _, c := range cases {
		if got := settingChange(c.key, c.before, c.after); got != c.want {
			t.Errorf("settingChange(%s, %q, %q) = %q, want %q", c.key, c.before, c.after, got, c.want)
		}
		if strings.Contains(settingChange(c.key, c.before, c.after), "tok") || strings.Contains(settingChange(c.key, c.before, c.after), "s3cret") {
			t.Errorf("settingChange(%s) leaks a secret", c.key)
		}
	}
}

// The activity log says what changed: settings old → new, the renamed or
// re-keyed provider, the name of a deleted zone. Read-only events (an opened
// log tail) can be left out of the feed.
func TestAuditDetailsSayWhatChanged(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(database.CreateProvider(&models.Provider{ID: "prov-a", Type: "cloudflare", Name: "cf", Config: `{"api_token":"t"}`}))
	must(database.CreateZone(&models.Zone{ID: "zone-a", ProviderID: "prov-a", Name: "gone.test"}))
	must(database.SetSetting("reconciler_interval", "60"))

	steps := []struct {
		method, path string
		body         any
	}{
		{http.MethodPut, "/api/v1/settings/reconciler_interval", map[string]string{"value": "120"}},
		{http.MethodPut, "/api/v1/settings/reconciler_interval", map[string]string{"value": "120"}}, // unchanged: no entry
		{http.MethodPut, "/api/v1/providers/prov-a", map[string]string{"name": "cf2"}},
		{http.MethodPut, "/api/v1/providers/prov-a", map[string]string{"name": "cf2"}}, // unchanged: no entry
		{http.MethodDelete, "/api/v1/zones/zone-a", nil},
	}
	for _, s := range steps {
		if w := doRequest(t, h, s.method, s.path, s.body, cookie); w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", s.method, s.path, w.Code, w.Body.String())
		}
	}
	must(database.InsertAuditLog(&models.AuditLogEntry{EntityType: "agent", EntityID: "a1", Action: "log_tail_start", Actor: "admin", Source: "ui"}))

	type entry struct{ typ, id, action, details string }
	var got []entry
	w := doRequest(t, h, http.MethodGet, "/api/v1/audit-log?access=exclude&entity_type=setting,provider,zone,agent", nil, cookie)
	var resp struct {
		Entries []models.AuditLogEntry `json:"entries"`
	}
	must(json.Unmarshal(w.Body.Bytes(), &resp))
	for _, e := range resp.Entries {
		got = append(got, entry{e.EntityType, e.EntityID, e.Action, e.Details})
		if e.EntityType == "zone" && e.EntityName != "gone.test" {
			t.Errorf("deleted zone resolves to %q, want gone.test", e.EntityName)
		}
	}
	want := []entry{
		{"zone", "zone-a", "delete", "gone.test"},
		{"provider", "prov-a", "update", "name cf → cf2"},
		{"setting", "reconciler_interval", "update", "60 → 120"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit entries = %+v\nwant %+v", got, want)
	}

	w = doRequest(t, h, http.MethodGet, "/api/v1/audit-log?access=only", nil, cookie)
	resp.Entries = nil
	must(json.Unmarshal(w.Body.Bytes(), &resp))
	if len(resp.Entries) != 1 || resp.Entries[0].Action != "log_tail_start" {
		t.Errorf("access=only = %+v, want the log tail entry", resp.Entries)
	}
	if w := doRequest(t, h, http.MethodGet, "/api/v1/audit-log?access=maybe", nil, cookie); w.Code != http.StatusBadRequest {
		t.Errorf("access=maybe: %d, want 400", w.Code)
	}
}
