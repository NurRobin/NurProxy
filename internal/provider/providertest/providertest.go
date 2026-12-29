// Package providertest is the contract every DNS provider has to meet. A
// provider's tests call Run against the provider wired to a fake of its API;
// the same table of cases then runs for every provider.
package providertest

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
)

// Options describes the zone the suite writes into and what the provider is
// expected to refuse.
type Options struct {
	// Config is the provider config with the zone already merged in, as the
	// reconciler passes it.
	Config json.RawMessage
	// Zone is the zone name, e.g. "example.test". Records are written below it.
	Zone string
	// CNAMEConflict says the provider refuses a CNAME on a name that already
	// has another record (real DNS servers and Cloudflare do; the dry-run
	// store does not check).
	CNAMEConflict bool
	// NoApexCheck skips the apex cases for wrappers that keep another
	// provider's metadata but not its zone names (the dry-run store). The
	// orchestrator refuses such domains before any record is written.
	NoApexCheck bool
}

// Run checks provider p against the contract.
func Run(t *testing.T, p provider.Provider, opt Options) {
	t.Helper()
	ctx := context.Background()
	name := func(label string) string { return label + "." + opt.Zone }

	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{"metadata describes the config", func(t *testing.T) { checkMetadata(t, p) }},
		{"create, find by name, update, delete", func(t *testing.T) {
			fqdn := name("app")
			id, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "A", Name: fqdn, Content: "192.0.2.10"})
			if err != nil {
				t.Fatalf("CreateRecord: %v", err)
			}
			if id == "" {
				t.Fatal("CreateRecord returned an empty ID")
			}
			got := mustFind(t, p, opt.Config, fqdn, "A", "192.0.2.10")
			if got.ID != id {
				t.Errorf("ListRecords ID = %q, CreateRecord gave %q", got.ID, id)
			}
			rec, err := p.GetRecord(ctx, opt.Config, id)
			if err != nil {
				t.Fatalf("GetRecord: %v", err)
			}
			if rec.Content != "192.0.2.10" || !strings.EqualFold(rec.Type, "A") {
				t.Errorf("GetRecord = %+v", rec)
			}
			if err := p.UpdateRecord(ctx, opt.Config, id, provider.Record{Type: "A", Name: fqdn, Content: "192.0.2.11"}); err != nil {
				t.Fatalf("UpdateRecord: %v", err)
			}
			// Record-set providers give the new value a new ID, so look it up
			// by name rather than by the old ID.
			updated := mustFind(t, p, opt.Config, fqdn, "A", "192.0.2.11")
			if n := count(t, p, opt.Config, fqdn, "A"); n != 1 {
				t.Errorf("after UpdateRecord %d A records exist, want 1", n)
			}
			if rp, ok := p.(provider.RecordPatcher); ok {
				content := "192.0.2.12"
				if err := rp.PatchRecord(ctx, opt.Config, updated.ID, provider.RecordPatch{Content: &content}); err != nil {
					t.Fatalf("PatchRecord: %v", err)
				}
				updated = mustFind(t, p, opt.Config, fqdn, "A", content)
			}
			if err := p.DeleteRecord(ctx, opt.Config, updated.ID); err != nil {
				t.Fatalf("DeleteRecord: %v", err)
			}
			if n := count(t, p, opt.Config, fqdn, ""); n != 0 {
				t.Errorf("after DeleteRecord %d records remain", n)
			}
			// Deleting what is already gone is idempotent teardown: nil or
			// ErrRecordNotFound, never another error.
			if err := p.DeleteRecord(ctx, opt.Config, updated.ID); err != nil && !errors.Is(err, provider.ErrRecordNotFound) {
				t.Errorf("second DeleteRecord = %v, want nil or ErrRecordNotFound", err)
			}
		}},
		{"two TXT values on one name stay independent", func(t *testing.T) {
			fqdn := name("_acme-challenge")
			a, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "TXT", Name: fqdn, Content: "token-wildcard", TTL: 120})
			if err != nil {
				t.Fatalf("CreateRecord first TXT: %v", err)
			}
			b, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "TXT", Name: fqdn, Content: "token-apex", TTL: 120})
			if err != nil {
				t.Fatalf("CreateRecord second TXT: %v", err)
			}
			if a == b {
				t.Fatalf("both TXT values got the ID %q", a)
			}
			if n := count(t, p, opt.Config, fqdn, "TXT"); n != 2 {
				t.Fatalf("ListRecords found %d TXT values, want 2", n)
			}
			if err := p.DeleteRecord(ctx, opt.Config, a); err != nil {
				t.Fatalf("DeleteRecord first TXT: %v", err)
			}
			mustFind(t, p, opt.Config, fqdn, "TXT", "token-apex")
			if n := count(t, p, opt.Config, fqdn, "TXT"); n != 1 {
				t.Fatalf("after deleting one TXT value %d remain, want 1", n)
			}
			if err := p.DeleteRecord(ctx, opt.Config, b); err != nil {
				t.Fatalf("DeleteRecord second TXT: %v", err)
			}
		}},
		{"CNAME next to another record is refused", func(t *testing.T) {
			if !opt.CNAMEConflict {
				t.Skip("provider does not check CNAME conflicts")
			}
			fqdn := name("busy")
			id, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "A", Name: fqdn, Content: "192.0.2.20"})
			if err != nil {
				t.Fatalf("CreateRecord A: %v", err)
			}
			t.Cleanup(func() { _ = p.DeleteRecord(ctx, opt.Config, id) })
			if _, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "CNAME", Name: fqdn, Content: "edge." + opt.Zone}); err == nil {
				t.Fatal("CreateRecord CNAME next to an A record succeeded")
			}
		}},
		{"A and AAAA at the apex without flattening", func(t *testing.T) {
			// An apex domain on such a provider gets a copy of its agent's
			// addresses instead of a CNAME (REQ-778), next to the SOA and NS.
			if p.Info().ApexCNAME || opt.NoApexCheck {
				t.Skip("provider flattens CNAMEs at the apex, or the check is off")
			}
			a, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "A", Name: opt.Zone, Content: "192.0.2.30", TTL: 300})
			if err != nil {
				t.Fatalf("CreateRecord A at the apex: %v", err)
			}
			aaaa, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "AAAA", Name: opt.Zone, Content: "2001:db8::30", TTL: 300})
			if err != nil {
				t.Fatalf("CreateRecord AAAA at the apex: %v", err)
			}
			if got := mustFind(t, p, opt.Config, opt.Zone, "A", "192.0.2.30"); got.ID != a {
				t.Errorf("ListRecords A ID = %q, CreateRecord gave %q", got.ID, a)
			}
			mustFind(t, p, opt.Config, opt.Zone, "AAAA", "2001:db8::30")
			if err := p.UpdateRecord(ctx, opt.Config, a, provider.Record{Type: "A", Name: opt.Zone, Content: "192.0.2.31", TTL: 300}); err != nil {
				t.Fatalf("UpdateRecord A at the apex: %v", err)
			}
			moved := mustFind(t, p, opt.Config, opt.Zone, "A", "192.0.2.31")
			if n := count(t, p, opt.Config, opt.Zone, "A"); n != 1 {
				t.Errorf("after UpdateRecord %d A records at the apex, want 1", n)
			}
			for _, id := range []string{moved.ID, aaaa} {
				if err := p.DeleteRecord(ctx, opt.Config, id); err != nil {
					t.Fatalf("DeleteRecord %s: %v", id, err)
				}
			}
			for _, typ := range []string{"A", "AAAA"} {
				if n := count(t, p, opt.Config, opt.Zone, typ); n != 0 {
					t.Errorf("after DeleteRecord %d %s records remain at the apex", n, typ)
				}
			}
		}},
		{"CNAME at the apex is refused without flattening", func(t *testing.T) {
			if p.Info().ApexCNAME || opt.NoApexCheck {
				t.Skip("provider flattens CNAMEs at the apex, or the check is off")
			}
			if _, err := p.CreateRecord(ctx, opt.Config, provider.Record{Type: "CNAME", Name: opt.Zone, Content: "edge.example.net"}); err == nil {
				t.Fatal("CreateRecord CNAME at the zone apex succeeded")
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, c.run)
	}
}

func checkMetadata(t *testing.T, p provider.Provider) {
	info := p.Info()
	if info.ID == "" || info.Name == "" {
		t.Fatalf("Info has no ID or name: %+v", info)
	}
	if !info.SupportsTXT() {
		t.Error("provider cannot write TXT records, DNS-01 would not work")
	}
	if len(info.Permissions) == 0 {
		t.Error("Info lists no permissions for the dashboard to show")
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(p.ConfigSchema(), &schema); err != nil {
		t.Fatalf("ConfigSchema is not valid JSON: %v", err)
	}
	if len(info.ConfigFields) == 0 {
		t.Fatal("Info declares no config fields")
	}
	seen := map[string]bool{}
	for _, f := range info.ConfigFields {
		if f.Key == "" || f.Label == "" {
			t.Errorf("config field without key or label: %+v", f)
		}
		if f.Key == "zone_id" {
			t.Error("zone_id is set by NurProxy and must not be a form field")
		}
		if seen[f.Key] {
			t.Errorf("config field %q declared twice", f.Key)
		}
		seen[f.Key] = true
		if _, ok := schema.Properties[f.Key]; !ok {
			t.Errorf("config field %q is missing from ConfigSchema", f.Key)
		}
		if f.Required && !contains(schema.Required, f.Key) {
			t.Errorf("config field %q is required but not in ConfigSchema.required", f.Key)
		}
	}
	for _, r := range schema.Required {
		if !seen[r] {
			t.Errorf("ConfigSchema requires %q, which is not a config field", r)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func list(t *testing.T, p provider.Provider, cfg json.RawMessage, fqdn, typ string) []provider.Record {
	t.Helper()
	recs, err := p.ListRecords(context.Background(), cfg, fqdn, typ)
	if err != nil {
		t.Fatalf("ListRecords(%s, %s): %v", fqdn, typ, err)
	}
	return recs
}

func count(t *testing.T, p provider.Provider, cfg json.RawMessage, fqdn, typ string) int {
	t.Helper()
	return len(list(t, p, cfg, fqdn, typ))
}

func mustFind(t *testing.T, p provider.Provider, cfg json.RawMessage, fqdn, typ, content string) provider.Record {
	t.Helper()
	for _, r := range list(t, p, cfg, fqdn, typ) {
		if r.Content == content {
			if r.ID == "" {
				t.Fatalf("ListRecords returned %s %s without an ID", typ, fqdn)
			}
			return r
		}
	}
	t.Fatalf("ListRecords(%s, %s) has no record with content %q", fqdn, typ, content)
	return provider.Record{}
}
