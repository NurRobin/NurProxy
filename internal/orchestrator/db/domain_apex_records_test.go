package db

import (
	"errors"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// apexDomain seeds a provider, zone, agent, server and an apex domain.
func apexDomain(t *testing.T, d *DB) *models.Domain {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(d.CreateProvider(&models.Provider{ID: "prov-1", Type: "fakedns", Name: "Fake", Config: `{}`}))
	must(d.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "apex.test", Name: "apex.test"}))
	must(d.CreateAgent(&models.Agent{ID: "agent-1", Name: "A", FQDN: "agent.apex.test", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}))
	must(d.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "B", Address: "10.0.0.1"}))
	dom := &models.Domain{Subdomain: "@", ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	must(d.CreateDomain(dom))
	return dom
}

// Migration 55 is the last one and creates the apex record table.
func TestMigrationApexRecordsTable(t *testing.T) {
	d := testDB(t)
	if got := schemaVersion(t, d); got != len(migrations) || got < 55 {
		t.Fatalf("schema_version = %d, want %d (at least 55)", got, len(migrations))
	}
	var n int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'domain_apex_records'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("domain_apex_records table: n=%d err=%v", n, err)
	}
}

// Records are stored per family, only while the domain keeps its name, and
// go with the domain row.
func TestDomainApexRecords(t *testing.T) {
	d := testDB(t)
	dom := apexDomain(t, d)
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "A", "rec-a", true, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "A", "rec-a2", true, "", ""); err != nil {
		t.Fatal(err)
	}
	if owned, err := d.AdoptDomainApexRecord(dom.ID, "@", "zone-1", "AAAA", "rec-6", false, "", ""); err != nil || owned {
		t.Fatalf("adopt = %v, %v", owned, err)
	}
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "www", "zone-1", "A", "rec-x", true, "", ""); !errors.Is(err, ErrDomainRenamed) {
		t.Fatalf("store under another name = %v, want ErrDomainRenamed", err)
	}
	recs, err := d.ListDomainApexRecords(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []models.DomainApexRecord{{Type: "A", RecordID: "rec-a2", Managed: true}, {Type: "AAAA", RecordID: "rec-6"}}
	if len(recs) != 2 || recs[0] != want[0] || recs[1] != want[1] {
		t.Fatalf("records = %+v, want %+v", recs, want)
	}
	doms := []models.Domain{*dom}
	if err := d.FillDomainApexRecords(doms); err != nil || len(doms[0].ApexRecords) != 2 {
		t.Fatalf("FillDomainApexRecords = %+v, %v", doms[0].ApexRecords, err)
	}
	if err := d.DeleteDomain(dom.ID); err != nil {
		t.Fatal(err)
	}
	if all, err := d.AllDomainApexRecords(); err != nil || len(all) != 0 {
		t.Fatalf("records after domain delete = %+v, %v", all, err)
	}
}

// A domain that leaves the apex queues its records with their ownership, and
// one that comes back takes an owned record back out of the queue.
func TestApexRecordsReleasedOnRename(t *testing.T) {
	d := testDB(t)
	dom := apexDomain(t, d)
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "A", "rec-a", true, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "AAAA", "rec-6", false, "", ""); err != nil {
		t.Fatal(err)
	}
	cur, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.Subdomain = "www"
	if err := d.UpdateDomain(cur); err != nil {
		t.Fatal(err)
	}
	if recs, _ := d.ListDomainApexRecords(dom.ID); len(recs) != 0 {
		t.Fatalf("records after rename = %+v", recs)
	}
	queued, err := d.ListDomainDNSCleanups()
	if err != nil || len(queued) != 2 {
		t.Fatalf("queue = %+v, %v", queued, err)
	}
	owned := map[string]bool{}
	for _, q := range queued {
		if q.FQDN != "apex.test" || q.ProviderID != "prov-1" || q.ZoneExternalID != "apex.test" {
			t.Fatalf("queued row = %+v", q)
		}
		owned[q.RecordID] = q.Owned
	}
	if !owned["rec-a"] || owned["rec-6"] {
		t.Fatalf("queued ownership = %v", owned)
	}

	cur.Subdomain = "@"
	if err := d.UpdateDomain(cur); err != nil {
		t.Fatal(err)
	}
	got, err := d.AdoptDomainApexRecord(dom.ID, "@", "zone-1", "A", "rec-a", false, "", "")
	if err != nil || !got {
		t.Fatalf("taking back the owned record = %v, %v; want it owned", got, err)
	}
	if left, _ := d.ListDomainDNSCleanups(); len(left) != 1 || left[0].RecordID != "rec-6" {
		t.Fatalf("queue after taking back = %+v", left)
	}
}

// The agent a record holds the address of is stored with it; ApexRecordInZone finds a held record only in its provider zone.
func TestDomainApexRecordAgentAndZone(t *testing.T) {
	d := testDB(t)
	dom := apexDomain(t, d)
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "A", "rec-a", true, "agent-1", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-1", "A", "rec-a", true, "agent-2", "192.0.2.2"); err != nil {
		t.Fatal(err)
	}
	recs, err := d.ListDomainApexRecords(dom.ID)
	if err != nil || len(recs) != 1 || recs[0].AgentID != "agent-2" || recs[0].Content != "192.0.2.2" || recs[0].RecordID != "rec-a" {
		t.Fatalf("records = %+v, %v; want rec-a holding 192.0.2.2 of agent-2", recs, err)
	}
	for _, tc := range []struct {
		zoneID, ext string
		want        bool
	}{
		{"zone-1", "", true},
		{"", "apex.test", true},
		{"", "", true},
		{"zone-2", "other.test", false},
	} {
		got, err := d.ApexRecordInZone("rec-a", tc.zoneID, tc.ext)
		if err != nil || got != tc.want {
			t.Errorf("ApexRecordInZone(rec-a, %q, %q) = %t, %v; want %t", tc.zoneID, tc.ext, got, err, tc.want)
		}
	}
	if got, err := d.ApexRecordInZone("rec-other", "zone-1", ""); err != nil || got {
		t.Fatalf("unknown record held = %t, %v", got, err)
	}
	// An apex domain on a provider without CNAME flattening owns its apex name.
	if id, found, err := d.ApexAddressDomainAt("APEX.test"); err != nil || !found || id != dom.ID {
		t.Fatalf("ApexAddressDomainAt = %d, %t, %v; want domain %d", id, found, err, dom.ID)
	}
	if _, found, err := d.ApexAddressDomainAt("www.apex.test"); err != nil || found {
		t.Fatalf("ApexAddressDomainAt(www) = %t, %v; want none", found, err)
	}
}
