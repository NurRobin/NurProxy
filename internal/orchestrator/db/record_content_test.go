package db

import (
	"errors"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider/rrset"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func setID(recordType, name, content string) string {
	return rrset.ID{Type: recordType, Name: name, Content: content}.String()
}

func TestCanonicalRecordContent(t *testing.T) {
	for in, want := range map[string]string{
		"":                         "",
		" 192.0.2.1 ":              "192.0.2.1",
		"2001:DB8:0:0:0:0:0:1":     "2001:db8::1",
		"Edge.Example.COM.":        "edge.example.com",
		"edge.example.com":         "edge.example.com",
		"tunnel-id.cfargo.example": "tunnel-id.cfargo.example",
	} {
		if got := CanonicalRecordContent(in); got != want {
			t.Errorf("CanonicalRecordContent(%q) = %q, want %q", in, got, want)
		}
	}
}

// Every way an anchor leaves the agent row takes its content along, and a
// tunnel edge that goes back gets it back.
func TestAnchorContentTravels(t *testing.T) {
	const ip4, ip6 = "192.0.2.1", "2001:db8::1"
	for _, tc := range []struct {
		name    string
		release func(d *DB, a *models.Agent) error
	}{
		{"rename", func(d *DB, a *models.Agent) error { a.FQDN = "agent2.example.com"; return d.UpdateAgent(a) }},
		{"delete", func(d *DB, a *models.Agent) error { return d.DeleteAgent(a.ID) }},
		{"tunnel", func(d *DB, a *models.Agent) error {
			for typ, id := range map[string]string{"A": a.DNSRecordID, "AAAA": a.DNSRecordID6} {
				if ok, err := d.ReleaseAgentAnchorRecord(a.ID, a.FQDN, typ, id, AnchorReleaseTunnel); err != nil || !ok {
					return errors.Join(err, errors.New("not released"))
				}
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			z := createTestZone(t, d, createTestProvider(t, d).ID)
			a := createTestAgent(t, d)
			for typ, ip := range map[string]string{"A": ip4, "AAAA": ip6} {
				if _, err := d.SetAgentAnchorRecord(a.ID, a.FQDN, typ, "rec-"+typ, z.ID, true, ip); err != nil {
					t.Fatal(err)
				}
			}
			a, err := d.GetAgent(a.ID)
			if err != nil || a.DNSRecordContent != ip4 || a.DNSRecordContent6 != ip6 {
				t.Fatalf("stored content = %q, %q (%v)", a.DNSRecordContent, a.DNSRecordContent6, err)
			}
			if err := tc.release(d, a); err != nil {
				t.Fatal(err)
			}
			rows, err := d.ListAgentAnchorCleanups()
			if err != nil || len(rows) != 2 {
				t.Fatalf("queue = %+v (%v)", rows, err)
			}
			for _, c := range rows {
				if want := map[string]string{"A": ip4, "AAAA": ip6}[c.RecordType]; c.Content != want || !c.Owned {
					t.Errorf("queued %+v, want content %s, owned", c, want)
				}
			}
			if tc.name == "delete" {
				return
			}
			got, err := d.GetAgent(a.ID)
			if err != nil || got.DNSRecordContent != "" || got.DNSRecordContent6 != "" {
				t.Fatalf("content left on the agent: %q, %q (%v)", got.DNSRecordContent, got.DNSRecordContent6, err)
			}
			if tc.name == "tunnel" {
				if n, err := d.RestoreTunnelAnchors(a.ID); err != nil || n != 2 {
					t.Fatalf("restored %d (%v)", n, err)
				}
				if got, err = d.GetAgent(a.ID); err != nil || got.DNSRecordContent != ip4 || got.DNSRecordContent6 != ip6 {
					t.Fatalf("restored content = %q, %q (%v)", got.DNSRecordContent, got.DNSRecordContent6, err)
				}
			}
		})
	}
}

// An update that lands after the agent was renamed reaches the row the rename
// queued, so the record is still found by what it holds.
func TestUpdateAgentAnchorRecordAfterRename(t *testing.T) {
	for _, owned := range []bool{true, false} {
		d := testDB(t)
		z := createTestZone(t, d, createTestProvider(t, d).ID)
		a := createTestAgent(t, d)
		name := a.FQDN
		id := setID("A", name, "192.0.2.1")
		if _, err := d.SetAgentAnchorRecord(a.ID, name, "A", id, z.ID, owned, "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		a.FQDN = "agent2.example.com"
		if err := d.UpdateAgent(a); err != nil {
			t.Fatal(err)
		}
		err := d.UpdateAgentAnchorRecord(a.ID, name, id, AnchorRecord{RecordType: "A", RecordID: id, Owned: owned, ZoneID: z.ID, Content: "192.0.2.2"})
		if !errors.Is(err, ErrAnchorStale) {
			t.Fatalf("err = %v, want ErrAnchorStale", err)
		}
		rows, err := d.ListAgentAnchorCleanups()
		if err != nil || len(rows) != 1 || rows[0].Owned != owned || rows[0].Reason != "rename" {
			t.Fatalf("queue = %+v (%v), want the renamed row, owned %v", rows, err, owned)
		}
		if owned && rows[0].Content != "192.0.2.2" {
			t.Fatalf("queued content = %q, want the updated one", rows[0].Content)
		}
	}
}

// A renamed domain queues the content stored with its CNAME, not the name its
// agent has by now.
func TestRenamedDomainQueuesStoredContent(t *testing.T) {
	const app = "app.example.com"
	for _, tc := range []struct{ name, id, content, want string }{
		{"stored", setID("CNAME", app, "old-edge.example.com"), "old-edge.example.com", "old-edge.example.com"},
		{"record set, unknown", setID("CNAME", app, "old-edge.example.com"), "", ""},
		{"stable id, unknown", "rec-1", "", "agent1.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			z := createTestZone(t, d, createTestProvider(t, d).ID)
			a := createTestAgent(t, d)
			srv := &models.Server{ID: "srv-1", AgentID: a.ID, Name: "s", Address: "127.0.0.1"}
			if err := d.CreateServer(srv); err != nil {
				t.Fatal(err)
			}
			dom := &models.Domain{Subdomain: "app", ZoneID: z.ID, ServerID: srv.ID, Port: 80, SSLMode: models.SSLModeAuto,
				Status: models.DomainStatusPending, DNSRecordID: tc.id, DNSManaged: true, DNSRecordContent: tc.content}
			if err := d.CreateDomain(dom); err != nil {
				t.Fatal(err)
			}
			dom.Subdomain = "web"
			if err := d.UpdateDomain(dom); err != nil {
				t.Fatal(err)
			}
			if dom.DNSRecordContent != "" {
				t.Fatalf("content left on the domain: %q", dom.DNSRecordContent)
			}
			rows, err := d.ListDomainDNSCleanups()
			if err != nil || len(rows) != 1 || rows[0].Content != tc.want || !rows[0].Owned {
				t.Fatalf("queue = %+v (%v), want content %q", rows, err, tc.want)
			}
		})
	}
}

// Adopting a record set value disowns a queued row that claims the same value
// under a stale id, and does not take a row back whose id only matches because
// it went stale.
func TestAdoptedRecordSetValueDisownsQueuedClaim(t *testing.T) {
	const ours, theirs = "192.0.2.2", "192.0.2.1"
	for _, tc := range []struct {
		name, content string
		wantOwned     bool
	}{
		{"the claimed value", ours, false},
		{"the value of the stale id", theirs, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			z := createTestZone(t, d, createTestProvider(t, d).ID)
			a := createTestAgent(t, d)
			name := a.FQDN
			if _, err := d.SetAgentAnchorRecord(a.ID, name, "A", setID("A", name, theirs), z.ID, true, ours); err != nil {
				t.Fatal(err)
			}
			a.FQDN = "agent2.example.com"
			if err := d.UpdateAgent(a); err != nil {
				t.Fatal(err)
			}
			a.FQDN = name
			if err := d.UpdateAgent(a); err != nil {
				t.Fatal(err)
			}
			owned, err := d.SetAgentAnchorRecord(a.ID, name, "A", setID("A", name, tc.content), z.ID, false, tc.content)
			if err != nil || owned {
				t.Fatalf("stored owned = %v (%v), want adopted", owned, err)
			}
			rows, err := d.ListAgentAnchorCleanups()
			if err != nil || len(rows) != 1 || rows[0].Owned != tc.wantOwned {
				t.Fatalf("queue = %+v (%v), want owned %v", rows, err, tc.wantOwned)
			}
		})
	}
}

// RecordHolder names every kind of holder, by id and by content, only within
// the provider zone.
func TestRecordHolder(t *testing.T) {
	const name, ip = "agent1.example.com", "192.0.2.2"
	d := testDB(t)
	z := createTestZone(t, d, createTestProvider(t, d).ID)
	a := createTestAgent(t, d)
	id, stale := setID("A", name, ip), setID("A", name, "192.0.2.1")
	check := func(what string, zoneID string, held bool) {
		t.Helper()
		who, err := d.RecordHolder(id, name, ip, zoneID, "")
		if err != nil || (who != "") != held {
			t.Fatalf("%s: holder = %q (%v), want held %v", what, who, err, held)
		}
	}
	check("nobody", z.ID, false)
	if _, err := d.SetAgentAnchorRecord(a.ID, name, "A", stale, z.ID, true, ip); err != nil {
		t.Fatal(err)
	}
	check("agent with a stale id", z.ID, true)
	check("another zone", "zone-other", false)
	a.FQDN = "agent2.example.com"
	if err := d.UpdateAgent(a); err != nil {
		t.Fatal(err)
	}
	check("owned queue row", z.ID, false)
	if err := d.QueueDomainDNSRecord(DomainDNSCleanup{DomainID: 1, FQDN: name, RecordID: id, ZoneID: z.ID}); err != nil {
		t.Fatal(err)
	}
	check("adopted queue row", z.ID, true)
}
