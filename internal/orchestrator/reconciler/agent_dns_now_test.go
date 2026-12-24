package reconciler

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// setupAnchorAgent puts the scenario agent in mode with a public IP and its
// zone assigned.
func setupAnchorAgent(t *testing.T, d *db.DB, mode models.DNSMode, ip string) *models.Agent {
	t.Helper()
	_, zone, agent, _, _ := setupScenario(t, d)
	agent.DNSMode = mode
	agent.PublicIP = ip
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := d.AddAgentZone(agent.ID, zone.ID); err != nil {
		t.Fatalf("AddAgentZone: %v", err)
	}
	return agent
}

func anchorRecord(t *testing.T, d *db.DB, mp *mockDNSProvider, agentID string) provider.Record {
	t.Helper()
	a, err := d.GetAgent(agentID)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := mp.getRecord(a.DNSRecordID)
	if !ok {
		t.Fatalf("agent %s has no anchor record (id %q)", agentID, a.DNSRecordID)
	}
	return rec
}

// TestAnchorTTLByMode: a DDNS anchor is created with the short TTL, a static
// one with the provider default, and an existing DDNS anchor without it gets
// the TTL on the next pass while its address stays.
func TestAnchorTTLByMode(t *testing.T) {
	tests := []struct {
		name    string
		mode    models.DNSMode
		seedTTL int // >0: the anchor exists already with this TTL
		want    int
	}{
		{"static new", models.DNSModeStatic, 0, 0},
		{"ddns new", models.DNSModeDDNS, 0, fastDNSTTL},
		{"ddns existing record gets the ttl", models.DNSModeDDNS, 300, fastDNSTTL},
		{"static existing record keeps its ttl", models.DNSModeStatic, 300, 300},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			agent := setupAnchorAgent(t, d, tc.mode, "203.0.113.10")
			if tc.seedTTL > 0 {
				id := mp.seedRecord(provider.Record{Type: "A", Name: agent.FQDN, Content: "203.0.113.10", TTL: tc.seedTTL})
				if _, err := d.SetAgentAnchorRecord(agent.ID, agent.FQDN, "A", id, "zone-1", true, ""); err != nil {
					t.Fatal(err)
				}
			}
			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileAgentDNS(context.Background()); err != nil {
				t.Fatal(err)
			}
			rec := anchorRecord(t, d, mp, agent.ID)
			if rec.TTL != tc.want || rec.Content != "203.0.113.10" {
				t.Fatalf("anchor = %+v, want content 203.0.113.10 and TTL %d", rec, tc.want)
			}
			if tc.seedTTL > 0 && tc.want != tc.seedTTL && auditCount(t, d, "dns_ttl_updated") != 1 {
				t.Error("TTL change was not audited")
			}
			if n := auditCount(t, d, "ddns_updated"); n != 0 {
				t.Errorf("a TTL-only change was audited as an address change (%d)", n)
			}
		})
	}
}

// TestAnchorTTLProxiedLeftAlone: a proxied anchor has the provider's TTL; the
// pass does not fight it.
func TestAnchorTTLProxiedLeftAlone(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	agent := setupAnchorAgent(t, d, models.DNSModeDDNS, "203.0.113.10")
	id := mp.seedRecord(provider.Record{Type: "A", Name: agent.FQDN, Content: "203.0.113.10", TTL: 1, Proxied: true})
	if _, err := d.SetAgentAnchorRecord(agent.ID, agent.FQDN, "A", id, "zone-1", true, ""); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec := anchorRecord(t, d, mp, agent.ID); rec.TTL != 1 {
		t.Fatalf("proxied anchor TTL = %d, want it left at 1", rec.TTL)
	}
}

// TestReconcileAgentDNSNow: an address change reaches the anchor without a
// cycle.
func TestReconcileAgentDNSNow(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	agent := setupAnchorAgent(t, d, models.DNSModeDDNS, "203.0.113.10")
	r := New(d, newMockAgentClient(), time.Minute)
	r.ReconcileAgentDNSNow(agent.ID)
	if rec := anchorRecord(t, d, mp, agent.ID); rec.Content != "203.0.113.10" || rec.TTL != fastDNSTTL {
		t.Fatalf("anchor after first pass = %+v", rec)
	}

	got, _ := d.GetAgent(agent.ID)
	got.PublicIP = "198.51.100.7"
	if err := d.UpdateAgent(got); err != nil {
		t.Fatal(err)
	}
	r.ReconcileAgentDNSNow(agent.ID)
	if rec := anchorRecord(t, d, mp, agent.ID); rec.Content != "198.51.100.7" {
		t.Fatalf("anchor = %s, want the new address", rec.Content)
	}
	if auditCount(t, d, "ddns_updated") != 1 {
		t.Error("address change not audited")
	}

	// Unknown agents are a no-op.
	r.ReconcileAgentDNSNow("no-such-agent")
}

// TestReconcileAgentDNSNowRacesCycle: the on-demand pass and the cycle run at
// once for an agent without a record. Exactly one record is created and the
// agent owns it (the second pass must not adopt the first one's record as
// foreign).
func TestReconcileAgentDNSNowRacesCycle(t *testing.T) {
	for i := 0; i < 5; i++ {
		d := testDB(t)
		mp := registerMockProvider(t)
		agent := setupAnchorAgent(t, d, models.DNSModeDDNS, "203.0.113.10")
		r := New(d, newMockAgentClient(), time.Minute)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); r.ReconcileAgentDNSNow(agent.ID) }()
		go func() { defer wg.Done(); _ = r.reconcileAgentDNS(context.Background()) }()
		wg.Wait()
		recs, _ := mp.ListRecords(context.Background(), nil, agent.FQDN, "A")
		if len(recs) != 1 {
			t.Fatalf("run %d: %d A records, want 1", i, len(recs))
		}
		got, _ := d.GetAgent(agent.ID)
		if !got.DNSRecordOwned {
			t.Fatalf("run %d: anchor record not owned (adopted as foreign)", i)
		}
	}
}

// TestDomainTTLFollowsFailover: a domain with a failover backup gets the
// short TTL on its CNAME; without backups it keeps the provider default; a
// proxied CNAME is left alone.
func TestDomainTTLFollowsFailover(t *testing.T) {
	ctx := context.Background()
	t.Run("backup sets ttl on existing record", func(t *testing.T) {
		d := testDB(t)
		mp := registerMockProvider(t)
		_, _, _, _, dom := setupScenario(t, d)
		now := time.Now().UTC()
		r := newFailoverReconciler(d, &now)
		if err := r.reconcileDNS(ctx); err != nil {
			t.Fatal(err)
		}
		got, _ := d.GetDomain(dom.ID)
		if rec, _ := mp.getRecord(got.DNSRecordID); rec.TTL != 0 {
			t.Fatalf("CNAME without backups has TTL %d, want the default", rec.TTL)
		}
		addBackupAgent(t, d, dom.ID)
		if err := r.reconcileDNS(ctx); err != nil {
			t.Fatal(err)
		}
		if rec, _ := mp.getRecord(got.DNSRecordID); rec.TTL != fastDNSTTL {
			t.Fatalf("CNAME with a backup has TTL %d, want %d", rec.TTL, fastDNSTTL)
		}
		if auditCount(t, d, "dns_ttl_updated") != 1 {
			t.Error("TTL change not audited")
		}
	})
	t.Run("new record with backup", func(t *testing.T) {
		d := testDB(t)
		mp := registerMockProvider(t)
		dom, _, _ := setupFailover(t, d)
		now := time.Now().UTC()
		r := newFailoverReconciler(d, &now)
		if err := r.reconcileDNS(ctx); err != nil {
			t.Fatal(err)
		}
		got, _ := d.GetDomain(dom.ID)
		if rec, _ := mp.getRecord(got.DNSRecordID); rec.TTL != fastDNSTTL {
			t.Fatalf("new CNAME with a backup has TTL %d, want %d", rec.TTL, fastDNSTTL)
		}
	})
	t.Run("proxied keeps provider ttl", func(t *testing.T) {
		d := testDB(t)
		mp := registerMockProvider(t)
		dom, _, _ := setupFailover(t, d)
		got, _ := d.GetDomain(dom.ID)
		id := mp.seedRecord(provider.Record{Type: "CNAME", Name: "app.example.com", Content: "agent1.example.com", TTL: 1, Proxied: true})
		if err := d.SetDomainDNSRecordIfNamed(got.ID, got.Subdomain, got.ZoneID, id, true, ""); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		r := newFailoverReconciler(d, &now)
		if err := r.reconcileDNS(ctx); err != nil {
			t.Fatal(err)
		}
		if rec, _ := mp.getRecord(id); rec.TTL != 1 || !rec.Proxied {
			t.Fatalf("proxied CNAME = %+v, want TTL 1 left alone", rec)
		}
	})
}

// addBackupAgent adds a second agent with a server in the zone and makes that
// server the domain's backup.
func addBackupAgent(t *testing.T, d *db.DB, domID int64) {
	t.Helper()
	now := time.Now().UTC()
	backup := &models.Agent{
		ID: "agent-2", Name: "Agent Two", FQDN: "agent2.example.com",
		APIURL: "https://agent2.example.com:8443", TokenHash: "token-hash-2",
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &now,
	}
	if err := d.CreateAgent(backup); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone(backup.ID, "zone-1"); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateServer(&models.Server{ID: "srv-2", AgentID: backup.ID, Name: "Backup", Address: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetDomainBackups(domID, []string{"srv-2"}, now); err != nil {
		t.Fatal(err)
	}
}

func TestRecordTTLPatch(t *testing.T) {
	tests := []struct {
		have, want int
		patch      bool
	}{
		{0, 60, true},
		{1, 60, true},
		{60, 60, false},
		{300, 0, false},
	}
	for _, tc := range tests {
		p := recordTTLPatch(&provider.Record{TTL: tc.have}, tc.want)
		if (p.TTL != nil) != tc.patch || (p.TTL != nil && *p.TTL != tc.want) {
			t.Errorf("recordTTLPatch(have %d, want %d) = %+v, patch=%v", tc.have, tc.want, p, tc.patch)
		}
	}
}
