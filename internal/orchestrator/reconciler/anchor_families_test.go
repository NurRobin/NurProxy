package reconciler

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// anchorTypes lists the address record types at name, sorted.
func anchorTypes(mp *mockDNSProvider, name string) []string {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	var types []string
	for _, rec := range mp.records {
		if rec.Name == name && (rec.Type == "A" || rec.Type == "AAAA") {
			types = append(types, rec.Type)
		}
	}
	slices.Sort(types)
	return types
}

// familiesAgent sets up the scenario agent with the given families and
// addresses in DDNS mode, its zone assigned.
func familiesAgent(t *testing.T, d *db.DB, families models.AnchorFamilies, ip4, ip6 string) *models.Agent {
	t.Helper()
	agent := setupAnchorAgent(t, d, models.DNSModeDDNS, ip4)
	agent.PublicIP6 = ip6
	agent.AnchorFamilies = families
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatal(err)
	}
	return agent
}

// TestAnchorFamiliesMatrix: the anchor gets exactly the records the families
// allow among the addresses the agent reported. An IPv6-only host gets an
// anchor with only AAAA, and a DS-Lite host set to v6 gets no A on the
// provider's gateway address.
func TestAnchorFamiliesMatrix(t *testing.T) {
	const ip4, ip6 = "203.0.113.10", "2001:db8::10"
	tests := []struct {
		families models.AnchorFamilies
		ip4, ip6 string
		want     []string
	}{
		{models.AnchorFamiliesBoth, ip4, ip6, []string{"A", "AAAA"}},
		{models.AnchorFamiliesBoth, ip4, "", []string{"A"}},
		{models.AnchorFamiliesBoth, "", ip6, []string{"AAAA"}},
		{models.AnchorFamiliesBoth, "", "", nil},
		{models.AnchorFamiliesV4, ip4, ip6, []string{"A"}},
		{models.AnchorFamiliesV4, "", ip6, nil},
		{models.AnchorFamiliesV6, ip4, ip6, []string{"AAAA"}},
		{models.AnchorFamiliesV6, ip4, "", nil},
		{models.AnchorFamiliesV6, "", ip6, []string{"AAAA"}},
	}
	for _, tc := range tests {
		t.Run(string(tc.families)+"/v4="+tc.ip4+"/v6="+tc.ip6, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			agent := familiesAgent(t, d, tc.families, tc.ip4, tc.ip6)
			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileAgentDNS(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := anchorTypes(mp, agent.FQDN); !slices.Equal(got, tc.want) {
				t.Fatalf("anchor records = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAnchorFamilyDropped: a family the agent stops publishing loses its
// record. An owned one is deleted at the provider in the same cycle; an
// adopted one stays there and only leaves the agent row. A gone address only
// removes the record in DDNS mode.
func TestAnchorFamilyDropped(t *testing.T) {
	const ip4, ip6 = "203.0.113.10", "2001:db8::10"
	tests := []struct {
		name        string
		mode        models.DNSMode
		owned       bool
		change      func(a *models.Agent)
		wantTypes   []string // at the provider afterwards
		wantAgentA  bool     // agent still stores an A record id
		wantAudit   string
		wantRelease string
	}{
		{
			name: "family v6 deletes the owned A", mode: models.DNSModeDDNS, owned: true,
			change:    func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV6 },
			wantTypes: []string{"AAAA"}, wantAudit: "a_record_deleted", wantRelease: "a_record_released",
		},
		{
			name: "family v6 keeps an adopted A at the provider", mode: models.DNSModeDDNS, owned: false,
			change:    func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV6 },
			wantTypes: []string{"A", "AAAA"}, wantAudit: "a_record_left_adopted", wantRelease: "a_record_released",
		},
		{
			name: "static family change also applies", mode: models.DNSModeStatic, owned: true,
			change:    func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV6 },
			wantTypes: []string{"AAAA"}, wantAudit: "a_record_deleted", wantRelease: "a_record_released",
		},
		{
			name: "ddns address gone deletes the A", mode: models.DNSModeDDNS, owned: true,
			change:    func(a *models.Agent) { a.PublicIP = "" },
			wantTypes: []string{"AAAA"}, wantAudit: "a_record_deleted", wantRelease: "a_record_released",
		},
		{
			name: "static address gone keeps the A", mode: models.DNSModeStatic, owned: true,
			change:     func(a *models.Agent) { a.PublicIP = "" },
			wantTypes:  []string{"A", "AAAA"},
			wantAgentA: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			agent := setupAnchorAgent(t, d, tc.mode, ip4)
			agent.PublicIP6 = ip6
			if err := d.UpdateAgent(agent); err != nil {
				t.Fatal(err)
			}
			idA := mp.seedRecord(provider.Record{Type: "A", Name: agent.FQDN, Content: ip4})
			if _, err := d.SetAgentAnchorRecord(agent.ID, agent.FQDN, "A", idA, "zone-1", tc.owned, ""); err != nil {
				t.Fatal(err)
			}
			r := New(d, newMockAgentClient(), time.Minute)
			ctx := context.Background()
			if err := r.reconcileAgentDNS(ctx); err != nil {
				t.Fatal(err)
			}

			got, err := d.GetAgent(agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(got)
			if err := d.UpdateAgent(got); err != nil {
				t.Fatal(err)
			}
			if err := r.reconcileAgentDNS(ctx); err != nil {
				t.Fatal(err)
			}
			if err := r.reconcileAgentAnchorCleanups(ctx); err != nil {
				t.Fatal(err)
			}

			if types := anchorTypes(mp, agent.FQDN); !slices.Equal(types, tc.wantTypes) {
				t.Fatalf("records at the provider = %v, want %v", types, tc.wantTypes)
			}
			after, err := d.GetAgent(agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			if (after.DNSRecordID != "") != tc.wantAgentA {
				t.Fatalf("agent A record id = %q, want stored: %t", after.DNSRecordID, tc.wantAgentA)
			}
			if after.DNSRecordID6 == "" {
				t.Fatal("the AAAA record was released too")
			}
			if queued, _ := d.ListAgentAnchorCleanups(); len(queued) != 0 {
				t.Fatalf("cleanup queue not empty: %+v", queued)
			}
			for _, action := range []string{tc.wantRelease, tc.wantAudit} {
				if action != "" && auditCount(t, d, action) != 1 {
					t.Errorf("audit %s missing", action)
				}
			}
			if !tc.wantAgentA {
				return
			}
			if n := auditCount(t, d, "a_record_released"); n != 0 {
				t.Errorf("static anchor released (%d)", n)
			}
		})
	}
}

// TestAnchorFamilyBackToBoth: switching back re-creates the dropped record.
func TestAnchorFamilyBackToBoth(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	agent := familiesAgent(t, d, models.AnchorFamiliesV6, "203.0.113.10", "2001:db8::10")
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	if err := r.reconcileAgentDNS(ctx); err != nil {
		t.Fatal(err)
	}
	if got := anchorTypes(mp, agent.FQDN); !slices.Equal(got, []string{"AAAA"}) {
		t.Fatalf("v6 anchor = %v", got)
	}
	got, _ := d.GetAgent(agent.ID)
	got.AnchorFamilies = models.AnchorFamiliesBoth
	if err := d.UpdateAgent(got); err != nil {
		t.Fatal(err)
	}
	r.ReconcileAgentDNSNow(agent.ID)
	if got := anchorTypes(mp, agent.FQDN); !slices.Equal(got, []string{"A", "AAAA"}) {
		t.Fatalf("anchor after switching back = %v, want A and AAAA", got)
	}
}
