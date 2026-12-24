package db

import (
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// AnchorFamilies is stored and read back; an unset value is stored as both,
// and the column refuses anything else.
func TestAgentAnchorFamiliesRoundTrip(t *testing.T) {
	d := testDB(t)
	a := createTestAgent(t, d)
	got, err := d.GetAgent(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AnchorFamilies != models.AnchorFamiliesBoth {
		t.Fatalf("new agent families = %q, want both", got.AnchorFamilies)
	}
	got.AnchorFamilies = models.AnchorFamiliesV6
	if err := d.UpdateAgent(got); err != nil {
		t.Fatal(err)
	}
	brief, err := d.ListAgentsBrief()
	if err != nil || len(brief) != 1 || brief[0].AnchorFamilies != models.AnchorFamiliesV6 {
		t.Fatalf("ListAgentsBrief = %+v, %v; want families v6", brief, err)
	}
	if _, err := d.sql.Exec(`UPDATE agents SET anchor_families = 'v5' WHERE id = ?`, a.ID); err == nil {
		t.Fatal("the column took an unknown value")
	}
}

// ReleaseAgentAnchorRecord queues the family's record with its ownership and
// clears only that family; a record id or name that moved on meanwhile is
// left alone.
func TestReleaseAgentAnchorRecord(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		owned      bool
		fqdn       string
		recordID   string
		wantOK     bool
	}{
		{"owned A", "A", true, "agent1.example.com", "rec-a", true},
		{"adopted AAAA", "AAAA", false, "agent1.example.com", "rec-6", true},
		{"renamed meanwhile", "A", true, "old.example.com", "rec-a", false},
		{"newer record stored", "AAAA", true, "agent1.example.com", "rec-old", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			p := createTestProvider(t, d)
			z := createTestZone(t, d, p.ID)
			a := createTestAgent(t, d)
			if _, err := d.SetAgentAnchorRecord(a.ID, a.FQDN, "A", "rec-a", z.ID, tc.owned, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := d.SetAgentAnchorRecord(a.ID, a.FQDN, "AAAA", "rec-6", z.ID, tc.owned, ""); err != nil {
				t.Fatal(err)
			}

			ok, err := d.ReleaseAgentAnchorRecord(a.ID, tc.fqdn, tc.recordType, tc.recordID, AnchorReleaseFamily)
			if err != nil || ok != tc.wantOK {
				t.Fatalf("release = %t, %v; want %t", ok, err, tc.wantOK)
			}
			got, err := d.GetAgent(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			queued, err := d.ListAgentAnchorCleanups()
			if err != nil {
				t.Fatal(err)
			}
			if !tc.wantOK {
				if got.DNSRecordID != "rec-a" || got.DNSRecordID6 != "rec-6" || len(queued) != 0 {
					t.Fatalf("refused release changed something: A=%q AAAA=%q queued=%d", got.DNSRecordID, got.DNSRecordID6, len(queued))
				}
				return
			}
			released, kept := got.DNSRecordID, got.DNSRecordID6
			if tc.recordType == "AAAA" {
				released, kept = got.DNSRecordID6, got.DNSRecordID
			}
			if released != "" || kept == "" {
				t.Fatalf("after release: released family id %q (want empty), other family id %q (want kept)", released, kept)
			}
			if len(queued) != 1 {
				t.Fatalf("queued %d, want 1", len(queued))
			}
			q := queued[0]
			if q.RecordType != tc.recordType || q.RecordID != tc.recordID || q.Owned != tc.owned ||
				q.Reason != AnchorReleaseFamily || q.ProviderID != p.ID || q.FQDN != a.FQDN {
				t.Fatalf("queued %+v", q)
			}
		})
	}
}

// A heartbeat clears a stored address only when asked to and no address of
// that family was reported in the same beat.
func TestApplyHeartbeatClearsAddress(t *testing.T) {
	tests := []struct {
		name         string
		update       HeartbeatUpdate
		want4, want6 string
	}{
		{"nothing asked", HeartbeatUpdate{}, "203.0.113.1", "2001:db8::1"},
		{"clear v4", HeartbeatUpdate{ClearPublicIP: true}, "", "2001:db8::1"},
		{"clear v6", HeartbeatUpdate{ClearPublicIP6: true}, "203.0.113.1", ""},
		{"reported address wins", HeartbeatUpdate{PublicIP6: "2001:db8::2", ClearPublicIP6: true}, "203.0.113.1", "2001:db8::2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			a := createTestAgent(t, d)
			a.PublicIP, a.PublicIP6 = "203.0.113.1", "2001:db8::1"
			if err := d.UpdateAgent(a); err != nil {
				t.Fatal(err)
			}
			next, err := d.ApplyHeartbeat(a, tc.update)
			if err != nil {
				t.Fatal(err)
			}
			stored, err := d.GetAgent(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, got := range []*models.Agent{next, stored} {
				if got.PublicIP != tc.want4 || got.PublicIP6 != tc.want6 {
					t.Fatalf("addresses = %q / %q, want %q / %q", got.PublicIP, got.PublicIP6, tc.want4, tc.want6)
				}
			}
		})
	}
}
