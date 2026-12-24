package reconciler

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestTeardownDomainNow covers the immediate teardown the API starts after a
// delete: record, row and pushes without waiting for a cycle, nothing for a
// domain that is not being deleted, and a failed record delete left for the
// cycle.
func TestTeardownDomainNow(t *testing.T) {
	tests := []struct {
		name string
		// status the domain has when the teardown runs.
		status models.DomainStatus
		// connected marks the primary agent's stream as live.
		connected bool
		// standby gives the domain a ready backup on a second, connected agent.
		standby bool
		// cascade records a pending cascade delete of the domain's server.
		cascade   bool
		deleteErr error

		wantGone       bool
		wantRecordGone bool
		wantPrimaryPut bool
		wantStandbyPut bool
		wantServerGone bool
	}{
		{name: "connected agent: record and row gone, agent re-pushed", status: models.DomainStatusDeleting, connected: true,
			wantGone: true, wantRecordGone: true, wantPrimaryPut: true},
		{name: "disconnected agent: record and row gone, no push", status: models.DomainStatusDeleting,
			wantGone: true, wantRecordGone: true},
		{name: "standby agent re-pushed too", status: models.DomainStatusDeleting, connected: true, standby: true,
			wantGone: true, wantRecordGone: true, wantPrimaryPut: true, wantStandbyPut: true},
		{name: "cascade parent finalized once its last domain is gone", status: models.DomainStatusDeleting, cascade: true,
			wantGone: true, wantRecordGone: true, wantServerGone: true},
		{name: "transient DNS error keeps the domain for the cycle", status: models.DomainStatusDeleting, connected: true,
			deleteErr: errors.New("provider timeout"), wantPrimaryPut: true},
		{name: "active domain is left alone", status: models.DomainStatusActive, connected: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			var dom *models.Domain
			var primary, backup *models.Agent
			if tt.standby {
				dom, primary, backup = setupFailover(t, d)
			} else {
				_, _, primary, _, dom = setupScenario(t, d)
			}
			recID, err := mp.CreateRecord(context.Background(), nil, provider.Record{Type: "CNAME", Name: "app.example.com", Content: primary.FQDN})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.UpdateDomainDNSRecord(dom.ID, recID, true, ""); err != nil {
				t.Fatal(err)
			}
			if err := d.UpdateDomainStatus(dom.ID, tt.status, ""); err != nil {
				t.Fatal(err)
			}
			if tt.cascade {
				if err := d.AddPendingParentDeletion(db.PendingParentDeletion{EntityType: "server", EntityID: dom.ServerID, Actor: "admin"}); err != nil {
					t.Fatal(err)
				}
			}
			mp.deleteErr = tt.deleteErr

			r := New(d, newMockAgentClient(), time.Minute)
			hub := newMockHub()
			hub.setConnected(primary.ID, tt.connected)
			if backup != nil {
				hub.setConnected(backup.ID, true)
			}
			r.SetHub(hub)

			start := time.Now()
			r.TeardownDomainNow(dom.ID)
			if took := time.Since(start); took > time.Second {
				t.Errorf("teardown took %v, want under 1s", took)
			}

			_, getErr := d.GetDomain(dom.ID)
			if gone := errors.Is(getErr, db.ErrDomainNotFound); gone != tt.wantGone {
				t.Errorf("row gone = %v, want %v (err %v)", gone, tt.wantGone, getErr)
			}
			if _, ok := mp.getRecord(recID); ok == tt.wantRecordGone {
				t.Errorf("record present = %v, want gone = %v", ok, tt.wantRecordGone)
			}
			if _, ok := hub.lastSet(primary.ID); ok != tt.wantPrimaryPut {
				t.Errorf("primary agent pushed = %v, want %v", ok, tt.wantPrimaryPut)
			}
			if backup != nil {
				if _, ok := hub.lastSet(backup.ID); ok != tt.wantStandbyPut {
					t.Errorf("standby agent pushed = %v, want %v", ok, tt.wantStandbyPut)
				}
			}
			_, srvErr := d.GetServer(dom.ServerID)
			if serverGone := srvErr != nil; serverGone != tt.wantServerGone {
				t.Errorf("server gone = %v, want %v (err %v)", serverGone, tt.wantServerGone, srvErr)
			}
			if tt.wantGone {
				if got := auditCount(t, d, "deleted"); got != 1 {
					t.Errorf("%d domain-deleted audit entries, want 1", got)
				}
			} else if got, _ := d.GetDomain(dom.ID); got.Status != tt.status {
				t.Errorf("status = %q, want %q", got.Status, tt.status)
			}
		})
	}
}

// An immediate teardown and a cycle running at the same time tear the domain
// down once: one record delete, one audit entry, one cascade finalization.
// Run with -race.
func TestTeardownDomainNow_concurrentCycle(t *testing.T) {
	for i := 0; i < 10; i++ {
		d := testDB(t)
		mp := registerMockProvider(t)
		_, _, agent, srv, dom := setupScenario(t, d)
		recID, err := mp.CreateRecord(context.Background(), nil, provider.Record{Type: "CNAME", Name: "app.example.com", Content: agent.FQDN})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.UpdateDomainDNSRecord(dom.ID, recID, true, ""); err != nil {
			t.Fatal(err)
		}
		if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
			t.Fatal(err)
		}
		if err := d.AddPendingParentDeletion(db.PendingParentDeletion{EntityType: "server", EntityID: srv.ID, Actor: "admin"}); err != nil {
			t.Fatal(err)
		}
		r := New(d, newMockAgentClient(), time.Minute)
		hub := newMockHub()
		hub.setConnected(agent.ID, true)
		r.SetHub(hub)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			r.TeardownDomainNow(dom.ID)
		}()
		go func() {
			defer wg.Done()
			if err := r.reconcileDeletions(context.Background()); err != nil {
				t.Errorf("reconcileDeletions: %v", err)
			}
			r.finalizePendingParentDeletions()
		}()
		wg.Wait()

		if _, err := d.GetDomain(dom.ID); !errors.Is(err, db.ErrDomainNotFound) {
			t.Fatalf("run %d: domain still present: %v", i, err)
		}
		mp.mu.Lock()
		deletes := len(mp.deleteConfigs)
		mp.mu.Unlock()
		if deletes != 1 {
			t.Fatalf("run %d: %d record deletes, want 1", i, deletes)
		}
		if got := auditCount(t, d, "deleted"); got != 1 {
			t.Fatalf("run %d: %d domain-deleted audit entries, want 1", i, got)
		}
		if got := auditCount(t, d, "delete"); got != 1 {
			t.Fatalf("run %d: %d cascade-finalize audit entries, want 1", i, got)
		}
		if _, err := d.GetServer(srv.ID); err == nil {
			t.Fatalf("run %d: cascade server not removed", i)
		}
	}
}
