package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// assertTunnelKept fails unless the agent still has its tunnel row with the
// same tunnel, and that tunnel was never deleted at the provider.
func (f *tunnelFixture) assertTunnelKept(t *testing.T, before *models.AgentTunnel) {
	t.Helper()
	row, err := f.d.GetAgentTunnel(f.agent.ID)
	if err != nil {
		t.Fatalf("tunnel row deleted although the agent is a tunnel edge again: %v", err)
	}
	if row.ExternalID != before.ExternalID || row.Target != before.Target {
		t.Fatalf("row = %+v, want tunnel %s", row, before.ExternalID)
	}
	if tunneldry.Default().Routes(before.ExternalID) == nil {
		t.Fatal("tunnel deleted at the provider")
	}
	entries, _, err := f.d.ListAuditLog(200, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == "tunnel_deleted" {
			t.Fatalf("DeleteTunnel ran: %s", e.Details)
		}
	}
}

// TestTunnelLeaveThenReEnterKeepsTunnel: the leave pass (TunnelModeLeft)
// runs late, after the agent already became a tunnel edge again with the same
// tunnel access, which kept the row. The pass must not delete that tunnel:
// a tunnel edge without a row gets no tunnel again, and all its domains fail.
func TestTunnelLeaveThenReEnterKeepsTunnel(t *testing.T) {
	f := newTunnelFixture(t)
	row := f.enter(t)

	// Leave, as the API does; the leave pass is still pending.
	if err := f.d.SetAgentDNSMode(f.agent.ID, models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.RestoreTunnelAnchors(f.agent.ID); err != nil {
		t.Fatal(err)
	}
	// Re-enter with the same access before the leave pass ran.
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-1"); err != nil {
		t.Fatal(err)
	}
	f.r.TunnelModeLeft(f.agent.ID)
	f.assertTunnelKept(t, row)

	// The cycle's own cleanup leaves it alone too, and the re-entry pass
	// finds the tunnel and points the domain at it again.
	if err := f.r.removeLeftTunnels(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.r.TunnelModeEntered(f.agent.ID)
	f.assertTunnelKept(t, row)
	if rec := f.domainRecord(t); rec.Content != row.Target {
		t.Fatalf("record = %+v, want CNAME on %s", rec, row.Target)
	}
}

// TestTunnelRemoveLeftRechecksUnderLock: removeLeftTunnels saw the agent out
// of tunnel mode, then waited for the agent's tunnel lock while the agent
// re-entered. Under the lock it reads the agent again and keeps the tunnel.
func TestTunnelRemoveLeftRechecksUnderLock(t *testing.T) {
	f := newTunnelFixture(t)
	row := f.enter(t)
	if err := f.d.SetAgentDNSMode(f.agent.ID, models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}

	lk := f.r.agentTunnelLock(f.agent.ID)
	lk.Lock()
	done := make(chan error, 1)
	go func() { done <- f.r.removeLeftTunnels(context.Background()) }()
	// Give the cleanup time to read the agent (static) and block on the
	// lock. Should it read later, it sees tunnel mode and skips: the
	// expected outcome is the same either way.
	time.Sleep(100 * time.Millisecond)
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-1"); err != nil {
		lk.Unlock()
		t.Fatal(err)
	}
	lk.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.assertTunnelKept(t, row)
}

// blockingDeleteTunnel is the dry Cloudflare tunnel type under its own ID,
// whose first DeleteTunnel reports on started and waits for release before
// it deletes.
type blockingDeleteTunnel struct {
	tunnel.Provider
	id      string
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func (b *blockingDeleteTunnel) Info() tunnel.Info {
	info := b.Provider.Info()
	info.ID = b.id
	return info
}

func (b *blockingDeleteTunnel) DeleteTunnel(ctx context.Context, config json.RawMessage, id string) error {
	b.once.Do(func() {
		close(b.started)
		<-b.release
	})
	return b.Provider.DeleteTunnel(ctx, config, id)
}

// TestTunnelReEnterDuringProviderDeleteGetsNewTunnel: the leave pass holds
// the tunnel lock and is deleting the tunnel at the provider when the agent
// becomes a tunnel edge again with the same access (AssignAgentTunnel keeps
// the row and takes no lock). The tunnel is gone at the provider by then, so
// the pass must not delete the row either: it resets it to pending, and the
// re-entry pass creates a new tunnel and points the domain at it.
func TestTunnelReEnterDuringProviderDeleteGetsNewTunnel(t *testing.T) {
	f := newTunnelFixture(t)
	cf, err := tunnel.Get("cloudflare")
	if err != nil {
		t.Fatal(err)
	}
	store := tunneldry.NewStore("")
	blk := &blockingDeleteTunnel{
		Provider: tunneldry.Wrap(cf, store),
		id:       "cloudflare-blockdel-test",
		started:  make(chan struct{}),
		release:  make(chan struct{}),
	}
	tunnel.Register(blk)
	f.r.SetDryRunTunnel(false)
	if err := f.d.CreateTunnelProvider(&models.TunnelProvider{ID: "tp-blk", Type: blk.id, Name: "blocking", Config: `{"account_id":"0123456789abcdef0123456789abcdef","api_token":"blk"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-blk"); err != nil {
		t.Fatal(err)
	}
	f.r.TunnelModeEntered(f.agent.ID)
	before, err := f.d.GetAgentTunnel(f.agent.ID)
	if err != nil || before.ExternalID == "" {
		t.Fatalf("setup: row = %+v, err = %v", before, err)
	}

	if err := f.d.SetAgentDNSMode(f.agent.ID, models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}
	left := make(chan struct{})
	go func() {
		defer close(left)
		f.r.TunnelModeLeft(f.agent.ID)
	}()
	select {
	case <-blk.started:
	case <-time.After(10 * time.Second):
		close(blk.release)
		t.Fatal("the leave pass never deleted the tunnel")
	}
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-blk"); err != nil {
		close(blk.release)
		t.Fatal(err)
	}
	close(blk.release)
	<-left

	row, err := f.d.GetAgentTunnel(f.agent.ID)
	if err != nil {
		t.Fatalf("tunnel row deleted although the agent is a tunnel edge again: %v", err)
	}
	if row.ExternalID != "" || row.Target != "" || row.Token != "" || row.Status != models.AgentTunnelPending {
		t.Fatalf("row = %+v, want it reset to pending", row)
	}
	if store.Routes(before.ExternalID) != nil {
		t.Fatal("old tunnel still at the provider")
	}

	f.r.TunnelModeEntered(f.agent.ID)
	row, err = f.d.GetAgentTunnel(f.agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.ExternalID == "" || row.ExternalID == before.ExternalID {
		t.Fatalf("row = %+v, want a new tunnel instead of %s", row, before.ExternalID)
	}
	if store.Routes(row.ExternalID) == nil {
		t.Fatal("new tunnel has no routes")
	}
	if rec := f.domainRecord(t); rec.Content != row.Target {
		t.Fatalf("record = %+v, want CNAME on %s", rec, row.Target)
	}
}

// TestTunnelAgentDeleteRemovesTunnelInTunnelMode: the agent delete path stays
// unconditional and removes the tunnel of an agent that is a tunnel edge.
func TestTunnelAgentDeleteRemovesTunnelInTunnelMode(t *testing.T) {
	f := newTunnelFixture(t)
	row := f.enter(t)
	if err := f.r.RemoveAgentTunnel(context.Background(), f.agent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.GetAgentTunnel(f.agent.ID); err == nil {
		t.Fatal("tunnel row kept")
	}
	if tunneldry.Default().Routes(row.ExternalID) != nil {
		t.Fatal("tunnel kept at the provider")
	}
}

// TestTunnelRefusedDomainGetsNoCNAME: a domain the tunnel cannot route is left
// out of the routes, and its DNS fails with the reason instead of pointing a
// CNAME at a tunnel that does not serve it. A CNAME written before the domain
// became unroutable stays where it was: the pass refuses to write, it does
// not delete.
func TestTunnelRefusedDomainGetsNoCNAME(t *testing.T) {
	t.Run("new wildcard domain", func(t *testing.T) {
		f := newTunnelFixture(t)
		f.enter(t)
		wild := &models.Domain{Subdomain: "*.apps", ZoneID: "zone-cf", ServerID: f.dom.ServerID, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
		if err := f.d.CreateDomain(wild); err != nil {
			t.Fatal(err)
		}
		f.r.reconcileDomainDNSByID(context.Background(), wild.ID)
		dom, err := f.d.GetDomain(wild.ID)
		if err != nil {
			t.Fatal(err)
		}
		if dom.DNSRecordID != "" {
			t.Fatalf("CNAME %s written for a domain the tunnel does not route", dom.DNSRecordID)
		}
		f.cf.mu.Lock()
		for _, rec := range f.cf.records {
			if strings.HasPrefix(rec.Name, "*.apps.") {
				f.cf.mu.Unlock()
				t.Fatalf("record written: %+v", rec)
			}
		}
		f.cf.mu.Unlock()
		if !strings.Contains(dom.DNSError, TunnelRefusalWildcard) {
			t.Fatalf("dns error = %q, want code %s", dom.DNSError, TunnelRefusalWildcard)
		}
	})

	t.Run("existing domain turned force https without tls", func(t *testing.T) {
		f := newTunnelFixture(t)
		row := f.enter(t)
		before := f.domainRecord(t)
		if before.Content != row.Target {
			t.Fatalf("setup: record = %+v", before)
		}
		dom, _ := f.d.GetDomain(f.dom.ID)
		dom.SSLMode, dom.ForceHTTPS = models.SSLModeOff, true
		if err := f.d.UpdateDomain(dom); err != nil {
			t.Fatal(err)
		}
		f.domainDNS(t)
		dom, _ = f.d.GetDomain(f.dom.ID)
		if !strings.Contains(dom.DNSError, TunnelRefusalForceHTTPSNoTLS) {
			t.Fatalf("dns error = %q, want code %s", dom.DNSError, TunnelRefusalForceHTTPSNoTLS)
		}
		// The earlier CNAME is kept as it was.
		if rec := f.domainRecord(t); rec.Content != before.Content || rec.ID != before.ID {
			t.Fatalf("record = %+v, want the earlier %+v kept", rec, before)
		}
		// The takeover refuses with the same reason.
		if _, err := f.r.PreviewDomainDNSTakeover(context.Background(), f.dom.ID); err == nil || !strings.Contains(err.Error(), TunnelRefusalForceHTTPSNoTLS) {
			t.Fatalf("takeover preview error = %v", err)
		}
	})
}

// unwritableDNS is the fixture's DNS provider with updates that fail while
// fail is set.
type unwritableDNS struct {
	*mockDNSProvider
	fail bool
}

func (p *unwritableDNS) UpdateRecord(ctx context.Context, cfg json.RawMessage, id string, rec provider.Record) error {
	if p.fail {
		return errors.New("token is not allowed to write")
	}
	return p.mockDNSProvider.UpdateRecord(ctx, cfg, id, rec)
}

// TestTunnelLeaveWaitsForDomainRecords: the tunnel of an agent that left tunnel
// mode, and its connector, stay while a domain's CNAME still points at it: the
// update failed, the record cannot be read, or the domain moved to another
// agent. Once every record points elsewhere the tunnel is deleted.
func TestTunnelLeaveWaitsForDomainRecords(t *testing.T) {
	tests := []struct {
		name         string
		break_, heal func(*tunnelFixture, *unwritableDNS)
		move         bool
	}{
		{name: "update fails",
			break_: func(_ *tunnelFixture, p *unwritableDNS) { p.fail = true },
			heal:   func(_ *tunnelFixture, p *unwritableDNS) { p.fail = false }},
		{name: "record unreadable",
			break_: func(f *tunnelFixture, _ *unwritableDNS) { f.cf.getErr = errors.New("token rejected") },
			heal:   func(f *tunnelFixture, _ *unwritableDNS) { f.cf.getErr = nil }},
		{name: "domain moved to another agent", move: true,
			break_: func(_ *tunnelFixture, p *unwritableDNS) { p.fail = true },
			heal:   func(_ *tunnelFixture, p *unwritableDNS) { p.fail = false }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newTunnelFixture(t)
			dns := &unwritableDNS{mockDNSProvider: f.cf}
			provider.Register(dns)
			f.hub.connected[f.agent.ID] = true
			f.r.noteTunnelFeatures(f.agent.ID, []string{models.AgentFeatureTunnelCloudflared})
			before := f.enter(t)
			if rec := f.domainRecord(t); rec.Content != before.Target {
				t.Fatalf("setup: record = %+v", rec)
			}
			if tc.move {
				now := time.Now().UTC()
				other := &models.Agent{ID: "agent-2", Name: "Two", FQDN: "edge2.example.net", TokenHash: "h2",
					DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &now}
				if err := f.d.CreateAgent(other); err != nil {
					t.Fatal(err)
				}
				if err := f.d.CreateServer(&models.Server{ID: "srv-2", AgentID: other.ID, Name: "B", Address: "10.0.0.2"}); err != nil {
					t.Fatal(err)
				}
				dom, _ := f.d.GetDomain(f.dom.ID)
				dom.ServerID = "srv-2"
				if err := f.d.UpdateDomain(dom); err != nil {
					t.Fatal(err)
				}
			}

			tc.break_(f, dns)
			if err := f.d.SetAgentDNSMode(f.agent.ID, models.DNSModeStatic); err != nil {
				t.Fatal(err)
			}
			f.r.TunnelModeLeft(f.agent.ID)
			f.domainDNS(t)
			if err := f.r.removeLeftTunnels(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.assertTunnelKept(t, before)
			if n := auditCount(t, f.d, "tunnel_error"); n != 1 {
				t.Fatalf("%d tunnel_error entries, want the reason once", n)
			}
			// A new stream must not stop the connector the records depend on.
			f.r.TunnelStreamConnected(f.agent.ID)
			if as := f.hub.assignments(t, f.agent.ID); len(as) == 0 || as[len(as)-1].TunnelID != before.ExternalID {
				t.Fatalf("assignments = %+v, want tunnel %s to keep running", as, before.ExternalID)
			}

			tc.heal(f, dns)
			f.domainDNS(t)
			if err := f.r.removeLeftTunnels(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := f.d.GetAgentTunnel(f.agent.ID); err == nil {
				t.Fatal("tunnel kept although no record points at it any more")
			}
			if tunneldry.Default().Routes(before.ExternalID) != nil {
				t.Fatal("tunnel kept at the provider")
			}
			if as := f.hub.assignments(t, f.agent.ID); as[len(as)-1].TunnelID != "" {
				t.Fatalf("last assignment = %+v, want the connector stopped", as[len(as)-1])
			}
		})
	}
}
