package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rfc2136"
	"github.com/NurRobin/NurProxy/internal/provider/rfc2136/rfc2136test"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const rfcZone = "example.test"

// setupRFC2136 stores the zone example.test on a real RFC 2136 provider that
// talks to a DNS server in the test process, and two adopted agents,
// edge1.example.test with server s1 and edge2.example.test with server s2.
func setupRFC2136(t *testing.T) (*db.DB, *Reconciler, *rfc2136test.Server) {
	t.Helper()
	dns := rfc2136test.New(rfcZone)
	secret := rfc2136test.NewSecret()
	dns.AddKey("nurproxy", secret, false)
	if err := dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dns.Close)
	provider.Register(rfc2136.New())

	d := testDB(t)
	cfg, err := json.Marshal(map[string]string{"server": dns.Addr(), "tsig_key_name": "nurproxy", "tsig_secret": secret})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CreateProvider(&models.Provider{ID: "rfc", Type: rfc2136.ID, Name: "bind", Config: string(cfg)}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateZone(&models.Zone{ID: "z", ProviderID: "rfc", ExternalID: rfcZone, Name: rfcZone}); err != nil {
		t.Fatal(err)
	}
	seen := time.Now().UTC()
	for _, n := range []string{"1", "2"} {
		a := &models.Agent{ID: "a" + n, Name: "edge" + n, FQDN: "edge" + n + "." + rfcZone, TokenHash: "hash" + n,
			DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &seen}
		if err := d.CreateAgent(a); err != nil {
			t.Fatal(err)
		}
		if err := d.SetAgentZones(a.ID, []string{"z"}); err != nil {
			t.Fatal(err)
		}
		if err := d.CreateServer(&models.Server{ID: "s" + n, AgentID: a.ID, Name: "s" + n, Address: "10.0.0." + n}); err != nil {
			t.Fatal(err)
		}
	}
	return d, New(d, newMockAgentClient(), time.Minute), dns
}

func addRFC2136Domain(t *testing.T, d *db.DB, sub, server string) *models.Domain {
	t.Helper()
	dom := &models.Domain{Subdomain: sub, ZoneID: "z", ServerID: server, Port: 8080,
		SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}
	return dom
}

func seedRFC2136(t *testing.T, dns *rfc2136test.Server, records ...string) {
	t.Helper()
	for _, rec := range records {
		if err := dns.Seed(rec); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRFC2136_domainBesideCatchAll: the DNS server answers for every free name
// with the catch-all's CNAME. That answer is neither a conflict nor a record to
// adopt; the domain gets a record of its own that NurProxy manages.
func TestRFC2136_domainBesideCatchAll(t *testing.T) {
	for _, tc := range []struct{ name, server, target string }{
		{"on another agent", "s2", "edge2." + rfcZone},
		{"on the same agent", "s1", "edge1." + rfcZone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, r, dns := setupRFC2136(t)
			ctx := context.Background()
			addRFC2136Domain(t, d, "*", "s1")
			if err := r.reconcileDNS(ctx); err != nil {
				t.Fatal(err)
			}
			if got := dns.Lookup("*."+rfcZone, "CNAME"); !slices.Equal(got, []string{"edge1." + rfcZone}) {
				t.Fatalf("catch-all = %v", got)
			}
			dom := addRFC2136Domain(t, d, "app", tc.server)
			if err := r.reconcileDNS(ctx); err != nil {
				t.Fatal(err)
			}
			got, err := d.GetDomain(dom.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.DNSError != "" || !got.DNSManaged {
				t.Errorf("dns_error=%q managed=%v, want no error and managed", got.DNSError, got.DNSManaged)
			}
			if rec := dns.Lookup("app."+rfcZone, "CNAME"); !slices.Equal(rec, []string{tc.target}) {
				t.Errorf("CNAME = %v, want %s", rec, tc.target)
			}
		})
	}
}

// TestRFC2136_anchorBesideWildcardAddress is the same for an agent's anchor
// below a wildcard address record.
func TestRFC2136_anchorBesideWildcardAddress(t *testing.T) {
	d, r, dns := setupRFC2136(t)
	seedRFC2136(t, dns, "*."+rfcZone+". 300 IN A 203.0.113.99")
	a, err := d.GetAgent("a1")
	if err != nil {
		t.Fatal(err)
	}
	a.PublicIP = "203.0.113.1"
	r.reconcileOneAgentDNS(context.Background(), a)
	if got := dns.Lookup(a.FQDN, "A"); !slices.Equal(got, []string{"203.0.113.1"}) {
		t.Errorf("anchor = %v, want 203.0.113.1", got)
	}
	if a.DNSError != "" {
		t.Errorf("dns_error = %q", a.DNSError)
	}
}

// TestRFC2136_takeoverSeesEveryRecord: the preview names every record that
// keeps the CNAME off the name, and the takeover removes them all.
func TestRFC2136_takeoverSeesEveryRecord(t *testing.T) {
	d, r, dns := setupRFC2136(t)
	ctx := context.Background()
	mail := "mail." + rfcZone + ". 300 IN "
	seedRFC2136(t, dns, mail+"A 203.0.113.99", mail+"MX 10 mx."+rfcZone+".",
		mail+`CAA 0 issue "ca.example.net"`, mail+`TXT "v=spf1" " -all"`)
	dom := addRFC2136Domain(t, d, "mail", "s1")

	plan, err := r.PreviewDomainDNSTakeover(ctx, dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	var types, ids []string
	for _, rec := range plan.Delete {
		types, ids = append(types, rec.Type), append(ids, rec.ID)
	}
	if len(types) != 4 || types[3] != "A" || !slices.Contains(types, "MX") || !slices.Contains(types, "CAA") {
		t.Fatalf("preview deletes %v, want MX, CAA and TXT, then A", types)
	}
	if _, err := r.TakeoverDomainDNS(ctx, dom.ID, ids); err != nil {
		t.Fatal(err)
	}
	if got := dns.Lookup("mail."+rfcZone, "CNAME"); !slices.Equal(got, []string{"edge1." + rfcZone}) {
		t.Errorf("CNAME = %v; server changes %v", got, dns.History())
	}
}

// TestRFC2136_takeoverRefusedChangesNothing: a key limited to the types
// NurProxy writes may not delete an MX. The takeover must find that out before
// it deleted the TXT or the address it could have deleted.
func TestRFC2136_takeoverRefusedChangesNothing(t *testing.T) {
	d, r, dns := setupRFC2136(t)
	mail := "mail." + rfcZone + ". 300 IN "
	seedRFC2136(t, dns, mail+"A 203.0.113.99", mail+`TXT "v=spf1 -all"`, mail+"MX 10 mx."+rfcZone+".")
	dns.LimitKey("nurproxy", "A", "AAAA", "CNAME", "TXT")
	before := len(dns.History())
	dom := addRFC2136Domain(t, d, "mail", "s1")
	_, err := r.TakeoverDomainDNS(context.Background(), dom.ID, nil)
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("err = %v, want the MX refused before anything changed", err)
	}
	if h := dns.History()[before:]; len(h) != 0 {
		t.Errorf("server changes %v, want none", h)
	}
}

// TestRFC2136_takeoverUnreadableRecord: a record that blocks the CNAME but is
// not returned to queries stops the takeover before it changes anything. The
// hidden address is what a delegated name with glue at the same name has.
func TestRFC2136_takeoverUnreadableRecord(t *testing.T) {
	for _, tc := range []struct{ hidden, other string }{
		{"MX", "A 203.0.113.99"},
		{"A", "NS ns1.example.net."},
		{"A", "TXT visible"},
		{"AAAA", "NS ns1.example.net."},
		{"TXT", "NS ns1.example.net."},
	} {
		t.Run(tc.hidden, func(t *testing.T) {
			d, r, dns := setupRFC2136(t)
			data := map[string]string{"MX": "10 mx.example.net.", "A": "203.0.113.9", "AAAA": "2001:db8::9", "TXT": "x"}[tc.hidden]
			mail := "mail." + rfcZone + ". 300 IN "
			seedRFC2136(t, dns, mail+tc.other, mail+tc.hidden+" "+data)
			dns.HideType(tc.hidden)
			before := len(dns.History())
			dom := addRFC2136Domain(t, d, "mail", "s1")
			_, err := r.TakeoverDomainDNS(context.Background(), dom.ID, nil)
			if !errors.Is(err, provider.ErrUnreadableRecords) {
				t.Errorf("err = %v, want ErrUnreadableRecords", err)
			}
			if h := dns.History()[before:]; len(h) != 0 {
				t.Errorf("server changes %v, want none", h)
			}
		})
	}
}

// TestRFC2136_domainBesideUnreadableRecord: the CNAME is not tried where a
// record that cannot be read takes the name, and the domain says so.
func TestRFC2136_domainBesideUnreadableRecord(t *testing.T) {
	d, r, dns := setupRFC2136(t)
	seedRFC2136(t, dns, "app."+rfcZone+". 300 IN TYPE65402 \\# 3 016100")
	dns.HideType("TYPE65402")
	dom := addRFC2136Domain(t, d, "app", "s1")
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.DNSError, "does not return to queries") {
		t.Errorf("dns_error = %q, want the unreadable record named", got.DNSError)
	}
}

// TestRFC2136_anchorBesideUnreadableRecord: an address may stand next to other
// types, so a record NurProxy cannot read neither keeps the anchor from being
// written nor from following a new address.
func TestRFC2136_anchorBesideUnreadableRecord(t *testing.T) {
	d, r, dns := setupRFC2136(t)
	ctx := context.Background()
	a, err := d.GetAgent("a1")
	if err != nil {
		t.Fatal(err)
	}
	a.DNSMode = models.DNSModeDDNS
	seedRFC2136(t, dns, a.FQDN+". 300 IN TYPE65402 \\# 3 016100")
	dns.HideType("TYPE65402")
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		a.PublicIP = ip
		r.reconcileOneAgentDNS(ctx, a)
		if got := dns.Lookup(a.FQDN, "A"); !slices.Equal(got, []string{ip}) {
			t.Errorf("anchor = %v, want %s", got, ip)
		}
	}
	if !anchorOf(a, "A").owned || a.DNSError != "" {
		t.Errorf("owned = %v, dns_error = %q, want owned without an error", anchorOf(a, "A").owned, a.DNSError)
	}
}
