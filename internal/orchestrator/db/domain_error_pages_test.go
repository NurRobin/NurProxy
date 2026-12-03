package db

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestValidateDomainErrorPageHTML(t *testing.T) {
	for _, tc := range []struct {
		name string
		html string
		ok   bool
	}{
		{"page", "<p>down</p>", true},
		{"at the limit", strings.Repeat("a", proxymodel.MaxErrorPageBytes), true},
		{"over the limit", strings.Repeat("a", proxymodel.MaxErrorPageBytes+1), false},
		{"blank", " \n", false},
		{"not utf-8", "<p>\xff</p>", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateDomainErrorPageHTML(tc.html); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func TestDomainErrorPagesStore(t *testing.T) {
	d := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(d.CreateProvider(&models.Provider{ID: "p", Type: "mock", Name: "p", Config: `{}`}))
	must(d.CreateZone(&models.Zone{ID: "z", ProviderID: "p", ExternalID: "x", Name: "example.com"}))
	for _, id := range []string{"a1", "a2"} {
		must(d.CreateAgent(&models.Agent{ID: id, Name: id, FQDN: id + ".example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}))
		must(d.AddAgentZone(id, "z"))
		must(d.CreateServer(&models.Server{ID: "s-" + id, AgentID: id, Name: id, Address: "10.0.0.1"}))
	}
	dom := &models.Domain{Subdomain: "app", ZoneID: "z", ServerID: "s-a1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	must(d.CreateDomain(dom))
	other := &models.Domain{Subdomain: "other", ZoneID: "z", ServerID: "s-a1", Port: 81, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	must(d.CreateDomain(other))

	if _, _, err := d.DomainErrorPage(dom.ID); !errors.Is(err, ErrNoDomainErrorPage) {
		t.Fatalf("no page yet: %v", err)
	}
	if _, err := d.SetDomainErrorPage(dom.ID, ""); err == nil {
		t.Fatal("empty page stored")
	}
	info, err := d.SetDomainErrorPage(dom.ID, "<p>one</p>")
	must(err)
	if info.Size != len("<p>one</p>") || info.Digest != proxymodel.ErrorPageDigest("<p>one</p>") {
		t.Fatalf("info = %+v", info)
	}
	info, err = d.SetDomainErrorPage(dom.ID, "<p>two</p>")
	must(err)
	page, _, err := d.DomainErrorPage(dom.ID)
	must(err)
	if page.HTML != "<p>two</p>" || page.Digest != info.Digest {
		t.Fatalf("page = %+v", page)
	}

	doms := []models.Domain{*dom, *other}
	must(d.FillDomainErrorPages(doms))
	if doms[0].ErrorPage == nil || doms[0].ErrorPage.Digest != info.Digest || doms[1].ErrorPage != nil {
		t.Fatalf("filled = %+v / %+v", doms[0].ErrorPage, doms[1].ErrorPage)
	}

	// A backup agent serves the domain too and counts its page.
	_, err = d.SetDomainBackups(dom.ID, []string{"s-a2"}, time.Now())
	must(err)
	agents, err := d.AgentsServingDomain(dom.ID)
	must(err)
	slices.Sort(agents)
	if !slices.Equal(agents, []string{"a1", "a2"}) {
		t.Fatalf("agents = %v", agents)
	}
	sizes, err := d.AgentDomainErrorPageSizes("a2")
	must(err)
	if len(sizes) != 1 || sizes[dom.ID].Digest != info.Digest {
		t.Fatalf("a2 sizes = %+v", sizes)
	}
	snap, err := d.LoadAgentPushSnapshot("a2")
	must(err)
	if p, ok := snap.DomainErrorPages[dom.ID]; !ok || p.HTML != "<p>two</p>" {
		t.Fatalf("standby snapshot pages = %+v", snap.DomainErrorPages)
	}
	if _, ok := snap.ErrorPageByDigest(info.Digest); !ok {
		t.Fatal("ErrorPageByDigest misses the domain page")
	}

	removed, err := d.DeleteDomainErrorPage(dom.ID)
	must(err)
	if !removed {
		t.Fatal("delete reported nothing removed")
	}
	if removed, _ = d.DeleteDomainErrorPage(dom.ID); removed {
		t.Fatal("second delete reported a removal")
	}
}
