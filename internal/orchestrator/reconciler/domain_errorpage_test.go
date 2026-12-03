package reconciler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// structuredPrimaryDomains returns the primary agent's domains whose route is
// rendered from the model (not a manual raw artifact) and not cert-only.
func structuredPrimaryDomains(t *testing.T, d *db.DB) []models.Domain {
	t.Helper()
	doms, err := d.ListDomainsByAgent(goldenPrimary)
	if err != nil {
		t.Fatal(err)
	}
	var out []models.Domain
	for _, dom := range doms {
		if dom.CertOnly || dom.Status == models.DomainStatusDeleting {
			continue
		}
		if art, err := d.GetConfigArtifact(artifactIDForDomain(dom.ID)); err == nil && art.Source == models.ArtifactSourceManual {
			continue
		}
		out = append(out, dom)
	}
	if len(out) < 2 {
		t.Fatalf("fixture has %d structured domains on the primary, want at least 2", len(out))
	}
	return out
}

func routeRefs(set proxymodel.IntentSet) map[string]string {
	refs := map[string]string{}
	for _, in := range set.Intents {
		if in.Route.ErrorPage != nil {
			refs[in.Route.Host] = in.Route.ErrorPage.Digest
		}
	}
	return refs
}

func TestDomainErrorPageReplacesGlobalPage(t *testing.T) {
	global := errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: "<p>global</p>"}
	const own = "<p>own page {env.HOME}</p>"
	var hosts []string
	pub := pushWithErrorPageSetup(t, global, true, func(d *db.DB) {
		doms := structuredPrimaryDomains(t, d)
		if _, err := d.SetDomainErrorPage(doms[0].ID, own); err != nil {
			t.Fatal(err)
		}
		zone, _ := d.GetZone(doms[0].ZoneID)
		hosts = append(hosts, doms[0].FQDN(zone.Name))
	})
	ownDigest := proxymodel.ErrorPageDigest(own)
	globalDigest := global.Page().Digest
	refs := routeRefs(pub.set)
	if refs[hosts[0]] != ownDigest {
		t.Fatalf("%s refers to %q, want its own page", hosts[0], refs[hosts[0]])
	}
	others := 0
	for host, digest := range refs {
		if host != hosts[0] {
			others++
			if digest != globalDigest {
				t.Fatalf("%s refers to %q, want the global page", host, digest)
			}
		}
	}
	if others == 0 {
		t.Fatal("no other route shows the global page")
	}
	if len(pub.set.ErrorPages) != 2 {
		t.Fatalf("push carries %d pages, want own + global", len(pub.set.ErrorPages))
	}
	envelope := helperprotocol.ManagedIntentSetEnvelope{IntentSet: pub.set, Intent: *pub.signed}
	if err := envelope.Validate(); err != nil {
		t.Fatalf("managed envelope does not validate: %v", err)
	}

	t.Run("global page off", func(t *testing.T) {
		pub := pushWithErrorPageSetup(t, errorpage.Setting{Mode: errorpage.ModeBuiltin}, true, func(d *db.DB) {
			if _, err := d.SetDomainErrorPage(structuredPrimaryDomains(t, d)[0].ID, own); err != nil {
				t.Fatal(err)
			}
		})
		refs := routeRefs(pub.set)
		if len(refs) != 1 || len(pub.set.ErrorPages) != 1 || pub.set.ErrorPages[0].Digest != ownDigest {
			t.Fatalf("refs %v, pages %d: want only the domain's own page", refs, len(pub.set.ErrorPages))
		}
	})

	t.Run("agent without the capability", func(t *testing.T) {
		pub := pushWithErrorPageSetup(t, global, false, func(d *db.DB) {
			if _, err := d.SetDomainErrorPage(structuredPrimaryDomains(t, d)[0].ID, own); err != nil {
				t.Fatal(err)
			}
		})
		assertNoErrorPage(t, pub)
	})
}

// TestDomainErrorPageSharedOnce: domains with the same own page share one
// page in the push (and so one file on the agent).
func TestDomainErrorPageSharedOnce(t *testing.T) {
	const shared = "<p>shared</p>"
	pub := pushWithErrorPageSetup(t, errorpage.Setting{Mode: errorpage.ModeBuiltin}, true, func(d *db.DB) {
		for _, dom := range structuredPrimaryDomains(t, d) {
			if _, err := d.SetDomainErrorPage(dom.ID, shared); err != nil {
				t.Fatal(err)
			}
		}
	})
	refs := routeRefs(pub.set)
	if len(refs) < 2 {
		t.Fatalf("refs = %v, want every structured route", refs)
	}
	if len(pub.set.ErrorPages) != 1 || pub.set.ErrorPages[0].HTML != shared {
		t.Fatalf("push carries %d pages, want the shared page once", len(pub.set.ErrorPages))
	}
}

// TestDomainErrorPagesStayWithinPushBudget: many domains, each with its own
// 64 KiB page, must not grow a push past proxymodel.MaxErrorPagesBytes (the
// set would fail validation and the helper's rollback snapshot would grow
// with it, KN-5278). Domains whose page does not fit show the global page.
func TestDomainErrorPagesStayWithinPushBudget(t *testing.T) {
	global := errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: "<p>global</p>"}
	globalDigest := global.Page().Digest
	const extra = 40
	pub := pushWithErrorPageSetup(t, global, true, func(d *db.DB) {
		for i := range extra {
			dom := models.Domain{
				Subdomain: fmt.Sprintf("page%02d", i), ZoneID: "zone-com", ServerID: "srv-a1", Port: 8000 + i,
				Status: models.DomainStatusActive, SSLMode: models.SSLModeAuto,
			}
			if err := d.CreateDomain(&dom); err != nil {
				t.Fatal(err)
			}
			html := fmt.Sprintf("<!doctype html><p>%02d</p>", i) + strings.Repeat("x", proxymodel.MaxErrorPageBytes-24)
			if _, err := d.SetDomainErrorPage(dom.ID, html); err != nil {
				t.Fatal(err)
			}
		}
	})
	total := 0
	for _, p := range pub.set.ErrorPages {
		total += len(p.HTML)
	}
	if total > proxymodel.MaxErrorPagesBytes {
		t.Fatalf("push carries %d bytes of pages, want at most %d", total, proxymodel.MaxErrorPagesBytes)
	}
	if err := pub.set.Validate(); err != nil {
		t.Fatalf("intent set does not validate: %v", err)
	}
	envelope := helperprotocol.ManagedIntentSetEnvelope{IntentSet: pub.set, Intent: *pub.signed}
	if err := envelope.Validate(); err != nil {
		t.Fatalf("managed envelope does not validate: %v", err)
	}
	own, fallback := 0, 0
	for host, digest := range routeRefs(pub.set) {
		if !strings.HasPrefix(host, "page") {
			continue
		}
		if digest == globalDigest {
			fallback++
		} else {
			own++
		}
	}
	// 1 MiB minus the global page holds 15 pages of almost 64 KiB.
	if own != 15 || fallback != extra-15 {
		t.Fatalf("own pages %d, global fallback %d; want 15 and %d", own, fallback, extra-15)
	}
}
