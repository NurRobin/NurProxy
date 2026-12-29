package reconciler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// pushWithErrorPage seeds the golden nginx topology (helper enrolled), sets
// the global error page and the primary agent's ErrorPage capability, and
// returns the primary's push.
func pushWithErrorPage(t *testing.T, setting errorpage.Setting, capable bool) goldenPublish {
	t.Helper()
	return pushWithErrorPageSetup(t, setting, capable, nil)
}

// pushWithErrorPageSetup is pushWithErrorPage with a setup step (e.g. domain
// pages) that runs on the seeded database before the push.
func pushWithErrorPageSetup(t *testing.T, setting errorpage.Setting, capable bool, setup func(*db.DB)) goldenPublish {
	t.Helper()
	d, err := db.Open(":memory:", goldenKey("db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	seedDesiredStateFixture(t, d, "nginx", true)
	if err := d.UpdateAgentCapabilities(goldenPrimary, &models.ProxyCapabilities{
		ReverseProxy: true, WebSocket: true, ForceHTTPS: true, CustomHeaders: true, PathRewrite: true,
		IPFilter: true, RateLimit: true, CentralTLS: true, AccessLog: true, ErrorLogLevel: true, PathRoutes: true,
		ErrorPage: capable,
	}); err != nil {
		t.Fatal(err)
	}
	encoded, err := setting.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(errorpage.SettingKey, encoded); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(d)
	}
	authority, err := recoveryauth.New(goldenKey("authority")[:32])
	if err != nil {
		t.Fatal(err)
	}
	hub := newGoldenHub(goldenPrimary, goldenBackup)
	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)
	r.SetApplyAuthority(authority)
	if err := r.PushAgentRoutes(goldenPrimary); err != nil {
		t.Fatal(err)
	}
	pub, ok := hub.last(goldenPrimary)
	if !ok || pub.signed == nil {
		t.Fatalf("no signed push: %+v", pub)
	}
	return pub
}

func TestErrorPageReachesCapableAgentOnly(t *testing.T) {
	on := errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: "<p>down {env.HOME}</p>"}

	t.Run("capable agent", func(t *testing.T) {
		pub := pushWithErrorPage(t, on, true)
		page := on.Page()
		if len(pub.set.ErrorPages) != 1 || pub.set.ErrorPages[0] != *page {
			t.Fatalf("set pages = %+v, want the global page", pub.set.ErrorPages)
		}
		refs := 0
		for _, in := range pub.set.Intents {
			switch {
			case in.Route.IsRaw() && in.Route.ErrorPage != nil:
				t.Fatalf("raw route %s got an error page", in.Route.Host)
			case !in.Route.IsRaw() && (in.Route.ErrorPage == nil || in.Route.ErrorPage.Digest != page.Digest):
				t.Fatalf("route %s lacks the error page", in.Route.Host)
			case in.Route.ErrorPage != nil:
				refs++
			}
		}
		if refs == 0 {
			t.Fatal("no route refers to the page")
		}
		payload := pub.signed.Envelope.Payload
		if len(payload.ErrorPages) != 1 || payload.ErrorPages[0] != *page {
			t.Fatalf("signed intent pages = %+v", payload.ErrorPages)
		}
		envelope := helperprotocol.ManagedIntentSetEnvelope{IntentSet: pub.set, Intent: *pub.signed}
		if err := envelope.Validate(); err != nil {
			t.Fatalf("managed envelope with error pages does not validate: %v", err)
		}
	})

	// A helper that predates error pages decodes strictly: neither the set
	// nor the signed intent may name them.
	t.Run("agent without the capability", func(t *testing.T) {
		pub := pushWithErrorPage(t, on, false)
		assertNoErrorPage(t, pub)
	})

	t.Run("setting off", func(t *testing.T) {
		pub := pushWithErrorPage(t, errorpage.Setting{Mode: errorpage.ModeCustom, HTML: "<p>kept</p>"}, true)
		assertNoErrorPage(t, pub)
	})
}

func assertNoErrorPage(t *testing.T, pub goldenPublish) {
	t.Helper()
	set, err := json.Marshal(pub.set)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(pub.signed.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{"intent set": string(set), "signed intent": string(signed)} {
		if strings.Contains(raw, "error_page") || strings.Contains(raw, "ErrorPage") {
			t.Fatalf("%s names an error page: %s", name, raw)
		}
	}
}

// TestErrorPageChangeChangesRevision: editing the page must reach agents
// whose routes are otherwise unchanged.
func TestErrorPageChangeChangesRevision(t *testing.T) {
	a := pushWithErrorPage(t, errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: "<p>a</p>"}, true)
	b := pushWithErrorPage(t, errorpage.Setting{Enabled: true, Mode: errorpage.ModeCustom, HTML: "<p>b</p>"}, true)
	if a.signed.Envelope.Payload.DesiredStateRevision == b.signed.Envelope.Payload.DesiredStateRevision {
		t.Fatal("a different error page kept the desired-state revision")
	}
}
