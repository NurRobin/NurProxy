package reconciler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// pushProxied seeds the golden nginx topology (helper enrolled), marks every
// domain of the primary agent as Cloudflare-proxied, sets the agent's
// ClientIPHeader capability and returns the primary's push.
func pushProxied(t *testing.T, capable bool) goldenPublish {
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
		ClientIPHeader: capable,
	}); err != nil {
		t.Fatal(err)
	}
	doms, err := d.ListDomainsByAgent(goldenPrimary)
	if err != nil {
		t.Fatal(err)
	}
	proxied := true
	for i := range doms {
		if doms[i].Status == models.DomainStatusDeleting {
			continue
		}
		doms[i].Proxied = &proxied
		if err := d.UpdateDomain(&doms[i]); err != nil {
			t.Fatal(err)
		}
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

func TestClientIPReachesCapableAgentOnly(t *testing.T) {
	t.Run("capable agent", func(t *testing.T) {
		pub := pushProxied(t, true)
		structured := 0
		for _, in := range pub.set.Intents {
			if in.Route.IsRaw() {
				continue
			}
			structured++
			if in.Route.ClientIP == nil || in.Route.ClientIP.Source != proxymodel.ClientIPSourceCloudflare {
				t.Fatalf("proxied route %s lacks the Cloudflare client IP source: %+v", in.Route.Host, in.Route.ClientIP)
			}
		}
		if structured == 0 {
			t.Fatal("no structured route in the push")
		}
		envelope := helperprotocol.ManagedIntentSetEnvelope{IntentSet: pub.set, Intent: *pub.signed}
		if err := envelope.Validate(); err != nil {
			t.Fatalf("managed envelope with ClientIP does not validate: %v", err)
		}
	})

	// A helper that predates ClientIP decodes strictly, and the agent's
	// proxy may lack the module: neither the set nor the signed intent may
	// carry the field.
	t.Run("agent without the capability", func(t *testing.T) {
		pub := pushProxied(t, false)
		set, err := json.Marshal(pub.set)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := json.Marshal(pub.signed.Envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string]string{"intent set": string(set), "signed intent": string(signed)} {
			if strings.Contains(raw, "ClientIP") || strings.Contains(raw, "client_ip") {
				t.Fatalf("%s names a client IP source: %s", name, raw)
			}
		}
	})
}
