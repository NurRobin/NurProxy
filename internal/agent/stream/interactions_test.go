package stream

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// serverBackend is a recordingCaddy that keeps the routes and the client
// address sources it was given.
type serverBackend struct {
	recordingCaddy
	added   []string
	sources []proxymodel.ClientIPSource
}

func (b *serverBackend) AddRoute(_ context.Context, route json.RawMessage) error {
	var r struct {
		ID string `json:"@id"`
	}
	if err := json.Unmarshal(route, &r); err != nil {
		return err
	}
	b.added = append(b.added, r.ID)
	return nil
}

func (b *serverBackend) EnsureServerClientIP(_ context.Context, routes []proxymodel.Route) error {
	b.sources = nil
	for _, r := range routes {
		if r.ClientIP != nil {
			b.sources = append(b.sources, r.ClientIP.Source)
		}
	}
	return nil
}

// ackURL is an orchestrator that only takes apply-ACKs.
func ackURL(t *testing.T) string {
	ts, _ := ackSink(t)
	return ts.URL
}

func rawIntent(host string, policy proxymodel.TLSPolicy) proxymodel.RouteIntent {
	return proxymodel.RouteIntent{ArtifactID: "dom-" + host, Backend: "caddy", Route: proxymodel.Route{
		Host: host,
		TLS:  proxymodel.TLSConfig{Policy: policy},
		Raw:  proxymodel.RawConfig{Backend: "caddy", Content: "{}"},
	}}
}

// TestApplyIntents_rawRouteKeepsItsCertificate: a Caddy route cannot load a
// certificate itself, so a raw host needs its TLS intent like any other.
func TestApplyIntents_rawRouteKeepsItsCertificate(t *testing.T) {
	be := &serverBackend{}
	c := New(ackURL(t), "agent-1", "tok", be, health.New())
	c.applyIntents(context.Background(), proxymodel.IntentSet{
		Intents: []proxymodel.RouteIntent{
			rawIntent("central.example.com", proxymodel.TLSPolicyCentral),
			rawIntent("acme.example.com", proxymodel.TLSPolicySelfACME),
			rawIntent("off.example.com", proxymodel.TLSPolicyOff),
			// An older orchestrator names no policy for a raw route.
			rawIntent("old-cert.example.com", ""),
			rawIntent("old-none.example.com", ""),
		},
		Certs: []proxymodel.CertBundle{{Host: "old-cert.example.com", CertPEM: "cert", KeyPEM: "key"}},
	})
	want := [][]proxy.TLSIntent{{
		{Host: "central.example.com", Policy: proxymodel.TLSPolicyCentral},
		{Host: "acme.example.com", Policy: proxymodel.TLSPolicySelfACME},
		{Host: "off.example.com", Policy: proxymodel.TLSPolicyOff},
		{Host: "old-cert.example.com", Policy: proxymodel.TLSPolicyCentral},
	}}
	if !reflect.DeepEqual(be.tls, want) {
		t.Fatalf("tls intents = %+v, want %+v", be.tls, want)
	}
}

// TestApplyIntents_serverSettingsDefeatSuppression: the client address source
// and a raw route's TLS policy only show on the server, never in a route's
// content, so the content alone must not suppress the apply.
func TestApplyIntents_serverSettingsDefeatSuppression(t *testing.T) {
	be := &serverBackend{}
	c := New(ackURL(t), "agent-1", "tok", be, health.New())
	push := func(source proxymodel.ClientIPSource, policy proxymodel.TLSPolicy) {
		in := rawIntent("app.example.com", policy)
		in.Route.ClientIP = &proxymodel.ClientIP{Source: source}
		c.applyIntents(context.Background(), proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{in}})
	}
	push(proxymodel.ClientIPSourceCloudflare, proxymodel.TLSPolicyCentral)
	push(proxymodel.ClientIPSourceTunnel, proxymodel.TLSPolicyCentral)
	if want := []proxymodel.ClientIPSource{proxymodel.ClientIPSourceTunnel}; !reflect.DeepEqual(be.sources, want) {
		t.Errorf("client address source = %v after the change, want %v", be.sources, want)
	}
	push(proxymodel.ClientIPSourceTunnel, proxymodel.TLSPolicyOff)
	if got := be.tls[len(be.tls)-1]; len(got) != 1 || got[0].Policy != proxymodel.TLSPolicyOff {
		t.Errorf("tls intents = %+v after the change, want off", got)
	}
	applies := len(be.added)
	push(proxymodel.ClientIPSourceTunnel, proxymodel.TLSPolicyOff)
	if len(be.added) != applies {
		t.Error("an unchanged set was applied again")
	}
}

// TestApplyIntents_catchAllRoutesLast: Caddy serves the first matching route,
// and the orchestrator orders intents by artifact ID.
func TestApplyIntents_catchAllRoutesLast(t *testing.T) {
	be := &serverBackend{}
	c := New(ackURL(t), "agent-1", "tok", be, health.New())
	c.applyIntents(context.Background(), proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{
		builtinIntent("*.example.com"), builtinIntent("app.example.com"), builtinIntent("*.a.example.com"), builtinIntent("api.example.com"),
	}})
	want := []string{"app.example.com", "api.example.com", "*.example.com", "*.a.example.com"}
	if !reflect.DeepEqual(be.added, want) {
		t.Fatalf("routes added in order %v, want %v", be.added, want)
	}
}
