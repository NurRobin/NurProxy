package stream

import (
	"context"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// clientIPBackend is an orderingBackend that also keeps the client address
// settings on the server, like the built-in Caddy.
type clientIPBackend struct {
	orderingBackend
	routes []proxymodel.Route
}

func (b *clientIPBackend) EnsureServerClientIP(ctx context.Context, routes []proxymodel.Route) error {
	b.calls = append(b.calls, "clientip")
	b.routes = routes
	return nil
}

// TestApplyIntents_serverClientIPBeforeRoutes: a backend that keeps
// trusted proxies on the server gets every route of the push before the
// routes are added, so the first request already resolves the visitor.
func TestApplyIntents_serverClientIPBeforeRoutes(t *testing.T) {
	be := &clientIPBackend{}
	c := New("http://unused", "agent-1", "tok", be, health.New())
	set := proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{
		{ArtifactID: "dom-1", Backend: "caddy", Route: proxymodel.Route{Host: "a.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.1", Port: 80}}},
		{ArtifactID: "dom-2", Backend: "caddy", Route: proxymodel.Route{Host: "b.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.1", Port: 80}, ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}}},
	}}
	c.applyIntents(context.Background(), set)

	clientIP, apply := -1, -1
	for i, call := range be.calls {
		if call == "clientip" && clientIP == -1 {
			clientIP = i
		}
		if call == "apply" && apply == -1 {
			apply = i
		}
	}
	if clientIP == -1 || apply == -1 || clientIP > apply {
		t.Fatalf("calls = %v, want clientip before the first route apply", be.calls)
	}
	if len(be.routes) != 2 || be.routes[1].ClientIP == nil {
		t.Fatalf("routes handed over = %+v", be.routes)
	}
}
