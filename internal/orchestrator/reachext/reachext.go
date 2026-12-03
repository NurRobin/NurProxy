// Package reachext checks from outside, through a public check service,
// whether a TCP connection to an edge's port 80 or 443 succeeds. It is the
// third vantage of the reachability check (REQ-769) besides a peer agent and
// the orchestrator, and it only runs when an operator asks for it: the
// service learns the edge's public address and ports.
//
// A Service only ever gets an address the caller has already found public
// (reach.Eligible) and a port of 80 or 443. It never sees a host name, a
// probe nonce or anything else about the agent.
package reachext

import (
	"context"
	"net/netip"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// Service is one external check service.
type Service interface {
	// Name is what the operator is shown ("check-host.net").
	Name() string
	// Vantage is stored with each row ("external:check-host"); it starts
	// with models.ReachVantageExternalPrefix.
	Vantage() string
	// Supports reports whether the service can check an address family
	// ("v4" or "v6").
	Supports(family string) bool
	// CheckTCP tries a TCP connection to addr:port from the service's nodes.
	CheckTCP(ctx context.Context, addr netip.Addr, port int) reach.Result
}

// Unsupported is the result for a family the service cannot check.
func Unsupported(svc Service, family string) reach.Result {
	name := "IPv4"
	if family == "v6" {
		name = "IPv6"
	}
	return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseExternalUnsupported,
		Detail: svc.Name() + " does not check " + name + " addresses"}
}

// Simulated stands in for a service in dry-run: it reports every port of a
// supported family as open and never touches the network.
type Simulated struct{ Service }

// CheckTCP implements Service without a network call.
func (s Simulated) CheckTCP(_ context.Context, _ netip.Addr, _ int) reach.Result {
	return reach.Result{State: models.ReachReachable, Cause: models.ReachCauseTCPOpen,
		Detail: s.Name() + " connected (simulated)"}
}
