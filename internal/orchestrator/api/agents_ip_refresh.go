package api

import (
	"net/http"
	"net/netip"
	"slices"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ddnsIPRefreshSeconds is how often a DDNS agent whose address this
// orchestrator cannot see is asked to look its public address up again. The
// agent's own default is five minutes.
const ddnsIPRefreshSeconds = 60

// cgnat is the shared address space of carrier-grade NAT (RFC 6598). netip
// does not count it as private, but it is no public address either.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicPeer returns the transport peer of r when it is a public address.
// X-Forwarded-For is never trusted here: behind a reverse proxy the peer is
// the proxy, and the agent then falls back to the shorter lookup interval.
func publicPeer(r *http.Request) (netip.Addr, bool) {
	a, ok := parseAddr(clientIP(r))
	if !ok || !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) {
		return netip.Addr{}, false
	}
	return a, true
}

// agentDNSReconciler is implemented by the reconciler wired in as DNS
// takeover: it runs the anchor phase for one agent on demand.
type agentDNSReconciler interface {
	ReconcileAgentDNSNow(agentID string)
}

// triggerAgentDNS updates the agent's anchor in the background after a
// heartbeat changed its address, instead of at the next cycle. Best-effort:
// the periodic cycle is the backstop.
func (s *Server) triggerAgentDNS(agentID string) {
	rec, ok := s.takeover.(agentDNSReconciler)
	if !ok {
		return
	}
	go rec.ReconcileAgentDNSNow(agentID)
}

// ddnsAddressCheck decides, for a heartbeat of a DDNS agent that announced
// models.AgentFeatureIPRefresh, how the agent learns of an address change
// fast:
//   - The orchestrator sees the agent from a public address that differs from
//     the stored one of that family: an "ip_refresh" event makes the agent look
//     its address up now. It is sent once per peer address, so an agent whose
//     lookup keeps disagreeing with the peer (several uplinks) is not asked on
//     every beat.
//   - The peer is not public (same LAN, VPN, reverse proxy): the answer asks
//     for a lookup every ddnsIPRefreshSeconds (returned as > 0).
//
// Other agents get neither, so the lookup savings of the default interval stay.
func (s *Server) ddnsAddressCheck(r *http.Request, agent *models.Agent, features []string) int {
	if agent.DNSMode != models.DNSModeDDNS || !slices.Contains(features, models.AgentFeatureIPRefresh) {
		s.ipRefreshPeers.Delete(agent.ID)
		return 0
	}
	peer, ok := publicPeer(r)
	if !ok {
		s.ipRefreshPeers.Delete(agent.ID)
		return ddnsIPRefreshSeconds
	}
	stored := agent.PublicIP
	if peer.Is6() {
		stored = agent.PublicIP6
	}
	if stored == "" || stored == peer.String() {
		s.ipRefreshPeers.Store(agent.ID, peer)
		return 0
	}
	if last, seen := s.ipRefreshPeers.Swap(agent.ID, peer); seen && last.(netip.Addr) == peer {
		return 0
	}
	s.publishFeatureEvent(agent.ID, models.AgentFeatureIPRefresh, agenthub.EventIPRefresh)
	return 0
}
