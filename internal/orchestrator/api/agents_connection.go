package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// agentConnection is the stream state GET /agents reports per agent.
type agentConnection struct {
	StreamConnected bool `json:"stream_connected"`
	// Since is when the stream came up while connected, and when it went
	// down (or the orchestrator started) while not.
	Since time.Time `json:"since"`
	// LastAckAt is when the agent last showed it runs its desired routes.
	LastAckAt     *time.Time `json:"last_ack_at,omitempty"`
	Reconnects24h int        `json:"reconnects_24h"`
	// ReconnectsSince is set while the orchestrator has run for less than
	// 24 h: reconnects_24h only covers the time since then.
	ReconnectsSince *time.Time `json:"reconnects_since,omitempty"`
	Family          string     `json:"family,omitempty"`
	ViaProxy        bool       `json:"via_proxy"`
}

// connectionOf returns agent a's stream state, or nil when there is nothing
// to report (no hub, or a pending agent that cannot open a stream yet).
func (s *Server) connectionOf(a models.Agent) *agentConnection {
	if s.hub == nil || a.Status == models.AgentStatusPending {
		return nil
	}
	st := s.hub.Connection(a.ID)
	c := &agentConnection{
		StreamConnected: st.Connected,
		Since:           st.Since.UTC(),
		Reconnects24h:   st.Reconnects,
		Family:          st.Origin.Family,
		ViaProxy:        st.Origin.ViaProxy,
	}
	if !st.CountingSince.IsZero() {
		v := st.CountingSince.UTC()
		c.ReconnectsSince = &v
	}
	if t, ok := s.pusher.(routeSyncTracker); ok {
		if at := t.RoutesConfirmedAt(a.ID); !at.IsZero() {
			v := at.UTC()
			c.LastAckAt = &v
		}
	}
	return c
}

// streamOrigin says where an agent's stream came from, for display only:
// rate limits and every other decision keep using the transport peer
// (clientIP). A stream counts as proxied when the peer is a loopback or
// private address and the request carries X-Forwarded-For; the family is
// then the one of the address the proxy appended last.
func streamOrigin(r *http.Request) agenthub.Origin {
	peer, ok := parseAddr(clientIP(r))
	if !ok {
		return agenthub.Origin{}
	}
	o := agenthub.Origin{Family: family(peer)}
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff == "" || (!peer.IsLoopback() && !peer.IsPrivate()) {
		return o
	}
	o.ViaProxy = true
	hops := strings.Split(xff, ",")
	if last, ok := parseAddr(strings.TrimSpace(hops[len(hops)-1])); ok {
		o.Family = family(last)
	}
	return o
}

func parseAddr(s string) (netip.Addr, bool) {
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ipv4"
	}
	return "ipv6"
}
