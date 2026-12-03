package models

import "time"

// AgentFeatureTunnelCloudflared: the agent found a cloudflared binary and can
// run a Cloudflare tunnel connector on a "tunnel" stream event (payload
// TunnelAssignment), reporting its state in the heartbeat field "tunnel"
// (TunnelReport). An agent without it cannot be a tunnel edge.
const AgentFeatureTunnelCloudflared = "tunnel_cloudflared"

// TunnelProvider is a tunnel access: the operator's credentials for one
// tunnel type (internal/tunnel), kept apart from the DNS providers.
type TunnelProvider struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	Config    string    `json:"-"` // encrypted at rest, never in API responses
	CreatedAt time.Time `json:"created_at"`
}

// Tunnel states the orchestrator stores per agent tunnel.
const (
	// AgentTunnelPending: assigned, not yet created at the provider.
	AgentTunnelPending = "pending"
	// AgentTunnelActive: the connector is connected and serving.
	AgentTunnelActive = "active"
	// AgentTunnelDegraded: serving, but not as it should (fewer connections).
	AgentTunnelDegraded = "degraded"
	// AgentTunnelDown: created, but no connector is connected.
	AgentTunnelDown = "down"
	// AgentTunnelError: creating or configuring it failed; StatusDetail says
	// why.
	AgentTunnelError = "error"
)

// AgentTunnel is the tunnel of one tunnel edge.
type AgentTunnel struct {
	AgentID          string `json:"agent_id"`
	TunnelProviderID string `json:"tunnel_provider_id"`
	// ExternalID is the provider's tunnel ID, empty until it is created.
	ExternalID string `json:"external_id"`
	// Target is the DNS name the edge's domains point at.
	Target string `json:"target"`
	// Token is the connector token: encrypted at rest, never in API
	// responses, only sent to the agent in a TunnelAssignment.
	Token        string    `json:"-"`
	Status       string    `json:"status"`
	StatusDetail string    `json:"status_detail"`
	Connections  int       `json:"connections"`
	StatusAt     time.Time `json:"status_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// TunnelAssignment is the payload of the "tunnel" stream event. The
// orchestrator sends it on connect and whenever it changes, only to an agent
// that announced the Connector feature of Type. An assignment with an empty
// Type tells the agent to stop its connector.
type TunnelAssignment struct {
	// Type is the tunnel type (tunnel.Info.ID), for example "cloudflare".
	Type string `json:"type"`
	// TunnelID is the provider's tunnel ID.
	TunnelID string `json:"tunnel_id,omitempty"`
	// Token is the connector token. The agent keeps it encrypted and hands
	// it to the connector through the environment, never as an argument.
	Token string `json:"token,omitempty"`
}

// Connector states an agent reports in TunnelReport.State.
const (
	TunnelConnectorStarting  = "starting"
	TunnelConnectorConnected = "connected"
	TunnelConnectorDegraded  = "degraded"
	TunnelConnectorDown      = "down"
	TunnelConnectorStopped   = "stopped"
)

// TunnelReport is the heartbeat field "tunnel": what the agent's connector is
// doing. Absent when the agent runs no connector.
type TunnelReport struct {
	Type        string `json:"type"`
	TunnelID    string `json:"tunnel_id,omitempty"`
	State       string `json:"state"`
	Connections int    `json:"connections"`
	Version     string `json:"version,omitempty"`
	Error       string `json:"error,omitempty"`
}
