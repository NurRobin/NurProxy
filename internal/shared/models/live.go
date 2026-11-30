package models

import "time"

// Agent features announced in the heartbeat. The orchestrator only asks an
// agent for something it has announced, so an older agent is never sent a
// request it would silently drop.
const (
	// AgentFeatureBackendProbes: the agent probes the backends it is told
	// about and reports the results.
	AgentFeatureBackendProbes = "backend_probes"
	// AgentFeatureProxyRestart: the agent restarts its built-in proxy on a
	// "proxy_restart" stream event and retries a failed start by itself.
	AgentFeatureProxyRestart = "proxy_restart"
)

// ProbeTarget is one backend the orchestrator asks an agent to check: a
// server's address and a port some domain or path route sends traffic to.
type ProbeTarget struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// BackendProbe is the agent's latest check of one ProbeTarget: could it open
// a TCP connection from where the proxy runs.
type BackendProbe struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	OK      bool   `json:"ok"`
	// Since is when the current result (reachable or not) was first seen.
	Since     *time.Time `json:"since,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
	// Error is why the connection failed; empty when OK.
	Error string `json:"error,omitempty"`
}

// ServerProbe is a BackendProbe as a server's entry in the API shows it: the
// address is the server's own, so only the port is named.
type ServerProbe struct {
	Port      int        `json:"port"`
	OK        bool       `json:"ok"`
	Since     *time.Time `json:"since,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
	Error     string     `json:"error,omitempty"`
}

// ProxyRetry is reported while an agent's built-in proxy is down and the
// agent keeps trying to start it.
type ProxyRetry struct {
	// Attempts is how many starts have failed in a row.
	Attempts int `json:"attempts"`
	// NextAt is when the next start is tried.
	NextAt *time.Time `json:"next_at,omitempty"`
	// LastError is why the last start failed.
	LastError string `json:"last_error,omitempty"`
}
