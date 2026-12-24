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
	// AgentFeatureRecoveryWake: the agent fetches its recovery plans on a
	// "recovery_wake" stream event instead of polling every few seconds.
	AgentFeatureRecoveryWake = "recovery_wake"
	// AgentFeatureDetectNow: the agent refreshes its cached proxy detection on
	// a "detect_now" stream event.
	AgentFeatureDetectNow = "detect_now"
	// AgentFeatureDesiredRevision: the agent reads the revision of a pushed
	// desired state (the SSE "id:" line), returns it in the apply-ACK and
	// reports the last cleanly applied one, with a resync request when it sees
	// local divergence, in every heartbeat. The orchestrator then pushes only
	// on change instead of every reconcile cycle.
	AgentFeatureDesiredRevision = "desired_revision"
	// AgentFeatureIPRefresh: the agent looks its public address up again on
	// an "ip_refresh" stream event and follows "ip_refresh_seconds" in the
	// heartbeat answer as its lookup interval.
	AgentFeatureIPRefresh = "ip_refresh"
	// AgentFeatureOfflineStart: after a restart the agent serves its stored
	// last applied state before it reaches the orchestrator, and reports a
	// start without the orchestrator once in offline_start.
	AgentFeatureOfflineStart = "offline_start"
	// AgentFeatureInstance: the agent names its instance in every heartbeat
	// and leaves the name out only for the default instance. Without it an
	// empty instance says nothing: an older agent never reports one.
	AgentFeatureInstance = "instance"
)

// OfflineStart is the heartbeat report of an agent that started from its
// stored state while the orchestrator was unreachable: since when it served
// that state and for how many seconds it did so before it reached the
// orchestrator again.
type OfflineStart struct {
	Since         time.Time `json:"since"`
	ServedSeconds int64     `json:"served_seconds"`
}

// OfflineStartNotice is an agent's last OfflineStart report as the
// orchestrator shows it, with when the report arrived (the reconnect).
type OfflineStartNotice struct {
	OfflineStart
	ReportedAt time.Time `json:"reported_at"`
}

// AgentSyncReport is the desired-state part of an agent's heartbeat: the
// features it announced, the revision it last applied cleanly, and whether it
// asks for a full push because it saw local divergence.
type AgentSyncReport struct {
	Features        []string
	AppliedRevision string
	Resync          bool
	ResyncReason    string
}

// OrchestratorFeatures returns the features the orchestrator announces in its
// heartbeat answer. An agent only relies on a stream event the orchestrator
// has announced and keeps its older polling otherwise.
func OrchestratorFeatures() []string {
	return []string{AgentFeatureRecoveryWake, AgentFeatureDetectNow}
}

// StreamIDHeader is the response header with which the orchestrator names
// one agent stream. The agent echoes the ID in AgentStreamReport, so both
// sides can tell whether they mean the same connection without comparing
// clocks.
const StreamIDHeader = "X-NurProxy-Stream-Id"

// LastEventIDHeader is the request header with which an agent that announces
// AgentFeatureDesiredRevision names, when it opens its stream, the desired
// state revision it applied cleanly. When that is the current one the
// orchestrator skips the connect push. An orchestrator that predates it
// ignores the header and pushes as before.
const LastEventIDHeader = "Last-Event-ID"

// AgentStreamReport is the agent's view of its event stream, sent in every
// heartbeat. An orchestrator that holds a different stream (or one while the
// agent has none) closes it, and an agent whose stream the orchestrator does
// not know reconnects. Older peers leave the field out or ignore it.
type AgentStreamReport struct {
	Connected bool `json:"connected"`
	// ID is the StreamIDHeader value of the connected stream; empty when the
	// orchestrator sent none.
	ID string `json:"id,omitempty"`
	// Since is when the agent's current stream was established.
	Since *time.Time `json:"since,omitempty"`
}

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
