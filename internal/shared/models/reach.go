package models

import (
	"regexp"
	"time"
)

// AgentFeatureReachProbe: on a "reach_probe" stream event the agent's
// built-in Caddy answers ReachProbePath+nonce with the event's answer for the
// event's TTL, and the agent confirms with POST .../reach/ready. An agent in
// existing mode confirms without a route (the host proxy is not touched).
const AgentFeatureReachProbe = "reach_probe"

// ReachProbePath is the path prefix of the probe route.
const ReachProbePath = "/.well-known/nurproxy-probe/"

// Reachability limits shared by both sides.
const (
	// ReachProbeMinTTL and ReachProbeMaxTTL bound how long the probe route
	// stays up.
	ReachProbeMinTTL = 5
	ReachProbeMaxTTL = 120
	// ReachProbeMaxBody is the most the orchestrator reads of a probe answer.
	ReachProbeMaxBody = 256
)

// reachToken matches a nonce or an answer: lowercase hex, 16 to 64 digits.
// Hex is all the Caddy route and the URL path ever carry, so neither can
// hold a placeholder or a path separator.
var reachToken = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

// ValidReachToken reports whether s can be a probe nonce or answer.
func ValidReachToken(s string) bool { return reachToken.MatchString(s) }

// ReachProbeRequest is the payload of the "reach_probe" stream event. The
// path carries Nonce; the route answers with Answer, which only travels over
// the agent's stream, so a device that echoes the request cannot pass.
type ReachProbeRequest struct {
	Nonce  string `json:"nonce"`
	Answer string `json:"answer"`
	TTL    int    `json:"ttl"`
}

// Valid reports whether the request is well formed.
func (r ReachProbeRequest) Valid() bool {
	return ValidReachToken(r.Nonce) && ValidReachToken(r.Answer) && r.Nonce != r.Answer &&
		r.TTL >= ReachProbeMinTTL && r.TTL <= ReachProbeMaxTTL
}

// ReachProbeReady is the agent's answer to a probe request.
type ReachProbeReady struct {
	Nonce string `json:"nonce"`
	// Installed is true when the built-in Caddy serves the probe route.
	Installed bool `json:"installed"`
	// Mode is the agent's proxy mode ("built-in" or "existing").
	Mode string `json:"mode,omitempty"`
	// Error says why the route could not be installed.
	Error string `json:"error,omitempty"`
	// HTTPPort and HTTPSPort are the ports the built-in Caddy listens on. The
	// orchestrator only uses them for a loopback address in dry-run; every
	// other probe goes to 80 and 443.
	HTTPPort  int `json:"http_port,omitempty"`
	HTTPSPort int `json:"https_port,omitempty"`
	// Simulated is sent by a dry-run agent only (NP_DRY_RUN_REACH): the
	// outcome per family ("v4", "v6") the sandbox pretends an outside
	// prober sees. A dry-run orchestrator uses it instead of dialing an
	// address that is not loopback; any other orchestrator ignores it.
	Simulated map[string]string `json:"simulated,omitempty"`
}

// Simulated outcomes of NP_DRY_RUN_REACH.
const (
	ReachSimUp      = "up"
	ReachSimDown    = "down"
	ReachSimRefused = "refused"
	ReachSimTimeout = "timeout"
	ReachSimForeign = "foreign"
)

// ReachState is the verdict on one family and port.
type ReachState string

const (
	ReachReachable   ReachState = "reachable"
	ReachUnreachable ReachState = "unreachable"
	ReachUnknown     ReachState = "unknown"
)

// Causes of a reachability verdict. The dashboard turns each into a next
// step; an empty cause on a reachable row means the probe was answered.
const (
	// ReachCauseOK: the probe was answered by this agent.
	ReachCauseOK = "ok"
	// ReachCauseHairpin: answered, but the orchestrator sits in the agent's
	// own network, so outside callers may still fail.
	ReachCauseHairpin = "hairpin"
	// ReachCauseHairpinInconclusive: not answered, but from inside the
	// agent's network that says little (routers often lack hairpin NAT).
	ReachCauseHairpinInconclusive = "hairpin_inconclusive"
	// ReachCauseCGNAT: the reported IPv4 is carrier-grade NAT space.
	ReachCauseCGNAT = "cgnat"
	// ReachCauseDSLite: IPv4 fails while IPv6 answers (DS-Lite or CGNAT).
	ReachCauseDSLite = "ds_lite"
	// ReachCauseRefused: connection refused (no port forwarding, or the
	// proxy does not listen).
	ReachCauseRefused = "refused"
	// ReachCauseTimeout: no answer at all (a firewall drops the packets).
	ReachCauseTimeout = "timeout"
	// ReachCauseUnroutable: the network says the address cannot be reached.
	ReachCauseUnroutable = "unroutable"
	// ReachCauseForeign: something answered, but not this agent (often the
	// router's own web interface).
	ReachCauseForeign = "foreign_answer"
	// ReachCauseIdentityUnknown: the port is open, but nothing proves the
	// agent answered (existing proxy without an active central-TLS domain,
	// or an agent that predates the probe).
	ReachCauseIdentityUnknown = "identity_unknown"
	// ReachCauseNotPublic: the reported address is not public, so it is not
	// probed.
	ReachCauseNotPublic = "not_public"
	// ReachCauseNotDialed: a dry-run orchestrator does not dial addresses
	// outside loopback and the agent sent no simulation.
	ReachCauseNotDialed = "not_dialed"
)

// ReachVantageOrchestrator names the orchestrator as the point the probe ran
// from ("aus Sicht des Orchestrators").
const ReachVantageOrchestrator = "orchestrator"

// AgentReachability is the latest verdict for one agent, family and port as
// seen from one vantage point.
type AgentReachability struct {
	AgentID   string     `json:"agent_id"`
	Family    string     `json:"family"` // "v4" or "v6"
	Port      int        `json:"port"`   // 80 or 443
	State     ReachState `json:"state"`
	Cause     string     `json:"cause"`
	Vantage   string     `json:"vantage"`
	Detail    string     `json:"detail,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
}
