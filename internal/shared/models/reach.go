package models

import (
	"regexp"
	"strings"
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
	// ReachCauseTCPOpen: an external check service connected to the port.
	// It proves the port is open from outside, not that this agent answers.
	ReachCauseTCPOpen = "tcp_open"
	// ReachCauseExternalUnsupported: the external check service cannot check
	// this address family.
	ReachCauseExternalUnsupported = "external_unsupported"
	// ReachCauseExternalFailed: the external check service gave no usable
	// result (error, broken reply, its own rate limit, no result in time).
	ReachCauseExternalFailed = "external_failed"
)

// ReachVantageOrchestrator names the orchestrator as the point the probe ran
// from ("aus Sicht des Orchestrators"). A row checked by a peer agent has
// that agent's ID as its vantage.
const ReachVantageOrchestrator = "orchestrator"

// ReachVantageExternalPrefix starts the vantage of a row checked by an
// external check service ("external:check-host"). Those rows are only written
// on request and survive the regular checks, which replace every other row.
const ReachVantageExternalPrefix = "external:"

// IsExternalVantage reports whether a row's vantage is an external service.
func IsExternalVantage(vantage string) bool {
	return strings.HasPrefix(vantage, ReachVantageExternalPrefix)
}

// AgentReachability is the latest verdict for one agent, family and port as
// seen from one vantage point.
type AgentReachability struct {
	AgentID string     `json:"agent_id"`
	Family  string     `json:"family"` // "v4" or "v6"
	Port    int        `json:"port"`   // 80 or 443
	State   ReachState `json:"state"`
	Cause   string     `json:"cause"`
	Vantage string     `json:"vantage"`
	// VantageName is the name of the peer agent or external service the row
	// was checked from; empty for the orchestrator. Filled when the API lists
	// the rows.
	VantageName string    `json:"vantage_name,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
}

// AgentFeatureReachProber: on a "reach_probe_run" stream event the agent
// checks another agent from its own network and reports the result with
// POST /api/v1/agents/{id}/reach/report. The orchestrator prefers such a
// peer over its own view when the peer has another public IPv4 address or
// another IPv6 /64 than the agent it checks.
const AgentFeatureReachProber = "reach_prober"

// Limits of a peer probe run, checked on both sides.
const (
	// ReachRunMaxFingerprints is the most certificate fingerprints one run
	// carries.
	ReachRunMaxFingerprints = 4
	// ReachRunMaxDetail is the most bytes of a result's detail text.
	ReachRunMaxDetail = 300
)

// ReachRunPort is one port of a run. DialPort is only honored by a dry-run
// prober for a loopback target (the sandbox's agents listen on other ports);
// any other run goes to Port, which is 80 or 443.
type ReachRunPort struct {
	Port     int `json:"port"`
	DialPort int `json:"dial_port,omitempty"`
}

// ReachProbeRun is the payload of the "reach_probe_run" stream event: check
// Target, an address of Family, on Ports. The run ID ties the report to this
// event and this prober.
type ReachProbeRun struct {
	Run    string         `json:"run"`
	Target string         `json:"target"`
	Family string         `json:"family"`
	Ports  []ReachRunPort `json:"ports"`
	// Host is sent as SNI on 443 and as the Host header (an active domain of
	// the target); empty sends the address.
	Host string `json:"host,omitempty"`
	// Nonce is the path of the target's probe route; AnswerSHA256 is the hex
	// SHA-256 of the answer it serves. Both empty when the target serves no
	// route (existing mode): then only Fingerprints prove its identity.
	Nonce        string   `json:"nonce,omitempty"`
	AnswerSHA256 string   `json:"answer_sha256,omitempty"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	// Simulated is set by a dry-run orchestrator for a target that is not on
	// loopback: the outcome the target's NP_DRY_RUN_REACH asks for. Only a
	// dry-run prober takes it; any other prober refuses the run.
	Simulated string `json:"simulated,omitempty"`
}

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// probeHost is a plain DNS name: it goes into the SNI and the Host
	// header, so no port, path, user info or whitespace.
	probeHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Valid reports whether the run is well formed. It does not judge the
// target address; the prober does that with its own rules.
func (r ReachProbeRun) Valid() bool {
	if !ValidReachToken(r.Run) || (r.Family != "v4" && r.Family != "v6") || r.Target == "" || len(r.Target) > 64 {
		return false
	}
	if len(r.Ports) == 0 || len(r.Ports) > 2 {
		return false
	}
	seen := map[int]bool{}
	for _, p := range r.Ports {
		if (p.Port != 80 && p.Port != 443) || seen[p.Port] || p.DialPort < 0 || p.DialPort > 65535 {
			return false
		}
		seen[p.Port] = true
	}
	if r.Host != "" && (len(r.Host) > 253 || !probeHost.MatchString(r.Host)) {
		return false
	}
	if (r.Nonce == "") != (r.AnswerSHA256 == "") {
		return false
	}
	if r.Nonce != "" && (!ValidReachToken(r.Nonce) || !sha256Hex.MatchString(r.AnswerSHA256)) {
		return false
	}
	if len(r.Fingerprints) > ReachRunMaxFingerprints {
		return false
	}
	for _, fp := range r.Fingerprints {
		if !sha256Hex.MatchString(fp) {
			return false
		}
	}
	switch r.Simulated {
	case "", ReachSimUp, ReachSimDown, ReachSimRefused, ReachSimTimeout, ReachSimForeign:
	default:
		return false
	}
	return true
}

// ReachRunResult is the verdict of a prober on one port.
type ReachRunResult struct {
	Port   int        `json:"port"`
	State  ReachState `json:"state"`
	Cause  string     `json:"cause"`
	Detail string     `json:"detail,omitempty"`
	// Body is the probe answer the prober read when it matched the digest.
	// The orchestrator only believes a "probe answered" when Body is the
	// answer it handed to the target.
	Body string `json:"body,omitempty"`
}

// ReachProbeReport is the body of POST /api/v1/agents/{id}/reach/report.
type ReachProbeReport struct {
	Run     string           `json:"run"`
	Results []ReachRunResult `json:"results"`
}

// ValidReachState reports whether s is one of the three verdicts.
func ValidReachState(s ReachState) bool {
	return s == ReachReachable || s == ReachUnreachable || s == ReachUnknown
}

// ValidReachCause reports whether c is a cause a prober may report. Hairpin
// and DS-Lite are only ever set by the orchestrator.
func ValidReachCause(c string) bool {
	switch c {
	case ReachCauseOK, ReachCauseCGNAT, ReachCauseRefused, ReachCauseTimeout, ReachCauseUnroutable,
		ReachCauseForeign, ReachCauseIdentityUnknown, ReachCauseNotPublic, ReachCauseNotDialed:
		return true
	}
	return false
}
