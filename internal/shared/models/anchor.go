package models

// AnchorFamilies selects which address records the orchestrator publishes for
// an agent's anchor FQDN. Domains CNAME to the anchor, so the choice decides
// which visitors reach them.
type AnchorFamilies string

const (
	// AnchorFamiliesBoth publishes A and AAAA for every address the agent
	// reports. An agent that reports only one family gets only that record.
	AnchorFamiliesBoth AnchorFamilies = "both"
	// AnchorFamiliesV4 publishes only the A record.
	AnchorFamiliesV4 AnchorFamilies = "v4"
	// AnchorFamiliesV6 publishes only the AAAA record. Meant for IPv6-only and
	// DS-Lite hosts, whose reported IPv4 belongs to the provider's shared
	// gateway and never reaches the agent. Visitors without IPv6 cannot reach
	// the agent's domains.
	AnchorFamiliesV6 AnchorFamilies = "v6"
)

// Valid reports whether f is one of the known values.
func (f AnchorFamilies) Valid() bool {
	switch f {
	case AnchorFamiliesBoth, AnchorFamiliesV4, AnchorFamiliesV6:
		return true
	}
	return false
}

// Publishes reports whether f allows an anchor record of recordType ("A" or
// "AAAA"). An empty value is read as AnchorFamiliesBoth.
func (f AnchorFamilies) Publishes(recordType string) bool {
	switch recordType {
	case "A":
		return f != AnchorFamiliesV6
	case "AAAA":
		return f != AnchorFamiliesV4
	}
	return false
}

// Public address states an agent reports per family in its heartbeat
// (PublicIPState).
const (
	// IPStateOK: the lookup returned an address.
	IPStateOK = "ok"
	// IPStateNone: the lookup failed and the host has no address of the
	// family that could reach the internet, so it has none.
	IPStateNone = "none"
	// IPStateError: the lookup failed for another reason. The orchestrator
	// keeps the stored address.
	IPStateError = "error"
)

// PublicIPState is the outcome of the agent's last public address lookup per
// family. An agent that predates it sends none, and the orchestrator then
// never forgets a stored address.
type PublicIPState struct {
	V4 string `json:"v4,omitempty"`
	V6 string `json:"v6,omitempty"`
	// Checked: every "none" comes from a check made for this heartbeat. An
	// agent that predates it repeats an IPv6 "none" for 30 minutes without
	// looking again.
	Checked bool `json:"checked,omitempty"`
}
