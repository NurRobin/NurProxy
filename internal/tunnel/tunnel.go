// Package tunnel is the plugin system for tunnel edges: an agent without open
// ports gets a tunnel at a provider (Cloudflare Tunnel first) instead of a
// public anchor address. A provider creates the tunnel, sets which hostnames
// it carries, reports its state and deletes it again. How a hostname reaches
// the tunnel (Info.DNS) is part of the provider's description, so the
// reconciler never assumes that the tunnel and the zone's DNS live at the same
// company.
package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/dnsname"
)

// Provider is one tunnel type. Every method gets the decrypted config of the
// tunnel access (the operator's credentials) and is safe for concurrent use.
type Provider interface {
	Info() Info
	ConfigSchema() json.RawMessage
	// ValidateConfig checks the credentials against the provider and reports a
	// missing permission as *PermissionError. It does not create anything.
	ValidateConfig(ctx context.Context, config json.RawMessage) error
	// EnsureTunnel returns the tunnel for spec, creating it when it does not
	// exist yet. Calling it again with the same spec returns the same tunnel.
	EnsureTunnel(ctx context.Context, config json.RawMessage, spec Spec) (Tunnel, error)
	// SetRoutes replaces the tunnel's hostname routes with routes. It is the
	// whole desired state: a hostname left out stops being served.
	SetRoutes(ctx context.Context, config json.RawMessage, tunnelID string, routes []Route) error
	// CheckHostname reports whether hostname in zone can be routed to the
	// tunnel. A zone the tunnel cannot serve is reported as *ZoneError.
	CheckHostname(ctx context.Context, config json.RawMessage, tunnelID, hostname string, zone ZoneRef) error
	// Status is the provider's view of the tunnel. ErrTunnelNotFound when it
	// is gone.
	Status(ctx context.Context, config json.RawMessage, tunnelID string) (Status, error)
	// DeleteTunnel removes the tunnel, which also makes its connector token
	// worthless. A tunnel that is already gone counts as deleted.
	DeleteTunnel(ctx context.Context, config json.RawMessage, tunnelID string) error
}

// DNSMode says how a hostname is pointed at a tunnel.
type DNSMode string

const (
	// DNSCNAMEProxiedSameAccount: a proxied CNAME on Tunnel.Target, written by
	// the DNS provider of a zone in the same account as the tunnel. Cloudflare
	// routes <id>.cfargotunnel.com only for records of its own account.
	DNSCNAMEProxiedSameAccount DNSMode = "cname_proxied_same_account"
	// DNSCNAME: a plain CNAME on Tunnel.Target at any DNS provider (ngrok
	// custom domains, frp, Pangolin).
	DNSCNAME DNSMode = "cname"
)

// Info describes a tunnel type. The dashboard builds the form for a tunnel
// access from ConfigFields, Permissions, SetupURL and HelpPage, the same way
// as for DNS providers.
type Info struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Website     string `json:"website"`
	// DNS says how a hostname reaches the tunnel.
	DNS DNSMode `json:"dns"`
	// ZoneProviders lists the DNS provider types whose zones can carry a
	// hostname of this tunnel type. Empty means any.
	ZoneProviders []string `json:"zone_providers"`
	// TerminatesTLS: the provider ends the visitor's TLS connection and sees
	// the traffic in plain text. The dashboard says so.
	TerminatesTLS bool `json:"terminates_tls"`
	// ClientIPHeader is the request header that carries the visitor's address
	// on requests arriving through the tunnel. The local proxy trusts it only
	// from loopback.
	ClientIPHeader string `json:"client_ip_header,omitempty"`
	// Connector is the agent feature an agent announces when it can run this
	// tunnel type's connector. Only such agents can be tunnel edges.
	Connector string `json:"connector"`
	// ConfigFields, Permissions, SetupURL and HelpPage mean what they mean for
	// DNS providers (provider.ProviderInfo).
	ConfigFields []provider.ConfigField `json:"config_fields"`
	Permissions  []string               `json:"permissions"`
	SetupURL     string                 `json:"setup_url,omitempty"`
	HelpPage     string                 `json:"help_page,omitempty"`
	// AccountFields are the config keys that name the account the tunnels
	// live in. Tunnels created under one account cannot be reached or
	// deleted under another, so such a field cannot change while the access
	// carries tunnels; the token (any other field) can.
	AccountFields []string `json:"account_fields,omitempty"`
}

// FormInfo returns info as a provider.ProviderInfo carrying only the form
// fields, so the config helpers of the DNS providers (CheckRequiredConfig,
// KeepSecrets, PublicConfig) work on tunnel accesses unchanged.
func (i Info) FormInfo() provider.ProviderInfo {
	return provider.ProviderInfo{ID: i.ID, Name: i.Name, ConfigFields: i.ConfigFields}
}

// AcceptsZoneProvider reports whether a zone of the given DNS provider type
// can carry a hostname of this tunnel type.
func (i Info) AcceptsZoneProvider(providerType string) bool {
	if len(i.ZoneProviders) == 0 {
		return true
	}
	for _, t := range i.ZoneProviders {
		if t == providerType {
			return true
		}
	}
	return false
}

// Spec names the tunnel EnsureTunnel looks for or creates.
type Spec struct {
	// Name is the tunnel's name at the provider, unique per access.
	Name string
	// ExistingID is the provider's ID of a tunnel created earlier. When it
	// still exists it is returned instead of looking the name up.
	ExistingID string
}

// Tunnel is a tunnel at the provider.
type Tunnel struct {
	// ID is the provider's tunnel ID.
	ID string
	// Target is the DNS name hostnames are pointed at (Info.DNS).
	Target string
	// ConnectorToken lets a connector run the tunnel and so receive the
	// traffic of its hostnames. It is a secret: stored encrypted, only ever
	// sent to the agent that runs the tunnel.
	ConnectorToken string
}

// Route sends one hostname to a service on the agent.
type Route struct {
	Hostname string
	// Service is the URL the connector forwards to, for example
	// https://localhost:443.
	Service string
	// OriginServerName is the TLS server name the connector asks the local
	// proxy for. Empty uses the service URL's host.
	OriginServerName string
}

// Validate checks that r names a hostname and an http(s) service.
func (r Route) Validate() error {
	if err := validHostname(r.Hostname); err != nil {
		return fmt.Errorf("route hostname: %w", err)
	}
	u, err := url.Parse(r.Service)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("route %s: service %q is not an http(s) URL", r.Hostname, r.Service)
	}
	if u.Port() != "" {
		if n, err := strconv.Atoi(u.Port()); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("route %s: service %q has an invalid port", r.Hostname, r.Service)
		}
	}
	if r.OriginServerName != "" {
		if strings.HasPrefix(r.OriginServerName, "*") {
			return fmt.Errorf("route %s: origin server name %q must not be a wildcard", r.Hostname, r.OriginServerName)
		}
		if err := validHostname(r.OriginServerName); err != nil {
			return fmt.Errorf("route %s: origin server name: %w", r.Hostname, err)
		}
	}
	return nil
}

// validHostname accepts a fully qualified name (at least two labels) with an
// optional leading wildcard label.
func validHostname(s string) error {
	if !strings.Contains(s, ".") {
		return fmt.Errorf("%q is not a fully qualified name", s)
	}
	return dnsname.ValidateSubdomain(s)
}

// ValidateRoutes checks every route and that no hostname appears twice.
func ValidateRoutes(routes []Route) error {
	seen := make(map[string]bool, len(routes))
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return err
		}
		h := strings.ToLower(r.Hostname)
		if seen[h] {
			return fmt.Errorf("route hostname %q appears twice", r.Hostname)
		}
		seen[h] = true
	}
	return nil
}

// ZoneRef is the zone a hostname belongs to, as NurProxy stores it.
type ZoneRef struct {
	Name string
	// ExternalID is the zone's ID at its DNS provider (empty when the
	// provider has none).
	ExternalID string
	// ProviderType is the zone's DNS provider type (provider.ProviderInfo.ID).
	ProviderType string
}

// State is the provider's view of a tunnel.
type State string

const (
	// StateInactive: no connector has ever run the tunnel.
	StateInactive State = "inactive"
	// StateHealthy: connected and serving.
	StateHealthy State = "healthy"
	// StateDegraded: serving, but with fewer connections than it should.
	StateDegraded State = "degraded"
	// StateDown: no connection to the provider, nothing is served.
	StateDown State = "down"
	// StateUnknown: the provider reported something NurProxy does not know.
	StateUnknown State = "unknown"
)

// Status is the provider's view of a tunnel.
type Status struct {
	State State
	// Connections counts the connector's open connections to the provider.
	Connections int
	// Detail is a short explanation, empty when there is nothing to add.
	Detail string
}

// ErrTunnelNotFound: the tunnel does not exist at the provider.
var ErrTunnelNotFound = errors.New("tunnel: not found at the provider")

// PermissionError reports credentials that lack a permission an operation
// needs. Need names it the way the provider's token page does.
type PermissionError struct {
	Provider string
	Op       string
	Need     string
	Detail   string
}

func (e *PermissionError) Error() string {
	msg := fmt.Sprintf("%s: the credentials may not %s; the token needs %q", e.Provider, e.Op, e.Need)
	if e.Detail != "" {
		msg += " (" + e.Detail + ")"
	}
	return msg
}

// Codes of a ZoneError. They are stable: the API returns them and the
// dashboard explains them.
const (
	// CodeZoneNotInAccount: the zone is in another account than the tunnel,
	// or the credentials cannot read it.
	CodeZoneNotInAccount = "tunnel_zone_not_in_account"
	// CodeZoneProviderUnsupported: the zone's DNS provider cannot carry a
	// hostname of this tunnel type (Info.ZoneProviders).
	CodeZoneProviderUnsupported = "tunnel_zone_provider_unsupported"
)

// ZoneError reports a hostname whose zone the tunnel cannot serve.
type ZoneError struct {
	Code     string
	Hostname string
	Zone     string
	Detail   string
}

func (e *ZoneError) Error() string {
	var msg string
	switch e.Code {
	case CodeZoneProviderUnsupported:
		msg = fmt.Sprintf("%s: zone %s is not at a DNS provider this tunnel type can route", e.Hostname, e.Zone)
	default:
		msg = fmt.Sprintf("%s: zone %s is not in the tunnel's account", e.Hostname, e.Zone)
	}
	if e.Detail != "" {
		msg += " (" + e.Detail + ")"
	}
	return msg
}

// CheckZoneProvider returns a *ZoneError when the zone's DNS provider type is
// not one info accepts.
func CheckZoneProvider(info Info, hostname string, zone ZoneRef) error {
	if info.AcceptsZoneProvider(zone.ProviderType) {
		return nil
	}
	return &ZoneError{
		Code:     CodeZoneProviderUnsupported,
		Hostname: hostname,
		Zone:     zone.Name,
		Detail:   fmt.Sprintf("%s needs a zone at %s, this one is at %s", info.Name, strings.Join(info.ZoneProviders, ", "), zone.ProviderType),
	}
}
