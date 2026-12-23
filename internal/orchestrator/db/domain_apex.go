package db

import (
	"errors"
	"fmt"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ErrApexUnsupported is returned by ValidateDomainApex for a domain on the
// zone apex that needs a CNAME there on a provider that cannot hold one.
// Callers map it to a 400.
var ErrApexUnsupported = errors.New("apex domain not supported")

// ValidateDomainApex refuses a served domain on the zone apex when the zone's
// DNS provider has no CNAME flattening and the domain's agent (the one of
// serverID) is a tunnel edge. A CNAME at the apex would sit next to the
// zone's SOA and NS records, which DNS does not allow. Any other apex domain
// on such a provider gets A/AAAA records with its agent's addresses instead
// (REQ-778), but a tunnel edge's domains are CNAMEs to the tunnel. Cert-only
// domains write no public record and are always allowed.
func (d *DB) ValidateDomainApex(zoneID, subdomain, serverID string, certOnly bool) error {
	if subdomain != "@" || certOnly {
		return nil
	}
	zone, err := d.GetZone(zoneID)
	if err != nil {
		return fmt.Errorf("resolving zone: %w", err)
	}
	prov, err := d.GetProvider(zone.ProviderID)
	if err != nil {
		return fmt.Errorf("resolving provider for zone %s: %w", zone.Name, err)
	}
	if provider.ApexCNAME(prov.Type) {
		return nil
	}
	srv, err := d.GetServer(serverID)
	if err != nil {
		return fmt.Errorf("resolving server: %w", err)
	}
	agent, err := d.GetAgent(srv.AgentID)
	if err != nil {
		return fmt.Errorf("resolving agent of server %s: %w", srv.Name, err)
	}
	if agent.DNSMode == models.DNSModeTunnel {
		return ApexUnsupportedError(zone.Name, prov.Type, agent.Name)
	}
	return nil
}

// ApexUnsupportedError is the message for an apex domain on a provider without
// CNAME flattening whose agent is a tunnel edge, shared by the API check and
// the reconciler.
func ApexUnsupportedError(zoneName, providerType, agentName string) error {
	return fmt.Errorf("%w: %s is the zone apex, and DNS provider %q cannot put a CNAME there (only Cloudflare flattens it), but agent %s is a tunnel edge, whose domains need a CNAME to the tunnel. Use a subdomain such as www.%s, an agent with its own address, or a cert-only domain",
		ErrApexUnsupported, zoneName, providerType, agentName, zoneName)
}
