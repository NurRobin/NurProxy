package db

import (
	"database/sql"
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
	// The address records would share their name with that agent's anchor
	// records, and each side would take the other's records for its own.
	if other, found, err := d.agentNamed(zone.Name); err != nil {
		return err
	} else if found {
		return fmt.Errorf("%w: %s is the zone apex, where NurProxy writes the addresses of the domain's agent as A/AAAA records (DNS provider %q cannot put a CNAME there), but agent %s already uses %s as its own name and keeps its anchor records there. Give that agent another name, such as edge1.%s, or use a subdomain such as www.%s",
			ErrApexUnsupported, zone.Name, prov.Type, other, zone.Name, zone.Name, zone.Name)
	}
	return nil
}

// agentNamed returns the name of the adopted agent (offline or failing
// included) whose FQDN is name, if any. A pending agent does not count:
// anyone can register one, and it must not block a domain; adopting it is
// refused while an apex domain has the name.
func (d *DB) agentNamed(name string) (string, bool, error) {
	var agentName string
	err := d.read.QueryRow(`SELECT name FROM agents WHERE lower(fqdn) = lower(?) AND status != ? LIMIT 1`,
		name, string(models.AgentStatusPending)).Scan(&agentName)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("checking agent names: %w", err)
	}
	return agentName, true, nil
}

// ApexAddressDomainAt returns the id of a domain on the apex of a zone named
// name whose DNS provider cannot hold a CNAME there, so the domain has (or
// will get) A/AAAA records at that name. An agent must not take name as its
// FQDN: its anchor records would share the name with the domain's records.
// Cert-only domains write no record and do not count.
func (d *DB) ApexAddressDomainAt(name string) (int64, bool, error) {
	rows, err := d.read.Query(`
		SELECT d.id, p.type FROM domains d
		JOIN zones z ON z.id = d.zone_id
		JOIN providers p ON p.id = z.provider_id
		WHERE d.subdomain = '@' AND d.cert_only = 0 AND lower(z.name) = lower(?)
		ORDER BY d.id`, name)
	if err != nil {
		return 0, false, fmt.Errorf("checking apex domains at %s: %w", name, err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var typ string
		if err := rows.Scan(&id, &typ); err != nil {
			return 0, false, fmt.Errorf("scanning apex domain: %w", err)
		}
		if !provider.ApexCNAME(typ) {
			return id, true, nil
		}
	}
	return 0, false, rows.Err()
}

// ApexUnsupportedError is the message for an apex domain on a provider without
// CNAME flattening whose agent is a tunnel edge, shared by the API check and
// the reconciler.
func ApexUnsupportedError(zoneName, providerType, agentName string) error {
	return fmt.Errorf("%w: %s is the zone apex, and DNS provider %q cannot put a CNAME there (only Cloudflare flattens it), but agent %s is a tunnel edge, whose domains need a CNAME to the tunnel. Use a subdomain such as www.%s, an agent with its own address, or a cert-only domain",
		ErrApexUnsupported, zoneName, providerType, agentName, zoneName)
}
