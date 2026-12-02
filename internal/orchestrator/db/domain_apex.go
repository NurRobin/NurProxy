package db

import (
	"errors"
	"fmt"

	"github.com/NurRobin/NurProxy/internal/provider"
)

// ErrApexUnsupported is returned by ValidateDomainApex for a domain on the
// zone apex of a provider that cannot hold a CNAME there. Callers map it to a
// 400.
var ErrApexUnsupported = errors.New("apex domain not supported")

// ValidateDomainApex refuses a served domain on the zone apex when the zone's
// DNS provider has no CNAME flattening: every domain record NurProxy writes is
// a CNAME to the agent, and a CNAME at the apex would sit next to the zone's
// SOA and NS records, which DNS does not allow. Cert-only domains write no
// public record and are always allowed.
func (d *DB) ValidateDomainApex(zoneID, subdomain string, certOnly bool) error {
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
	if !provider.ApexCNAME(prov.Type) {
		return ApexUnsupportedError(zone.Name, prov.Type)
	}
	return nil
}

// ApexUnsupportedError is the message for an apex domain on a provider without
// CNAME flattening, shared by the API check and the reconciler.
func ApexUnsupportedError(zoneName, providerType string) error {
	return fmt.Errorf("%w: %s is the zone apex, and DNS provider %q cannot put a CNAME there (only Cloudflare flattens it). Use a subdomain such as www.%s, or a cert-only domain",
		ErrApexUnsupported, zoneName, providerType, zoneName)
}
