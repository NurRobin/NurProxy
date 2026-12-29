package reconciler

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/dryrun"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// CertRenewalStore adapts the orchestrator DB + zone/provider resolution to the
// tls.RenewalStore seam, so the central Renewer can find certificates entering
// the renew window and persist re-issued bundles without importing the DB
// itself. It resolves each due certificate's host to the DNS provider whose zone
// it lives in (the same provider used to create its A/CNAME records), which is
// exactly the provider DNS-01 must drive to renew it.
type CertRenewalStore struct {
	db *db.DB
	// dnsDryRun wraps the resolved DNS provider in the sandbox decorator so the
	// renewer's DNS-01 challenge runs against the in-memory store (#93).
	dnsDryRun bool
}

// NewCertRenewalStore builds the store adapter over the given DB.
func NewCertRenewalStore(database *db.DB) *CertRenewalStore {
	return &CertRenewalStore{db: database}
}

// SetDryRunDNS toggles DNS sandbox mode for resolved providers, matching the
// reconciler so the renewer never performs real DNS calls in dry-run.
func (s *CertRenewalStore) SetDryRunDNS(on bool) { s.dnsDryRun = on }

// DueForRenewal returns the issuance work for one scan: existing certificates
// within window of expiry (renewal) PLUS central-TLS domains that have no cert
// yet (first issuance, §7 — the timed counterpart the renewer was always meant
// to drive). Each target is resolved to the DNS provider for its zone. A host
// whose zone/provider can no longer be resolved is logged and skipped (never
// aborting the whole scan) — its host may have been deleted, and there is nothing
// to issue against.
func (s *CertRenewalStore) DueForRenewal(_ context.Context, window time.Duration) ([]tls.RenewTarget, error) {
	zones, err := s.db.ListZones()
	if err != nil {
		return nil, fmt.Errorf("listing zones for renewal resolution: %w", err)
	}

	certs, err := s.db.CertificatesDueForRenewal(window)
	if err != nil {
		return nil, fmt.Errorf("listing certificates due for renewal: %w", err)
	}

	domains, dErr := s.db.ListDomains(db.DomainFilter{})
	if dErr != nil {
		return nil, fmt.Errorf("listing domains for renewal resolution: %w", dErr)
	}
	zoneNames := make(map[string]string, len(zones))
	for i := range zones {
		zoneNames[zones[i].ID] = zones[i].Name
	}

	// centralHosts is the set of FQDNs a per-host cert can currently be
	// consumed for: every non-deleting domain that resolves to the host AND wants
	// central TLS from its own cert (the same host→domain matching gatherCerts
	// uses, and the same policy resolution the renderers use). wildcardHosts is
	// the set of "*.<zone>" certs some domain opted into instead. Both gate the
	// renewal pass below.
	centralHosts := make(map[string]bool)
	wildcardHosts := make(map[string]bool)
	for i := range domains {
		dom := &domains[i]
		if dom.Status == models.DomainStatusDeleting {
			continue
		}
		zoneName, ok := zoneNames[dom.ZoneID]
		if !ok {
			continue
		}
		if caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
			continue
		}
		if wildHost := caddygen.WildcardCertHost(*dom, zoneName); wildHost != "" {
			wildcardHosts[wildHost] = true
			continue
		}
		centralHosts[dom.FQDN(zoneName)] = true
	}

	// Hosts under an active rate-limit hold are skipped in BOTH passes: retrying
	// before the hold elapses is guaranteed to fail and burns the remaining CA
	// quota (#70). The hold clears itself by elapsing; success deletes the row.
	backoffs, bErr := s.db.ActiveCertBackoffs(time.Now().UTC())
	if bErr != nil {
		return nil, fmt.Errorf("listing cert backoffs: %w", bErr)
	}
	inBackoff := func(host string) bool {
		next, ok := backoffs[host]
		if ok {
			log.Printf("reconciler: renewal: %q is rate-limit backed off until %s, skipping", host, next.UTC().Format(time.RFC3339))
		}
		return ok
	}

	kept, kErr := s.db.KeptImportedHosts()
	if kErr != nil {
		return nil, fmt.Errorf("listing kept certificates: %w", kErr)
	}

	var targets []tls.RenewTarget
	seen := make(map[string]bool)

	// 1) Existing certs entering the renew window — re-issue keeping the exact name
	//    set and wildcard scope. A cert with no current central-TLS consumer is
	//    orphaned (its domain was deleted or switched policy): skip it rather than
	//    drive ACME forever for a host nobody serves. Skip, never delete — cert
	//    removal belongs to the teardown path, not the renewer.
	//
	//    An imported cert (#80) is the exception: its SANs were chosen by the
	//    operator's CA and may span zones NurProxy cannot solve DNS-01 for. Central
	//    renewal takes it over for the one host it is stored under, which is all
	//    the consuming domain needs; the renewed cert is an ordinary ACME cert.
	//    Unless the operator chose to keep it: then it is never replaced here,
	//    and the certificate views warn as it nears expiry. It also counts as
	//    covered for the first-issuance pass below.
	for i := range certs {
		c := &certs[i]
		prior := c.CertPEM
		if c.Source == models.CertSourceImported && kept[c.Host] {
			log.Printf("reconciler: renewal: keeping the uploaded certificate for %q (expires %s); not replacing it",
				c.Host, c.ExpiresAt.UTC().Format(time.RFC3339))
			seen[c.Host] = true
			continue
		}
		if c.Source == models.CertSourceImported {
			c = &models.Certificate{Host: c.Host, Names: []string{c.Host}}
		}
		consumed := certHasCentralConsumer(c, centralHosts)
		if isZoneWildcardCert(c) {
			// A "*.<zone>" cert serves the domains that opted into it and the
			// zone's catch-all "*" domain, not every central host that happens
			// to sit below the zone.
			consumed = wildcardHosts[c.Host] || centralHosts[c.Host]
		}
		if !consumed {
			log.Printf("reconciler: renewal: no central-TLS domain consumes cert host %q, skipping renewal", c.Host)
			continue
		}
		if inBackoff(c.Host) {
			continue
		}
		t, ok := s.resolveTarget(c.Host, append([]string(nil), c.Names...), c.IsWildcard, zones, domains)
		if !ok {
			log.Printf("reconciler: renewal: cannot resolve zone/provider for cert host %q, skipping", c.Host)
			continue
		}
		t.PriorCertPEM = prior
		targets = append(targets, t)
		seen[c.Host] = true
	}

	// 2) Central-TLS domains with no cert yet — first issuance. Without this a brand
	//    new domain would never get a cert (the file backends then render plaintext;
	//    built-in Caddy hides it via self-ACME). Skip domains being deleted and any
	//    host already covered by the renewal pass above. Wildcard domains of one
	//    zone share a single "*.<zone>" target, issued once for all of them.
	for i := range domains {
		dom := &domains[i]
		if dom.Status == models.DomainStatusDeleting {
			continue
		}
		zoneName, ok := zoneNames[dom.ZoneID]
		if !ok {
			continue
		}
		fqdn := dom.FQDN(zoneName)
		if caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
			continue // self-acme / off domains need no provided cert
		}
		if wildHost := caddygen.WildcardCertHost(*dom, zoneName); wildHost != "" {
			fqdn = wildHost
		}
		// A catch-all "*" domain's own FQDN is the same "*.<zone>" name.
		isWildcard := strings.HasPrefix(fqdn, "*.")
		if seen[fqdn] {
			continue
		}
		if _, gErr := s.db.GetCertificate(fqdn); gErr == nil {
			continue // already have a cert (renewal pass owns expiry)
		}
		if inBackoff(fqdn) {
			continue
		}
		// The adoption hold (#80) applies to per-host certificates only; a zone
		// wildcard cert is shared by many domains and never adopted from disk.
		if !isWildcard && s.awaitingAdoption(dom, fqdn, time.Now().UTC()) {
			continue
		}
		t, ok := s.resolveTarget(fqdn, []string{fqdn}, isWildcard, zones, domains)
		if !ok {
			log.Printf("reconciler: first-issuance: cannot resolve zone/provider for %q, skipping", fqdn)
			continue
		}
		t.FirstIssue = true // re-checked under the per-host lock so a concurrent on-create issuance isn't double-driven
		targets = append(targets, t)
		seen[fqdn] = true
	}

	return targets, nil
}

// TargetForHost resolves the issuance target for a single host on demand (the
// on-create fast path). host is a domain FQDN, or "*.<zone>" for a zone
// wildcard cert. It returns (nil, nil) when nothing should be issued: the
// host's zone/provider cannot be resolved, a certificate is already on file
// (the periodic scan owns renewal), or every domain at the FQDN is served from
// its zone wildcard cert. The caller is responsible for only invoking this for
// hosts whose domain actually wants a central cert.
func (s *CertRenewalStore) TargetForHost(_ context.Context, host string) (*tls.RenewTarget, error) {
	if host == "" {
		return nil, nil
	}
	isWildcard := strings.HasPrefix(host, "*.")
	if _, err := s.db.GetCertificate(host); err == nil {
		return nil, nil // already have a cert; let the scan handle renewal
	}
	// An active rate-limit hold also gates the on-create fast path: issuing now
	// is guaranteed to fail against the CA and burn quota. The scan picks the
	// host up once the hold elapses (#70).
	b, err := s.db.GetCertBackoff(host)
	if err != nil {
		// Fail closed: an unreadable hold must not let the fast path drive ACME —
		// a hold may well exist, and issuing through it burns CA quota.
		return nil, fmt.Errorf("reading cert backoff for %q: %w", host, err)
	}
	if b != nil && b.NextAttemptAt.After(time.Now().UTC()) {
		log.Printf("reconciler: issuance for %q is rate-limit backed off until %s, skipping", host, b.NextAttemptAt.UTC().Format(time.RFC3339))
		return nil, nil
	}
	zones, err := s.db.ListZones()
	if err != nil {
		return nil, fmt.Errorf("listing zones: %w", err)
	}
	if !isWildcard {
		covered, cErr := s.coveredOnlyByWildcard(host, zones)
		if cErr != nil {
			return nil, cErr
		}
		if covered {
			return nil, nil // the zone wildcard cert serves this host; no per-host order
		}
	}
	if dom := s.domainForHost(host, zones); !isWildcard && dom != nil && s.awaitingAdoption(dom, host, time.Now().UTC()) {
		return nil, nil
	}
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, fmt.Errorf("listing domains for %q: %w", host, err)
	}
	t, ok := s.resolveTarget(host, []string{host}, isWildcard, zones, domains)
	if !ok {
		return nil, nil // no zone/provider covers this host — nothing to issue against
	}
	return &t, nil
}

// awaitingAdoption reports whether first issuance for host should wait under
// the adoption hold (#80, db.CertAdoptionHold): ordering now would spend a CA
// order, and duplicate-certificate quota, on a host the operator is probably
// about to adopt a certificate for.
func (s *CertRenewalStore) awaitingAdoption(dom *models.Domain, host string, now time.Time) bool {
	until, dc, agentName, held := s.db.CertAdoptionHold(dom, host, now)
	if held {
		log.Printf("reconciler: first-issuance for %q waits until %s: agent %s has an adoptable certificate on disk (%s)",
			host, until.Format(time.RFC3339), agentName, dc.CertPath)
	}
	return held
}

// heldHosts returns the hosts of central-TLS domains without a certificate
// whose first issuance is currently held for adoption. It runs every 30 s, so
// it returns early when no agent reports a certificate on disk and reads only
// certificate hosts, never the (encrypted) keys.
func (s *CertRenewalStore) heldHosts(now time.Time) map[string]bool {
	agents, err := s.db.ListAgents()
	if err != nil {
		return nil
	}
	anyOnDisk := false
	for i := range agents {
		if agents[i].ProxyDetection != nil && len(agents[i].ProxyDetection.DiscoveredCerts) > 0 {
			anyOnDisk = true
			break
		}
	}
	if !anyOnDisk {
		return map[string]bool{}
	}
	onFile, err := s.db.CertificateHosts()
	if err != nil {
		return nil
	}
	zones, err := s.db.ListZones()
	if err != nil {
		return nil
	}
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil
	}
	zoneNames := make(map[string]string, len(zones))
	for i := range zones {
		zoneNames[zones[i].ID] = zones[i].Name
	}
	held := map[string]bool{}
	for i := range domains {
		dom := &domains[i]
		zoneName, ok := zoneNames[dom.ZoneID]
		if !ok || dom.Status == models.DomainStatusDeleting || caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
			continue
		}
		host := dom.FQDN(zoneName)
		if strings.HasPrefix(host, "*.") || caddygen.WildcardCertHost(*dom, zoneName) != "" {
			continue // served from the zone wildcard cert, never held
		}
		if onFile[host] {
			continue
		}
		if _, _, _, ok := s.db.CertAdoptionHold(dom, host, now); ok {
			held[host] = true
		}
	}
	return held
}

// WatchAdoptionHolds issues a certificate as soon as a host's adoption hold
// ends (grace elapsed, operator skipped adoption, or the agent stopped
// reporting the certificate) instead of leaving it to the next periodic
// renewal scan, which may be hours away. It polls every interval until ctx is
// done. Hosts held when the orchestrator starts are tracked from the first
// poll, so a restart during a hold still issues when it ends; a hold that
// ended while the orchestrator was down is covered by the renewer's startup
// scan. ensure is the renewer's EnsureCertForHost, a no-op once a certificate
// is on file (for example after an adoption).
func (s *CertRenewalStore) WatchAdoptionHolds(ctx context.Context, interval time.Duration, ensure func(context.Context, string) error) {
	t := time.NewTicker(interval)
	defer t.Stop()
	prev := s.heldHosts(time.Now().UTC())
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := s.heldHosts(time.Now().UTC())
		for host := range prev {
			if cur[host] {
				continue
			}
			log.Printf("reconciler: adoption hold for %q ended; issuing", host)
			go func(host string) {
				ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				defer cancel()
				if err := ensure(ictx, host); err != nil {
					log.Printf("reconciler: issuance for %q after adoption hold failed (renewal scan will retry): %v", host, err)
				}
			}(host)
		}
		prev = cur
	}
}

// domainForHost returns the non-deleting central-TLS domain whose FQDN is
// host, or nil.
func (s *CertRenewalStore) domainForHost(host string, zones []models.Zone) *models.Domain {
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil
	}
	zoneNames := make(map[string]string, len(zones))
	for i := range zones {
		zoneNames[zones[i].ID] = zones[i].Name
	}
	for i := range domains {
		dom := &domains[i]
		zoneName, ok := zoneNames[dom.ZoneID]
		if !ok || dom.Status == models.DomainStatusDeleting || dom.FQDN(zoneName) != host {
			continue
		}
		if caddygen.TLSPolicyForDomain(*dom) == proxymodel.TLSPolicyCentral {
			return dom
		}
	}
	return nil
}

// coveredOnlyByWildcard reports whether host has at least one live domain and
// every one of them is served from its zone wildcard cert, so a per-host order
// for it would only duplicate the shared cert.
func (s *CertRenewalStore) coveredOnlyByWildcard(host string, zones []models.Zone) (bool, error) {
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return false, fmt.Errorf("listing domains for %q: %w", host, err)
	}
	zoneNames := make(map[string]string, len(zones))
	for i := range zones {
		zoneNames[zones[i].ID] = zones[i].Name
	}
	matched := false
	for i := range domains {
		dom := &domains[i]
		zoneName, ok := zoneNames[dom.ZoneID]
		if dom.Status == models.DomainStatusDeleting || !ok || dom.FQDN(zoneName) != host {
			continue
		}
		if caddygen.WildcardCertHost(*dom, zoneName) == "" {
			return false, nil
		}
		matched = true
	}
	return matched, nil
}

// resolveTarget builds a RenewTarget for a host by finding its zone (the one of
// the domain it is for, else by name) and that zone's DNS provider (the same
// provider that creates the host's records, which
// DNS-01 must drive). Returns ok=false when the zone or provider cannot be
// resolved.
func (s *CertRenewalStore) resolveTarget(host string, names []string, isWildcard bool, zones []models.Zone, domains []models.Domain) (tls.RenewTarget, bool) {
	zone := zoneServingHost(host, isWildcard, zones, domains)
	if zone == nil {
		zone = zoneForHost(host, isWildcard, zones)
	}
	if zone == nil {
		return tls.RenewTarget{}, false
	}
	prov, pErr := s.db.GetProvider(zone.ProviderID)
	if pErr != nil {
		return tls.RenewTarget{}, false
	}
	dnsProvider, gErr := provider.Get(prov.Type)
	if gErr != nil {
		return tls.RenewTarget{}, false
	}
	if s.dnsDryRun {
		dnsProvider = dryrun.Wrap(dnsProvider, nil)
	}
	return tls.RenewTarget{
		Host:       host,
		Names:      names,
		IsWildcard: isWildcard,
		Provider:   dnsProvider,
		Config:     mergeZoneIDIntoConfig(prov.Config, zone.ExternalID),
	}, true
}

// SaveRenewed overwrites the stored certificate for the host in place with the
// freshly issued bundle, re-encrypting the key at rest and recording the new
// expiry parsed from the leaf so the next scan computes the window correctly.
// The write only happens while the row still holds t.PriorCertPEM; otherwise it
// returns tls.ErrCertSuperseded and keeps what is stored.
func (s *CertRenewalStore) SaveRenewed(_ context.Context, res *tls.CertResult, t tls.RenewTarget) error {
	if res == nil || res.Host == "" {
		return fmt.Errorf("reconciler: renewal: nil/empty cert result")
	}
	cert := &models.Certificate{
		ID:         res.Host, // host-keyed; upsert is ON CONFLICT(host)
		Host:       res.Host,
		Names:      res.Names,
		IsWildcard: t.IsWildcard,
		CertPEM:    string(res.CertPEM),
		KeyPEM:     string(res.KeyPEM),
		Source:     models.CertSourceACME,
	}
	if notAfter, err := tls.LeafNotAfter(res.CertPEM); err == nil {
		cert.ExpiresAt = notAfter
	}
	cert.IssuedAt = time.Now().UTC()
	saved, err := s.db.ReplaceCertificateIfUnchanged(cert, t.PriorCertPEM)
	if err != nil {
		return fmt.Errorf("reconciler: renewal: saving renewed cert for %q: %w", res.Host, err)
	}
	if !saved {
		return tls.ErrCertSuperseded
	}
	return nil
}

// MarkRateLimited persists the rate-limit hold for host: attempts increments
// per consecutive limit, and the next-attempt instant grows exponentially
// (honoring a later CA retry-after). Implements the tls.RenewalStore backoff
// half (#70).
func (s *CertRenewalStore) MarkRateLimited(_ context.Context, host, detail string, retryAfter *time.Time) (time.Time, error) {
	prev, err := s.db.GetCertBackoff(host)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading cert backoff for %q: %w", host, err)
	}
	attempts := 1
	// Only a CONSECUTIVE limit escalates the hold: a leftover row whose hold
	// elapsed more than a full backoff cap ago is stale (the host simply wasn't
	// retried for a while — e.g. it lost its consumer), not evidence of an
	// ongoing limit, so the counter restarts instead of drifting upward forever.
	if prev != nil && time.Since(prev.NextAttemptAt) < tls.RateLimitBackoffCap {
		attempts = prev.Attempts + 1
	}
	next := tls.NextRateLimitBackoff(time.Now().UTC(), attempts, retryAfter)
	if err := s.db.UpsertCertBackoff(&db.CertBackoff{
		Host: host, Attempts: attempts, NextAttemptAt: next, LastError: detail,
	}); err != nil {
		return time.Time{}, err
	}
	return next, nil
}

// ClearBackoff removes any rate-limit hold for host after a successful
// issuance. Idempotent.
func (s *CertRenewalStore) ClearBackoff(_ context.Context, host string) error {
	return s.db.DeleteCertBackoff(host)
}

// certHasCentralConsumer reports whether any name the stored certificate covers
// is currently consumed: a live central-TLS domain's FQDN equals it, or — for a
// wildcard name — sits beneath its apex. centralHosts is the precomputed FQDN
// set of those domains. A cert covering none of them has no consumer left and
// must not be re-issued (DueForRenewal skips it).
func certHasCentralConsumer(c *models.Certificate, centralHosts map[string]bool) bool {
	names := append([]string{c.Host}, c.Names...)
	for _, name := range names {
		if name == "" {
			continue
		}
		switch {
		case strings.HasPrefix(name, "*."):
			name = strings.TrimPrefix(name, "*.")
		case c.IsWildcard && name == c.Host:
			// A wildcard cert is keyed at its apex (see zoneForHost): the bare host
			// stands for "*.host" too.
		default:
			// A plain SAN consumes only its exact host.
			if centralHosts[name] {
				return true
			}
			continue
		}
		// A wildcard name covers hosts beneath its apex, NOT the apex itself —
		// "*.example.com" does not serve "example.com". The apex only counts when
		// it is also listed as a plain SAN (handled above).
		suffix := "." + name
		for h := range centralHosts {
			if strings.HasSuffix(h, suffix) {
				return true
			}
		}
	}
	return false
}

// zoneServingHost returns the zone of a live central-TLS domain that uses the
// certificate stored under host, or nil. Its records are written through that
// zone, so its provider is the one that must publish the ACME TXT record: two
// providers can both have a zone of the same name, which the name alone cannot
// tell apart. When domains in several zones use the certificate, the first of
// them in zones wins.
func zoneServingHost(host string, isWildcard bool, zones []models.Zone, domains []models.Domain) *models.Zone {
	for i := range zones {
		z := &zones[i]
		inZone := host == z.Name || strings.HasSuffix(host, "."+z.Name)
		if !inZone {
			continue
		}
		for j := range domains {
			dom := &domains[j]
			if dom.ZoneID != z.ID || dom.Status == models.DomainStatusDeleting ||
				caddygen.TLSPolicyForDomain(*dom) != proxymodel.TLSPolicyCentral {
				continue
			}
			fqdn := dom.FQDN(z.Name)
			served := fqdn
			if wild := caddygen.WildcardCertHost(*dom, z.Name); wild != "" {
				served = wild
			}
			// An older wildcard cert is stored under the bare name it covers.
			if served == host || (isWildcard && strings.HasSuffix(fqdn, "."+host)) {
				return z
			}
		}
	}
	return nil
}

// zoneForHost picks the zone a certificate host belongs to by name, for a host
// no domain uses. For a per-host cert
// the host is an FQDN inside the zone; for a wildcard the host is the apex the
// "*." applies to. In both cases the longest matching zone suffix wins (so
// "a.sub.example.com" prefers "sub.example.com" over "example.com").
func zoneForHost(host string, _ bool, zones []models.Zone) *models.Zone {
	var best *models.Zone
	for i := range zones {
		z := &zones[i]
		if host == z.Name || strings.HasSuffix(host, "."+z.Name) {
			if best == nil || len(z.Name) > len(best.Name) {
				best = z
			}
		}
	}
	return best
}
