package reconciler

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// desiredBuild is an agent's desired route set computed from one snapshot,
// with the domain and artifact writes the computation found due. Computing it
// reads and writes nothing; applyDesiredWrites does the writes.
type desiredBuild struct {
	desired map[string]desiredRoute
	// keepExtra holds generated artifact paths the agent must RETAIN even though
	// they are not in the pushed intents this round: drifted artifacts awaiting
	// review and routes held back for invalid settings. The agent's prune keeps
	// applied-targets ∪ keepExtra, so such a file is never mistaken for a deleted
	// domain's orphan (invariant #3).
	keepExtra []string
	writes    []desiredWrite
	// errorPages are the custom error pages the desired routes refer to.
	errorPages []proxymodel.ErrorPage
}

// desiredWrite is a status the build found out of date: a domain's status
// and message, or with artifactID set, that artifact going apply_failed.
type desiredWrite struct {
	domainID   int64
	artifactID string
	status     models.DomainStatus
	msg        string
}

// buildDesired computes the routes agent should serve, keyed by FQDN. It is
// shared by the stream push and the inbound fallback, so both paths always
// agree on desired state.
func buildDesired(agent *models.Agent, snap *db.AgentPushSnapshot, now time.Time) desiredBuild {
	// Standby sources are domains this agent holds as warm standby for
	// failover (#74): the same route, proxied to the backup server on this
	// agent, under its own artifact identity.
	sources := make([]desiredSource, 0, len(snap.Domains)+len(snap.Standby))
	for i := range snap.Domains {
		sources = append(sources, desiredSource{domain: &snap.Domains[i], serverID: snap.Domains[i].ServerID, artifactID: artifactIDForDomain(snap.Domains[i].ID)})
	}
	for i := range snap.Standby {
		sd := &snap.Standby[i]
		sources = append(sources, desiredSource{domain: &sd.Domain, serverID: sd.Server.ID, artifactID: db.StandbyArtifactID(sd.Domain.ID, agent.ID), standby: true})
	}

	b := desiredBuild{desired: make(map[string]desiredRoute)}
	setStatus := func(dom *models.Domain, status models.DomainStatus, msg string) {
		if dom.Status != status || dom.ErrorMsg != msg {
			b.writes = append(b.writes, desiredWrite{domainID: dom.ID, status: status, msg: msg})
		}
	}
	backend := backendForAgent(agent)
	pages := newErrorPageBudget(snap)
	maintenance := ServesMaintenance(agent)
	if maintenance && anyInMaintenance(sources, now) {
		// Reserved like the global page, so it always fits as the fallback.
		pages.charge(errorpage.DefaultMaintenancePage())
	}

	for _, src := range sources {
		dom := src.domain

		// Domains being deleted are handled by reconcileDeletions; do not
		// (re-)push routes for them here.
		if dom.Status == models.DomainStatusDeleting {
			continue
		}

		// Cert-only domains get a certificate installed on the agent but NO vhost
		// (§7): the operator hand-writes the config. Their certs ride the push
		// through certPlan.
		if dom.CertOnly {
			continue
		}

		zoneName, ok := snap.Zones[dom.ZoneID]
		if !ok {
			log.Printf("reconciler: cannot resolve zone %s for domain %d: %v: %s", dom.ZoneID, dom.ID, db.ErrZoneNotFound, dom.ZoneID)
			continue
		}
		fqdn := dom.FQDN(zoneName)

		srv, ok := snap.Servers[src.serverID]
		if !ok {
			log.Printf("reconciler: cannot resolve server %s for domain %d: server not found: %s", src.serverID, dom.ID, src.serverID)
			continue
		}

		// A standby copy cannot carry path routes: their servers sit on the
		// primary agent (db.ErrRoutesWithBackups). The API refuses the
		// combination; this covers rows stored before it did.
		if src.standby && len(dom.ProxyConfig.Routes) > 0 {
			log.Printf("reconciler: not pushing standby route for domain %d (%s) to agent %s: %v", dom.ID, fqdn, agent.ID, db.ErrRoutesWithBackups)
			continue
		}

		artifactID := src.artifactID
		storedArt, hasArt := snap.Artifacts[artifactID]

		// Drift = review, not bulldoze (§11, invariant #3): if this domain's
		// artifact is in an unresolved drifted state, do NOT push it — leave the
		// operator's on-disk change in place until they Accept or Reject it. The
		// opt-in per-agent auto-reconcile policy overrides this, restoring the old
		// hands-off auto-correction. DNS reconciliation is untouched by this gate.
		if !agent.AutoReconcileConfig && hasArt && storedArt.Drifted {
			log.Printf("reconciler: skipping push for %s (artifact %s drifted, awaiting review)", fqdn, artifactID)
			if storedArt.Target.Path != "" {
				b.keepExtra = append(b.keepExtra, storedArt.Target.Path)
			}
			continue
		}

		var intent proxymodel.Route
		if hasArt && storedArt.Source == models.ArtifactSourceManual {
			// The operator's accepted hand-edit is authoritative: push the stored
			// content verbatim as a raw intent so the agent re-applies exactly
			// those bytes instead of re-rendering from the domain (§6/§11).
			intent = caddygen.ManualRoute(*dom, fqdn, backend, storedArt.Content)
		} else {
			routeAddrs, rErr := snap.PathRouteAddrs(*dom)
			intent = caddygen.ConfigFromDomain(*dom, fqdn, srv.Address, routeAddrs)
			// The agent's helper refuses the whole apply batch when one route
			// fails validation. Hold back only this route, keep its current
			// file on the agent (like a drifted artifact) and show the reason
			// on the domain. Path routes the agent's backend cannot render are
			// held back the same way: an older agent would drop them silently.
			vErr := rErr
			if vErr == nil {
				vErr = intent.Validate()
			}
			if vErr == nil && len(intent.PathRoutes) > 0 {
				vErr = dom.ProxyConfig.CheckRoutesSupported(agent.ProxyCapabilities, backend)
			}
			if vErr != nil {
				log.Printf("reconciler: not pushing domain %d (%s): stored proxy settings are invalid: %v", dom.ID, fqdn, vErr)
				setStatus(dom, models.DomainStatusError, fmt.Sprintf("proxy settings are invalid, fix them to apply this domain again: %v", vErr))
				if hasArt && storedArt.Target.Path != "" {
					b.keepExtra = append(b.keepExtra, storedArt.Target.Path)
				}
				// An operator change waiting for this route (e.g. reset to model)
				// will not be applied while the settings are invalid; say so on the
				// artifact instead of leaving it "applying" forever.
				if hasArt && storedArt.ApplyState == models.ArtifactStateApplying {
					b.writes = append(b.writes, desiredWrite{artifactID: artifactID, msg: fmt.Sprintf("not applied: the domain's proxy settings are invalid: %v", vErr)})
				}
				continue
			}
		}

		ApplyAgentClientIP(agent, snap.TunnelTarget, dom, &intent)

		if !intent.IsRaw() && ServesErrorPages(agent) {
			if page := pages.pick(dom, fqdn); page != nil {
				intent.ErrorPage = &proxymodel.ErrorPageRef{Digest: page.Digest}
			}
		}
		// An agent that cannot render maintenance keeps proxying the domain;
		// the API names such agents.
		if !intent.IsRaw() && maintenance && dom.Maintenance.Active(now) {
			intent.Maintenance = maintenanceIntent(dom.Maintenance, pages.pickMaintenance(dom, fqdn))
		}

		// route (Caddy JSON) feeds only the inbound same-host fallback; the stream
		// path uses intent. It keeps the old route ID, by which an older agent
		// finds the route it replaces. A raw intent for a file backend can't render to Caddy
		// JSON, so fall back to the raw bytes there.
		route, gErr := caddygen.GenerateRouteWith(intent, caddygen.RouteOptions{LegacyRouteID: true})
		if gErr != nil {
			if intent.IsRaw() {
				route = json.RawMessage(intent.Raw.Content)
			} else {
				log.Printf("reconciler: cannot generate route for domain %d (%s): %v", dom.ID, fqdn, gErr)
				setStatus(dom, models.DomainStatusError, fmt.Sprintf("route generation failed: %v", gErr))
				continue
			}
		}

		b.desired[fqdn] = desiredRoute{
			domain:     dom,
			fqdn:       fqdn,
			zoneName:   zoneName,
			route:      route,
			intent:     intent,
			artifactID: artifactID,
			standby:    src.standby,
		}
	}

	b.errorPages = errorPagesOf(b.desired, snap)
	pages.logFallbacks(agent)

	// A cert-only domain is "ready" once its certificate is stored: it then
	// rides every push, so the domain shows active.
	for i := range snap.Domains {
		dom := &snap.Domains[i]
		if !dom.CertOnly || dom.Status == models.DomainStatusDeleting || dom.Status == models.DomainStatusActive {
			continue
		}
		zoneName, ok := snap.Zones[dom.ZoneID]
		if !ok {
			continue
		}
		if certStoreHost(snap, dom, dom.FQDN(zoneName), zoneName, now) != "" {
			setStatus(dom, models.DomainStatusActive, "")
		}
	}
	return b
}

// ServesErrorPages reports whether agent announced that it serves custom
// error pages. Any other agent never gets Route.ErrorPage or
// IntentSet.ErrorPages: its root helper decodes strictly and would refuse the
// whole apply over an unknown field.
func ServesErrorPages(agent *models.Agent) bool {
	return agent != nil && agent.ProxyCapabilities != nil && agent.ProxyCapabilities.ErrorPage
}

// ServesMaintenance reports whether agent announced that it renders
// Route.Maintenance. Any other agent never gets it, nor its page: its root
// helper decodes strictly and would refuse the whole apply over an unknown
// field. The page travels in IntentSet.ErrorPages, so the agent must serve
// error pages too.
func ServesMaintenance(agent *models.Agent) bool {
	return ServesErrorPages(agent) && agent.ProxyCapabilities.Maintenance
}

// maintenanceIntent is the Route.Maintenance of a domain in maintenance m
// that shows page.
func maintenanceIntent(m models.DomainMaintenance, page proxymodel.ErrorPage) *proxymodel.Maintenance {
	out := &proxymodel.Maintenance{PageDigest: page.Digest}
	if m.Until != nil {
		out.RetryAfter = proxymodel.RetryAfterValue(*m.Until)
	}
	if len(m.Allow) > 0 {
		out.Allow = append([]string(nil), m.Allow...)
	}
	return out
}

func anyInMaintenance(sources []desiredSource, now time.Time) bool {
	for _, src := range sources {
		if src.domain.Maintenance.Active(now) {
			return true
		}
	}
	return false
}

// applyDesiredWrites stores what buildDesired found out of date. Failures are
// logged: they must not stop the push.
func (r *Reconciler) applyDesiredWrites(writes []desiredWrite) {
	for _, w := range writes {
		if w.artifactID != "" {
			if err := r.db.SetConfigArtifactApplyState(w.artifactID, models.ArtifactStateApplyFailed, w.msg); err != nil {
				log.Printf("reconciler: failed to flag artifact %s: %v", w.artifactID, err)
			}
			continue
		}
		if err := r.db.UpdateDomainStatus(w.domainID, w.status, w.msg); err != nil {
			log.Printf("reconciler: failed to update domain %d status: %v", w.domainID, err)
		}
	}
}

// certStoreHost is the store key of the certificate a domain's host is served
// with, or "" when none is stored. A domain without the wildcard opt-in uses
// the cert stored under its FQDN; a wildcard domain picks between that and
// its zone's "*.<zone>" cert (selectDomainCert).
func certStoreHost(snap *db.AgentPushSnapshot, dom *models.Domain, fqdn, zoneName string, now time.Time) string {
	cert := snap.Cert(fqdn)
	if dom != nil {
		if wildHost := caddygen.WildcardCertHost(*dom, zoneName); wildHost != "" {
			cert = selectDomainCert(cert, snap.Cert(wildHost), now)
		}
	}
	if cert == nil {
		return ""
	}
	return cert.Host
}

// certNeed is one certificate bundle a push carries: installed on the agent
// under host, read from the store under storeHost.
type certNeed struct {
	host, storeHost string
	materialize     bool
}

// certPlan lists the certificates a push carries, so they are installed before
// Apply (preflight ordering, §5/§7): one per desired route that has a stored
// certificate, and one per cert-only domain (§7), which renders no route. A
// host without a stored cert is skipped (built-in Caddy self-ACME fallback).
// keep are the hosts the agent's cert store keeps beyond the pushed bundles:
// every live primary and standby domain (#148), so a cert awaiting renewal is
// not pruned.
func certPlan(snap *db.AgentPushSnapshot, desired map[string]desiredRoute, now time.Time) (needs []certNeed, keep []string) {
	for fqdn, d := range desired {
		if store := certStoreHost(snap, d.domain, fqdn, d.zoneName, now); store != "" {
			// Keyed by the route's FQDN, not the store host: a shared zone wildcard
			// cert is installed once per domain under that domain's name. A raw
			// vhost references <host>.key.plain directly, so its key must be
			// (re)materialized on install or it drifts from the re-issued cert.
			needs = append(needs, certNeed{host: fqdn, storeHost: store, materialize: d.intent.IsRaw()})
		}
	}
	live := func(dom *models.Domain) (string, string, bool) {
		if dom.Status == models.DomainStatusDeleting {
			return "", "", false
		}
		zoneName, ok := snap.Zones[dom.ZoneID]
		if !ok {
			return "", "", false
		}
		return dom.FQDN(zoneName), zoneName, true
	}
	for i := range snap.Domains {
		dom := &snap.Domains[i]
		fqdn, zoneName, ok := live(dom)
		if !ok {
			continue
		}
		keep = append(keep, fqdn)
		if !dom.CertOnly {
			continue
		}
		if store := certStoreHost(snap, dom, fqdn, zoneName, now); store != "" {
			needs = append(needs, certNeed{host: fqdn, storeHost: store, materialize: true})
		}
	}
	for i := range snap.Standby {
		if fqdn, _, ok := live(&snap.Standby[i].Domain); ok {
			keep = append(keep, fqdn)
		}
	}
	sort.Strings(keep)
	return needs, keep
}

// intentSet assembles the complete stream push for an agent: the rendered
// intents plus, under preflight ordering (§5/§7), every cert the agent needs
// first. Because this is the agent's complete cert set, PruneCerts lets the
// agent scrub any cert-store entry not in CertKeep. The private keys are read
// here, for the hosts pushed, and only live for the in-memory hop onto the
// stream.
func (r *Reconciler) intentSet(agent *models.Agent, snap *db.AgentPushSnapshot, desired map[string]desiredRoute, keepExtra []string, now time.Time) proxymodel.IntentSet {
	needs, keep := certPlan(snap, desired, now)
	stores := make([]string, 0, len(needs))
	for _, n := range needs {
		stores = append(stores, n.storeHost)
	}
	bundles, err := r.db.LoadCertBundles(stores)
	if err != nil {
		// Like a missing cert: never fail the push over a cert read.
		log.Printf("reconciler: cannot read certificates for agent %s: %v", agent.ID, err)
	}
	return assembleIntentSet(agent, desired, keepExtra, needs, keep, bundles, errorPagesOf(desired, snap))
}

// errorPagesOf returns the error and maintenance pages desired routes refer
// to, for callers
// that only kept the routes of a desiredBuild.
func errorPagesOf(desired map[string]desiredRoute, snap *db.AgentPushSnapshot) []proxymodel.ErrorPage {
	if snap == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []proxymodel.ErrorPage
	add := func(digest string) {
		if seen[digest] {
			return
		}
		seen[digest] = true
		if p, ok := snap.ErrorPageByDigest(digest); ok {
			out = append(out, p)
		}
	}
	for _, d := range desired {
		if ref := d.intent.ErrorPage; ref != nil {
			add(ref.Digest)
		}
		if m := d.intent.Maintenance; m != nil {
			add(m.PageDigest)
		}
	}
	sortErrorPages(out)
	return out
}

func assembleIntentSet(agent *models.Agent, desired map[string]desiredRoute, keepExtra []string, needs []certNeed, keep []string, bundles map[string]*models.Certificate, errorPages []proxymodel.ErrorPage) proxymodel.IntentSet {
	var certs []proxymodel.CertBundle
	for _, n := range needs {
		cert := bundles[n.storeHost]
		if cert == nil {
			continue
		}
		certs = append(certs, proxymodel.CertBundle{Host: n.host, CertPEM: cert.CertPEM, KeyPEM: cert.KeyPEM, MaterializeKey: n.materialize})
	}
	certKeepSet := make(map[string]struct{}, len(certs)+len(keep))
	for i := range certs {
		certKeepSet[certs[i].Host] = struct{}{}
	}
	for _, host := range keep {
		certKeepSet[host] = struct{}{}
	}
	certKeep := make([]string, 0, len(certKeepSet))
	for host := range certKeepSet {
		certKeep = append(certKeep, host)
	}
	sort.Strings(certKeep)
	// desired is a map, so both slices come out in random order. The managed
	// apply revision is a digest of this set; without a stable order an unchanged
	// desired state gets a new revision, and a new signed intent, on every push.
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Host < certs[j].Host })
	intents := sortedIntents(intentsFromDesired(desired, backendForAgent(agent)))
	return proxymodel.IntentSet{
		Intents: intents,
		Certs:   certs, Keep: keepExtra,
		PruneCerts: true, CertKeep: certKeep,
		ErrorPages: errorPages,
	}
}

// sortedIntents orders intents by artifact, then host, in place.
func sortedIntents(intents []proxymodel.RouteIntent) []proxymodel.RouteIntent {
	sort.Slice(intents, func(i, j int) bool {
		if intents[i].ArtifactID != intents[j].ArtifactID {
			return intents[i].ArtifactID < intents[j].ArtifactID
		}
		return intents[i].Route.Host < intents[j].Route.Host
	})
	return intents
}
