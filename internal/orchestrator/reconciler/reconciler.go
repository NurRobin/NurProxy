// Package reconciler is the core state-sync engine for NurProxy. It
// periodically compares desired state (DB) with actual state (agent routes +
// DNS records) and fixes any drift.
package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/failover"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/dryrun"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/configeq/caddyeq"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// AgentClient defines the operations the reconciler needs from an agent.
type AgentClient interface {
	PushRoute(ctx context.Context, agentURL, token string, route json.RawMessage) error
	DeleteRoute(ctx context.Context, agentURL, token, domain string) error
	SyncRoutes(ctx context.Context, agentURL, token string, routes []json.RawMessage) error
	GetRoutes(ctx context.Context, agentURL, token string) ([]json.RawMessage, error)
	Health(ctx context.Context, agentURL, token string) error
}

// RouteHub is the subset of the agent connection hub the reconciler uses to
// push routes to agents over their live (outbound-initiated) stream.
type RouteHub interface {
	Connected(agentID string) bool
	PublishIntents(agentID string, intents []proxymodel.RouteIntent) bool
	// PublishIntentSet pushes the intents together with any cert bundles the agent
	// must install before Apply (preflight ordering, §5/§7).
	PublishIntentSet(agentID string, set proxymodel.IntentSet) bool
}

// Reconciler periodically syncs desired state (database) with actual state
// (agent routes and DNS records).
type Reconciler struct {
	db          *db.DB
	agentClient AgentClient
	hub         RouteHub
	interval    time.Duration
	mu          sync.Mutex
	cancel      context.CancelFunc
	running     bool

	// dnsDryRun routes every DNS provider operation through the in-memory sandbox
	// instead of a real provider (#93). It also flips the source of DNS-specific
	// audit entries to "dryrun" so simulated record changes are unmistakable —
	// while non-DNS reconciler events (route push, drift, agent status) stay
	// "system", since those are not simulated by DNS sandbox mode.
	dnsDryRun bool

	// anchorRenameGrace is how long an old anchor record released by a rename
	// is kept before it may be deleted, for CNAMEs NurProxy does not track.
	anchorRenameGrace time.Duration
	// anchorWarnAt rate-limits the warning about failing anchor cleanups.
	anchorWarnAt time.Time
	// domainDNSCleanupMaxWait bounds how long an old domain record released by
	// a rename waits for the record at the new name.
	domainDNSCleanupMaxWait time.Duration
	// dnsMu serializes the domain DNS phases, which the periodic cycle and an
	// API-triggered pass (ReconcileDNSNow) may otherwise run at the same time
	// and both create a record for one name.
	dnsMu sync.Mutex
	// domainDNSLocks holds one *sync.Mutex per domain id (domainDNSLock).
	domainDNSLocks sync.Map
	// dnsReadFailures counts consecutive transient failures to read a
	// domain's DNS record (domain id -> int), so one provider hiccup does not
	// put the domain in error (dnsReadFailureLimit).
	dnsReadFailures sync.Map

	// unmanagedSeen holds, per agent, the unmanaged routes already reported
	// (newUnmanagedRoutes).
	unmanagedMu   sync.Mutex
	unmanagedSeen map[string]map[string]bool

	applyAuthority interface {
		SignApplyIntent(helperprotocol.ApplyIntent) (helperprotocol.Signed[helperprotocol.ApplyIntent], error)
	}

	// clock is the time failover decisions are made at; tests replace it.
	clock func() time.Time
	// startedAt starts the failover settle period: right after a start no
	// agent had a chance to heartbeat yet.
	startedAt time.Time
}

func (r *Reconciler) SetApplyAuthority(authority interface {
	SignApplyIntent(helperprotocol.ApplyIntent) (helperprotocol.Signed[helperprotocol.ApplyIntent], error)
}) {
	r.applyAuthority = authority
}

// New creates a Reconciler.
func New(database *db.DB, agentClient AgentClient, interval time.Duration) *Reconciler {
	return &Reconciler{
		db:                database,
		agentClient:       agentClient,
		interval:          interval,
		anchorRenameGrace: defaultAnchorRenameGrace,

		domainDNSCleanupMaxWait: defaultDomainDNSCleanupMaxWait,
		clock:                   time.Now,
		startedAt:               time.Now().UTC(),
	}
}

// SetDryRunDNS toggles DNS sandbox mode. When on, the reconciler wraps every
// resolved DNS provider with the dry-run decorator (no real API calls) and tags
// its DNS audit entries with the dry-run source so they are clearly synthetic.
func (r *Reconciler) SetDryRunDNS(on bool) {
	r.dnsDryRun = on
}

// wrapDNS returns p unchanged, or its dry-run sandbox decorator when DNS dry-run
// mode is active. Applied at every point the reconciler resolves a DNS provider.
func (r *Reconciler) wrapDNS(p provider.Provider) provider.Provider {
	if r.dnsDryRun {
		return dryrun.Wrap(p, nil)
	}
	return p
}

// SetHub attaches the agent connection hub so the reconciler can push routes to
// agents over their live stream. Without it, the reconciler falls back to the
// inbound agent client.
func (r *Reconciler) SetHub(hub RouteHub) {
	r.hub = hub
}

// PushAgentRoutes computes an agent's desired route set and delivers it over its
// live stream. It's the instant-push entry point: API handlers call it the
// moment a domain changes, so connected agents apply config without waiting for
// the next reconcile tick. A no-op if the agent isn't currently connected.
func (r *Reconciler) PushAgentRoutes(agentID string) error {
	if r.hub == nil || !r.hub.Connected(agentID) {
		return nil
	}
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		return fmt.Errorf("loading agent %s: %w", agentID, err)
	}
	desired, keepExtra, err := r.buildDesiredRoutes(agent)
	if err != nil {
		return err
	}
	r.publishIntentSet(agentID, r.intentSetFor(agent, desired, keepExtra))
	return nil
}

func (r *Reconciler) publishIntentSet(agentID string, set proxymodel.IntentSet) bool {
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		log.Printf("reconciler: cannot resolve backend for agent %s: %v", agentID, err)
		return false
	}
	backend := backendForAgent(agent)
	if backend != "nginx" && backend != "apache" {
		return r.hub.PublishIntentSet(agentID, set)
	}
	for _, intent := range set.Intents {
		if intent.Backend != backend {
			return r.hub.PublishIntentSet(agentID, set)
		}
	}
	managedHub, managed := r.hub.(interface {
		PublishManagedIntentSet(string, helperprotocol.ManagedIntentSetEnvelope) bool
	})
	if !managed || r.applyAuthority == nil {
		return r.hub.PublishIntentSet(agentID, set)
	}
	set = helperprotocol.NormalizeManagedIntentSet(set)
	helper, err := r.db.GetRecoveryHelper(agentID)
	if err != nil {
		return r.hub.PublishIntentSet(agentID, set)
	}
	deletions, err := r.db.ListManagedRouteTombstones(agentID)
	if err != nil {
		log.Printf("reconciler: cannot load managed route tombstones for agent %s: %v", agentID, err)
		return false
	}
	deletions = deletionsOutsideDesired(deletions, set.Intents)
	now := time.Now().UTC()
	revision, err := helperprotocol.Digest(set)
	if err != nil {
		log.Printf("reconciler: cannot digest managed desired state for agent %s: %v", agentID, err)
		return false
	}
	if current, currentErr := r.db.GetCurrentManagedApply(agentID); currentErr == nil &&
		current.HelperInstanceID == helper.HelperInstanceID && current.DesiredStateRevision == revision &&
		current.IntentExpiresAt.After(now.Add(30*time.Second)) {
		currentDeletionDigest, currentDigestErr := helperprotocol.Digest(current.SignedIntent.Envelope.Payload.DeletionSet)
		deletionDigest, deletionDigestErr := helperprotocol.Digest(deletions)
		if currentDigestErr == nil && deletionDigestErr == nil && currentDeletionDigest == deletionDigest {
			return managedHub.PublishManagedIntentSet(agentID, helperprotocol.ManagedIntentSetEnvelope{IntentSet: set, Intent: current.SignedIntent})
		}
	}
	intent, err := buildApplyIntent(agentID, helper.HelperInstanceID, set, now)
	if err != nil {
		log.Printf("reconciler: cannot build managed apply intent for agent %s: %v", agentID, err)
		return false
	}
	intent.DeletionSet = append([]helperprotocol.ManagedDeletion{}, deletions...)
	if err := intent.Validate(); err != nil {
		log.Printf("reconciler: managed deletion set is invalid for agent %s: %v", agentID, err)
		return false
	}
	signed, err := r.applyAuthority.SignApplyIntent(intent)
	if err != nil {
		log.Printf("reconciler: cannot sign managed apply intent for agent %s: %v", agentID, err)
		return false
	}
	if err := r.db.StoreManagedApplyIntent(agentID, signed, now); err != nil {
		log.Printf("reconciler: cannot persist managed apply intent for agent %s: %v", agentID, err)
		return false
	}
	return managedHub.PublishManagedIntentSet(agentID, helperprotocol.ManagedIntentSetEnvelope{IntentSet: set, Intent: signed})
}

// deletionsOutsideDesired drops tombstones that collide with the agent's
// desired routes or with each other. A tombstone whose resource or host is
// rendered again (a domain moved away and back, or a new domain reusing a
// deleted host) and a second tombstone for an already listed host would put
// the same vhost file into one signed apply twice; the helper rejects that,
// and every apply on the agent would stay blocked. Hosts are compared by the
// managed vhost file they map to, which is case-sensitive: App.example.com
// and app.example.com are two files, and the tombstone for one must not be
// dropped because the other is rendered.
func deletionsOutsideDesired(deletions []helperprotocol.ManagedDeletion, intents []proxymodel.RouteIntent) []helperprotocol.ManagedDeletion {
	resources := make(map[string]struct{}, len(intents))
	files := make(map[string]struct{}, len(intents)+len(deletions))
	for _, intent := range intents {
		resources[intent.ArtifactID] = struct{}{}
		files[helperprotocol.ManagedVhostKey(intent.Route.Host)] = struct{}{}
	}
	kept := make([]helperprotocol.ManagedDeletion, 0, len(deletions))
	for _, deletion := range deletions {
		if _, rendered := resources[deletion.ResourceID]; rendered {
			continue
		}
		key := helperprotocol.ManagedVhostKey(deletion.Host)
		if _, taken := files[key]; taken {
			continue
		}
		files[key] = struct{}{}
		kept = append(kept, deletion)
	}
	return kept
}

func buildApplyIntent(agentID, helperInstanceID string, set proxymodel.IntentSet, issued time.Time) (helperprotocol.ApplyIntent, error) {
	set = helperprotocol.NormalizeManagedIntentSet(set)
	if err := set.Validate(); err != nil {
		return helperprotocol.ApplyIntent{}, err
	}
	revision, err := helperprotocol.Digest(set)
	if err != nil {
		return helperprotocol.ApplyIntent{}, err
	}
	resources := make([]string, 0, len(set.Intents))
	resourceSet := make(map[string]struct{}, len(set.Intents)+len(set.Certs))
	routes := append([]proxymodel.RouteIntent(nil), set.Intents...)
	for _, route := range routes {
		if _, exists := resourceSet[route.ArtifactID]; !exists {
			resources = append(resources, route.ArtifactID)
			resourceSet[route.ArtifactID] = struct{}{}
		}
	}
	for _, certificate := range set.Certs {
		resourceID := helperprotocol.CertificateResourceID(certificate.Host)
		if _, exists := resourceSet[resourceID]; !exists {
			resources = append(resources, resourceID)
			resourceSet[resourceID] = struct{}{}
		}
	}
	sort.Strings(resources)
	artifacts, err := helperprotocol.CertificateArtifacts(set.Certs)
	if err != nil {
		return helperprotocol.ApplyIntent{}, err
	}
	if artifacts == nil {
		artifacts = []helperprotocol.LogicalArtifact{}
	}
	if routes == nil {
		routes = []proxymodel.RouteIntent{}
	}
	intent := helperprotocol.ApplyIntent{
		AgentID: agentID, HelperInstanceID: helperInstanceID,
		OperationID: "apply-" + revision[:24] + "-" + strconv.FormatInt(issued.UnixNano(), 36), DesiredStateRevision: revision,
		Resources: resources, Artifacts: artifacts, DeletionSet: []helperprotocol.ManagedDeletion{}, Routes: routes,
		PruneCertificates: set.PruneCerts, CertificateKeep: append([]string{}, set.CertKeep...),
		AuthorizationKind:    helperprotocol.AuthorizationStoredConvergence,
		AuthorizationEventID: "desired-" + revision[:24],
		IssuedAt:             issued.Format(time.RFC3339Nano), ExpiresAt: issued.Add(5 * time.Minute).Format(time.RFC3339Nano),
	}
	if err := intent.Validate(); err != nil {
		return helperprotocol.ApplyIntent{}, err
	}
	return intent, nil
}

// intentSetFor assembles the complete stream push for an agent: the rendered
// intents plus, under preflight ordering (§5/§7), every cert the agent needs
// FIRST — the agent installs the certs (InstallCerts) before applying the
// referencing config, so a generated config never validates against a missing
// cert file. Cert-only domains have no intent but still need their cert
// installed (§7). Because this is the agent's complete cert set, PruneCerts
// lets the agent scrub any cert-store entry not in CertKeep — cleaning up a
// deleted host's cert (notably a cert-only host with no vhost to drive
// removal). Used by both the instant push and the periodic tick, so the two
// paths cannot drift apart.
func (r *Reconciler) intentSetFor(agent *models.Agent, desired map[string]desiredRoute, keepExtra []string) proxymodel.IntentSet {
	certs := r.gatherCerts(desired)
	certs = append(certs, r.gatherCertOnlyCerts(agent)...)
	certKeepSet := make(map[string]struct{}, len(certs))
	for i := range certs {
		certKeepSet[certs[i].Host] = struct{}{}
	}
	for _, host := range r.liveCertificateKeep(agent) {
		certKeepSet[host] = struct{}{}
	}
	certKeep := make([]string, 0, len(certKeepSet))
	for host := range certKeepSet {
		certKeep = append(certKeep, host)
	}
	sort.Strings(certKeep)
	// desired is a map, so both slices come out in random order. The managed
	// apply revision is a digest of this set; without a stable order an unchanged
	// desired state gets a new revision, and a new signed intent, on every tick.
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Host < certs[j].Host })
	intents := intentsFromDesired(desired, backendForAgent(agent))
	sort.Slice(intents, func(i, j int) bool {
		if intents[i].ArtifactID != intents[j].ArtifactID {
			return intents[i].ArtifactID < intents[j].ArtifactID
		}
		return intents[i].Route.Host < intents[j].Route.Host
	})
	return proxymodel.IntentSet{
		Intents: intents,
		Certs:   certs, Keep: keepExtra,
		PruneCerts: true, CertKeep: certKeep,
	}
}

func (r *Reconciler) liveCertificateKeep(agent *models.Agent) []string {
	domains, err := r.db.ListDomainsByAgent(agent.ID)
	if err != nil {
		log.Printf("reconciler: cannot list live certificate consumers for agent %s: %v", agent.ID, err)
		return nil
	}
	zoneNames := make(map[string]string)
	hosts := make([]string, 0, len(domains))
	for i := range domains {
		domain := &domains[i]
		if domain.Status == models.DomainStatusDeleting {
			continue
		}
		zoneName, ok := zoneNames[domain.ZoneID]
		if !ok {
			zone, zoneErr := r.db.GetZone(domain.ZoneID)
			if zoneErr != nil {
				continue
			}
			zoneName = zone.Name
			zoneNames[domain.ZoneID] = zoneName
		}
		hosts = append(hosts, domain.FQDN(zoneName))
	}
	hosts = append(hosts, r.standbyHosts(agent)...)
	sort.Strings(hosts)
	return hosts
}

// gatherCertOnlyCerts collects the cert bundles for an agent's cert-only domains
// (§7): NurProxy issues + renews their certificate and installs it on the agent,
// but renders no vhost, so they are excluded from the desired route set and their
// certs must be gathered here to ride the push. A domain whose cert is not issued
// yet is skipped (it installs on the next push after issuance); when its cert is
// present the domain flips to active so the dashboard reflects "cert ready".
func (r *Reconciler) gatherCertOnlyCerts(agent *models.Agent) []proxymodel.CertBundle {
	domains, err := r.db.ListDomainsByAgent(agent.ID)
	if err != nil {
		log.Printf("reconciler: cannot list cert-only domains for agent %s: %v", agent.ID, err)
		return nil
	}
	var bundles []proxymodel.CertBundle
	for i := range domains {
		dom := &domains[i]
		if !dom.CertOnly || dom.Status == models.DomainStatusDeleting {
			continue
		}
		zone, zErr := r.db.GetZone(dom.ZoneID)
		if zErr != nil {
			continue
		}
		fqdn := dom.FQDN(zone.Name)
		cert := r.certForDomain(dom, fqdn, zone.Name)
		if cert == nil {
			continue // not issued yet; installs on a later push
		}
		bundles = append(bundles, proxymodel.CertBundle{Host: fqdn, CertPEM: cert.CertPEM, KeyPEM: cert.KeyPEM, MaterializeKey: true})
		if dom.Status != models.DomainStatusActive {
			if uErr := r.db.UpdateDomainStatus(dom.ID, models.DomainStatusActive, ""); uErr != nil {
				log.Printf("reconciler: failed to mark cert-only domain %d active: %v", dom.ID, uErr)
			}
		}
	}
	return bundles
}

// RepushCertForHost re-pushes the config + cert bundle to every agent serving
// host (an FQDN): the primary agent and, for a domain with failover backups,
// each standby agent (#74), so a centrally-renewed certificate reaches all of
// them and is reloaded. It is the post-renewal hook the TLS Renewer calls (§7):
// it resolves host -> domain -> servers -> agents, then re-runs each agent's
// instant push, which gathers the now-renewed cert from the store and rides it
// down the agent-initiated stream ahead of the intents (preflight ordering). It
// satisfies tls.Reloader. Best-effort by contract: if an agent is offline
// PushAgentRoutes is a no-op and the agent re-syncs (with the fresh cert) on
// reconnect; the first push error is returned after all agents were tried.
func (r *Reconciler) RepushCertForHost(_ context.Context, host string) error {
	if strings.HasPrefix(host, "*.") {
		// A zone wildcard cert is installed on every agent serving one of its
		// domains, each copy keyed by that domain's FQDN.
		agentIDs, err := r.agentsUsingWildcard(host)
		if err != nil {
			return fmt.Errorf("resolving agents for wildcard %q: %w", host, err)
		}
		var firstErr error
		for _, id := range agentIDs {
			if pErr := r.PushAgentRoutes(id); pErr != nil && firstErr == nil {
				firstErr = pErr
			}
		}
		return firstErr
	}
	agentIDs, err := r.agentsServingHost(host)
	if err != nil {
		return err
	}
	// No domain matching this host (e.g. it was deleted) means nothing to push;
	// the stored cert simply has no current consumer.
	var first error
	for _, agentID := range agentIDs {
		if pErr := r.PushAgentRoutes(agentID); pErr != nil && first == nil {
			first = pErr
		}
	}
	return first
}

// gatherCerts collects the cert bundles for the FQDNs in the desired route set, so
// they can ride the push and be installed before Apply (preflight ordering,
// §5/§7). A host with no stored certificate is simply skipped (built-in Caddy
// self-ACME fallback, §7); a lookup error is logged and skipped rather than failing
// the whole push (invariant #4). The returned bundles carry the decrypted private
// key only for the in-memory hop onto the TLS stream — the agent re-encrypts it at
// rest on install.
func (r *Reconciler) gatherCerts(desired map[string]desiredRoute) []proxymodel.CertBundle {
	if len(desired) == 0 {
		return nil
	}
	bundles := make([]proxymodel.CertBundle, 0, len(desired))
	for fqdn, d := range desired {
		cert := r.certForDomain(d.domain, fqdn, d.zoneName)
		if cert == nil {
			// No cert for this host yet (or lookup failed): skip — the host either
			// has no central cert or falls back to self-ACME. Never fail the push.
			continue
		}
		bundles = append(bundles, proxymodel.CertBundle{
			// Keyed by the route's FQDN, not cert.Host: a shared zone wildcard
			// cert is installed once per domain under that domain's name, so the
			// agent's per-host install and prune paths see an ordinary host cert.
			Host:    fqdn,
			CertPEM: cert.CertPEM,
			KeyPEM:  cert.KeyPEM,
			// A raw vhost is rendered centrally and references the conventional
			// <host>.key.plain directly; the backend skips CertPaths for raw routes,
			// so the plaintext key must be (re)materialized on install or it drifts
			// from the re-issued cert (cert/key mismatch blocking all applies).
			MaterializeKey: d.intent.IsRaw(),
		})
	}
	if len(bundles) == 0 {
		return nil
	}
	return bundles
}

// intentsFromDesired flattens the desired route map into the intent snapshot
// pushed over the stream (the canonical wire format, §3/B1). backend tags each
// intent with the agent's actual proxy backend so the round-tripped artifact is
// stored with correct metadata (a hardcoded "caddy" would mislabel nginx/apache
// agents).
func intentsFromDesired(desired map[string]desiredRoute, backend string) []proxymodel.RouteIntent {
	intents := make([]proxymodel.RouteIntent, 0, len(desired))
	for _, d := range desired {
		intents = append(intents, proxymodel.RouteIntent{
			ArtifactID: d.artifactID,
			Backend:    backend,
			Route:      d.intent,
		})
	}
	return intents
}

// backendForAgent reports the proxy backend an agent renders with, so pushed
// intents carry the right backend tag (§3/B1). An existing-mode agent uses its
// detected host proxy (nginx/apache/caddy); a built-in agent — or one whose
// detection has not landed yet — renders with the bundled Caddy.
func backendForAgent(agent *models.Agent) string {
	if agent != nil && agent.ProxyMode == "existing" &&
		agent.ProxyDetection != nil && agent.ProxyDetection.Kind != "" {
		return agent.ProxyDetection.Kind
	}
	return "caddy"
}

// Start launches the periodic reconciliation loop in a background goroutine.
func (r *Reconciler) Start(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.running {
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.running = true

	go r.loop(ctx)
}

// Stop halts the periodic loop. It is safe to call even if the loop is not
// running.
func (r *Reconciler) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.running {
		return
	}

	r.cancel()
	r.running = false
}

// Running reports whether the reconciliation loop is active.
func (r *Reconciler) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

func (r *Reconciler) loop(ctx context.Context) {
	// Run once immediately, then on the ticker.
	if err := r.RunOnce(ctx); err != nil {
		log.Printf("reconciler: initial cycle failed: %v", err)
	}

	// A timer (reset each cycle) lets us pick up interval changes made through
	// the dashboard settings without restarting the orchestrator.
	timer := time.NewTimer(r.currentInterval())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := r.RunOnce(ctx); err != nil {
				log.Printf("reconciler: cycle failed: %v", err)
			}
			timer.Reset(r.currentInterval())
		}
	}
}

// currentInterval returns the configured reconciler interval, re-reading the
// reconciler_interval setting on each cycle so changes take effect live. It
// falls back to the interval the reconciler was constructed with.
func (r *Reconciler) currentInterval() time.Duration {
	if v, err := r.db.GetSetting("reconciler_interval"); err == nil && v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 5 {
			return time.Duration(secs) * time.Second
		}
	}
	return r.interval
}

// RunOnce executes a single reconciliation cycle. It is safe to call
// concurrently with the periodic loop. A clean cycle logs nothing of its own;
// failed phases are logged where they fail and counted in a closing line.
func (r *Reconciler) RunOnce(ctx context.Context) error {
	failed := 0

	if err := r.reconcileAgents(ctx); err != nil {
		log.Printf("reconciler: agents phase failed: %v", err)
		failed++
		// Continue with the other phases even if agents fail.
	}

	// Tear down domains marked for deletion before reconciling the rest, so we
	// don't re-create records/routes for them.
	if err := r.reconcileDeletions(ctx); err != nil {
		log.Printf("reconciler: deletions phase failed: %v", err)
		failed++
	}

	// Finalize deferred cascade deletions (#104): a parent (server/agent/zone)
	// whose cascade was requested is removed once every one of its domains has
	// finished the reconciler teardown above — never before, so DNS records and
	// certs are always cleaned up through the audited path.
	r.finalizePendingParentDeletions()

	// Drop zone wildcard certs whose last consumer just went away (deleted,
	// opted out, or moved zones) before the pushes below gather certs.
	r.pruneUnusedWildcardCerts()

	// Reconcile routes for each adopted agent.
	agents, err := r.db.ListAgents()
	if err != nil {
		return fmt.Errorf("listing agents for route reconciliation: %w", err)
	}
	for i := range agents {
		if agents[i].Status != models.AgentStatusAdopted {
			continue
		}
		if err := r.reconcileRoutes(ctx, &agents[i]); err != nil {
			log.Printf("reconciler: routes for agent %s failed: %v", agents[i].ID, err)
			failed++
		}
	}

	r.runDomainDNSPhases(ctx)

	if err := r.reconcileAgentDNS(ctx); err != nil {
		log.Printf("reconciler: agent DNS phase failed: %v", err)
		failed++
	}

	// Delete anchor records released by agent renames/deletions (#152). Runs
	// after reconcileAgentDNS so a record an agent re-adopted this cycle has
	// already been taken back out of the queue.
	if err := r.reconcileAgentAnchorCleanups(ctx); err != nil {
		log.Printf("reconciler: anchor cleanup phase failed: %v", err)
		failed++
	}

	if failed > 0 {
		log.Printf("reconciler: cycle finished with %d failed phase(s)", failed)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

// reconcileAgents derives each adopted agent's online/offline state from the
// freshness of its last heartbeat — NOT from whether the orchestrator can reach
// the agent inbound. Agents live behind NAT/firewalls and dial home; an inbound
// probe would (wrongly) report every such agent as offline. The agent proves it
// is alive by heartbeating out; if those stop arriving for longer than the
// configured timeout, we mark it offline.
func (r *Reconciler) reconcileAgents(_ context.Context) error {
	agents, err := r.db.ListAgents()
	if err != nil {
		return fmt.Errorf("listing agents: %w", err)
	}

	timeout := r.offlineTimeout()
	now := time.Now().UTC()

	for i := range agents {
		a := &agents[i]
		if a.Status != models.AgentStatusAdopted && a.Status != models.AgentStatusOffline {
			continue
		}

		stale := a.LastSeen == nil || now.Sub(a.LastSeen.UTC()) > timeout

		if stale {
			if a.Status != models.AgentStatusOffline {
				if dbErr := r.db.UpdateAgentStatus(a.ID, models.AgentStatusOffline); dbErr != nil {
					log.Printf("reconciler: failed to mark agent %s offline: %v", a.ID, dbErr)
				}
				r.audit("agent", a.ID, "status_change", fmt.Sprintf("marked offline: no heartbeat for > %s", timeout))
			}
			continue
		}

		// Heartbeat is fresh. The heartbeat handler normally flips offline->adopted
		// on receipt; this covers the case where last_seen was refreshed by another
		// path (e.g. a live event stream) while the row still read offline.
		if a.Status == models.AgentStatusOffline {
			if dbErr := r.db.UpdateAgentStatus(a.ID, models.AgentStatusAdopted); dbErr != nil {
				log.Printf("reconciler: failed to mark agent %s adopted: %v", a.ID, dbErr)
			}
			r.audit("agent", a.ID, "status_change", "agent came back online")
		}
	}

	return nil
}

// newUnmanagedRoutes remembers the unmanaged routes currently on an agent and
// returns, sorted, the ones that were not there on the previous pass. The
// memory lasts as long as the process: after a restart each is reported once
// more.
func (r *Reconciler) newUnmanagedRoutes(agentID string, current map[string]bool) []string {
	r.unmanagedMu.Lock()
	defer r.unmanagedMu.Unlock()
	var fresh []string
	for fqdn := range current {
		if !r.unmanagedSeen[agentID][fqdn] {
			fresh = append(fresh, fqdn)
		}
	}
	sort.Strings(fresh)
	if r.unmanagedSeen == nil {
		r.unmanagedSeen = map[string]map[string]bool{}
	}
	if len(current) == 0 {
		delete(r.unmanagedSeen, agentID)
	} else {
		r.unmanagedSeen[agentID] = current
	}
	return fresh
}

// offlineTimeout is how long an agent may go without a heartbeat before it is
// considered offline. It reads the agent_offline_timeout setting (seconds),
// clamped to a sane floor so a misconfiguration can't make agents flap.
func (r *Reconciler) offlineTimeout() time.Duration {
	return failover.OfflineTimeout(r.db)
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// buildDesiredRoutes computes the route set an agent should be serving, keyed by
// FQDN, straight from the database. It is shared by the inbound reconcile path
// and by PushAgentRoutes (which delivers the same set over the agent's stream),
// so both paths always agree on desired state.
func (r *Reconciler) buildDesiredRoutes(agent *models.Agent) (map[string]desiredRoute, []string, error) {
	domains, err := r.db.ListDomainsByAgent(agent.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing domains for agent %s: %w", agent.ID, err)
	}

	// Domains this agent holds as warm standby for failover (#74): the same
	// route, proxied to the backup server on this agent, under its own
	// artifact identity.
	standby, err := r.db.ListStandbyDomains(agent.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing standby domains for agent %s: %w", agent.ID, err)
	}
	sources := make([]desiredSource, 0, len(domains)+len(standby))
	for i := range domains {
		sources = append(sources, desiredSource{domain: &domains[i], serverID: domains[i].ServerID, artifactID: artifactIDForDomain(domains[i].ID)})
	}
	for i := range standby {
		sd := &standby[i]
		sources = append(sources, desiredSource{domain: &sd.Domain, serverID: sd.Server.ID, artifactID: db.StandbyArtifactID(sd.Domain.ID, agent.ID), standby: true})
	}

	zoneNames := make(map[string]string) // zoneID -> name

	// keepExtra holds generated artifact paths the agent must RETAIN even though
	// they are not in the pushed intents this round — currently the drifted ones we
	// skip (awaiting review). The agent's prune keeps applied-targets ∪ keepExtra,
	// so a drifted file is never mistaken for a deleted domain's orphan (invariant #3).
	var keepExtra []string

	desiredByFQDN := make(map[string]desiredRoute)
	for _, src := range sources {
		dom := src.domain

		// Domains being deleted are handled by reconcileDeletions; do not
		// (re-)push routes for them here.
		if dom.Status == models.DomainStatusDeleting {
			continue
		}

		// Cert-only domains get a certificate installed on the agent but NO vhost
		// (§7): the operator hand-writes the config. Exclude them from the route
		// set; their certs ride the push via gatherCertOnlyCerts.
		if dom.CertOnly {
			continue
		}

		// Resolve zone name from the domain's zone.
		zoneName, ok := zoneNames[dom.ZoneID]
		if !ok {
			zone, zErr := r.db.GetZone(dom.ZoneID)
			if zErr != nil {
				log.Printf("reconciler: cannot resolve zone %s for domain %d: %v", dom.ZoneID, dom.ID, zErr)
				continue
			}
			zoneName = zone.Name
			zoneNames[dom.ZoneID] = zoneName
		}
		fqdn := dom.FQDN(zoneName)

		// Resolve server address.
		srv, sErr := r.db.GetServer(src.serverID)
		if sErr != nil {
			log.Printf("reconciler: cannot resolve server %s for domain %d: %v", src.serverID, dom.ID, sErr)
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
		storedArt, artErr := r.db.GetConfigArtifact(artifactID)

		// Drift = review, not bulldoze (§11, invariant #3): if this domain's
		// artifact is in an unresolved drifted state, do NOT push it — leave the
		// operator's on-disk change in place until they Accept or Reject it. The
		// opt-in per-agent auto-reconcile policy overrides this, restoring the old
		// hands-off auto-correction (the artifact is pushed normally so the agent
		// re-applies the generated content over the drift). DNS reconciliation is
		// untouched by this gate — it stays automatic.
		if !agent.AutoReconcileConfig && artErr == nil && storedArt.Drifted {
			log.Printf("reconciler: skipping push for %s (artifact %s drifted, awaiting review)", fqdn, artifactID)
			// Retain the drifted file: it is under review, not deleted. Without this
			// the agent's prune would treat the skipped file as an orphan and remove
			// it, clobbering the operator's edit (invariant #3).
			if storedArt.Target.Path != "" {
				keepExtra = append(keepExtra, storedArt.Target.Path)
			}
			continue
		}

		var intent proxymodel.Route
		if artErr == nil && storedArt.Source == models.ArtifactSourceManual {
			// The operator's accepted hand-edit (drift-accept / raw-edit / rollback to
			// a manual version) is authoritative: push the stored content verbatim as a
			// raw intent so the agent re-applies exactly those bytes (idempotent with
			// on-disk) instead of re-rendering from the domain and clobbering the edit
			// (§6/§11). The artifact stays in the desired set, so the Fix-1 prune never
			// mistakes it for an orphan.
			intent = proxymodel.Route{
				Host: fqdn,
				Raw:  proxymodel.RawConfig{Backend: backendForAgent(agent), Content: storedArt.Content},
			}
		} else {
			routeAddrs, rErr := r.db.PathRouteAddrs(*dom)
			intent = caddygen.ConfigFromDomain(*dom, fqdn, srv.Address, routeAddrs)
			// The agent's helper refuses the whole apply batch when one route
			// fails validation. Hold back only this route, keep its current
			// file on the agent (like a drifted artifact) and show the reason
			// on the domain, so one bad stored value neither blocks the other
			// domains nor goes unnoticed. Path routes the agent's backend
			// cannot render are held back the same way: an older agent would
			// drop them without a word.
			vErr := rErr
			if vErr == nil {
				vErr = intent.Validate()
			}
			if vErr == nil && len(intent.PathRoutes) > 0 {
				vErr = dom.ProxyConfig.CheckRoutesSupported(agent.ProxyCapabilities, backendForAgent(agent))
			}
			if vErr != nil {
				log.Printf("reconciler: not pushing domain %d (%s): stored proxy settings are invalid: %v", dom.ID, fqdn, vErr)
				if dErr := r.db.UpdateDomainStatus(dom.ID, models.DomainStatusError, fmt.Sprintf("proxy settings are invalid, fix them to apply this domain again: %v", vErr)); dErr != nil {
					log.Printf("reconciler: failed to update domain status: %v", dErr)
				}
				if artErr == nil && storedArt.Target.Path != "" {
					keepExtra = append(keepExtra, storedArt.Target.Path)
				}
				// An operator change waiting for this route (e.g. reset to model)
				// will not be applied while the settings are invalid; say so on the
				// artifact instead of leaving it "applying" forever.
				if artErr == nil && storedArt.ApplyState == models.ArtifactStateApplying {
					if sErr := r.db.SetConfigArtifactApplyState(artifactID, models.ArtifactStateApplyFailed, fmt.Sprintf("not applied: the domain's proxy settings are invalid: %v", vErr)); sErr != nil {
						log.Printf("reconciler: failed to flag artifact %s: %v", artifactID, sErr)
					}
				}
				continue
			}
		}

		// route (Caddy JSON) feeds only the inbound same-host fallback; the stream
		// path uses intent. A raw intent for a file backend can't render to Caddy
		// JSON, so fall back to the raw bytes there (the fallback never serves a
		// file backend anyway). Read them from the intent, not storedArt: a raw
		// intent can also come from the domain row's manual config before any
		// artifact exists (ConfigFromDomain), where storedArt is nil.
		route, gErr := caddygen.GenerateRoute(intent)
		if gErr != nil {
			if intent.IsRaw() {
				route = json.RawMessage(intent.Raw.Content)
			} else {
				log.Printf("reconciler: cannot generate route for domain %d (%s): %v", dom.ID, fqdn, gErr)
				if dErr := r.db.UpdateDomainStatus(dom.ID, models.DomainStatusError, fmt.Sprintf("route generation failed: %v", gErr)); dErr != nil {
					log.Printf("reconciler: failed to update domain status: %v", dErr)
				}
				continue
			}
		}

		desiredByFQDN[fqdn] = desiredRoute{
			domain:     dom,
			fqdn:       fqdn,
			zoneName:   zoneName,
			route:      route,
			intent:     intent,
			artifactID: artifactID,
			standby:    src.standby,
		}
	}

	return desiredByFQDN, keepExtra, nil
}

// desiredSource is one route an agent should serve: a domain whose primary
// server is on the agent, or a standby copy for a domain with a backup server
// on it (#74).
type desiredSource struct {
	domain     *models.Domain
	serverID   string
	artifactID string
	standby    bool
}

func (r *Reconciler) reconcileRoutes(ctx context.Context, agent *models.Agent) error {
	desiredByFQDN, keepExtra, err := r.buildDesiredRoutes(agent)
	if err != nil {
		return err
	}

	// Prefer the live stream: if the agent holds an open connection, push the
	// desired set down it and stop. This is the path that works behind NAT (the
	// agent dialed us) and the one to rely on in production; the agent applies
	// the set locally and reports domain status back via its ACK. The inbound
	// diff below is the fallback for same-host / port-forwarded setups where the
	// orchestrator can reach the agent directly. Keep carries the drifted-but-retained
	// paths so the agent's prune doesn't mistake them for orphans (invariant #3).
	if r.hub != nil && r.hub.Connected(agent.ID) {
		// Same push as PushAgentRoutes (§5/§7): the periodic tick must also carry
		// the cert bundles (incl. cert-only hosts) and the prune/keep set, or an
		// agent that missed the instant push (or lost its cert store) keeps
		// receiving TLS configs it can never validate — and deleted hosts' certs
		// would never get scrubbed by the tick.
		r.publishIntentSet(agent.ID, r.intentSetFor(agent, desiredByFQDN, keepExtra))
		return nil
	}

	// The inbound fallback authenticates with the agent's plaintext token
	// (decrypted from the master-key-encrypted store). The stored hash is no
	// longer a credential — accepting it made the hash pass-equivalent and a DB
	// leak yielded working agent credentials.
	agentToken, err := r.db.GetAgentToken(agent.ID)
	if err != nil {
		return fmt.Errorf("loading inbound credentials for agent %s: %w", agent.ID, err)
	}
	if agentToken == "" {
		// Pre-migration row that has not heartbeated since: no inbound
		// credentials yet. The agent-dialed stream remains the control path;
		// the token backfills on its next authenticated request.
		log.Printf("reconciler: agent %s has no stored inbound token yet; skipping inbound sync", agent.ID)
		return nil
	}

	// Get actual routes from the agent.
	actualRoutes, err := r.agentClient.GetRoutes(ctx, agent.APIURL, agentToken)
	if err != nil {
		return fmt.Errorf("getting routes from agent %s: %w", agent.ID, err)
	}

	// Build a map of actual routes keyed by the host(s) in their match.
	actualByFQDN := make(map[string]json.RawMessage)
	for _, raw := range actualRoutes {
		fqdn := extractHostFromRoute(raw)
		if fqdn != "" {
			actualByFQDN[fqdn] = raw
		}
	}

	// Diff: desired vs actual.
	for fqdn, desired := range desiredByFQDN {
		actual, exists := actualByFQDN[fqdn]
		if !exists {
			// Missing on agent — push it.
			log.Printf("reconciler: pushing missing route for %s to agent %s", fqdn, agent.ID)
			if pErr := r.agentClient.PushRoute(ctx, agent.APIURL, agentToken, desired.route); pErr != nil {
				log.Printf("reconciler: failed to push route for %s: %v", fqdn, pErr)
				if dErr := r.markInboundError(desired, fmt.Sprintf("route push failed: %v", pErr)); dErr != nil {
					log.Printf("reconciler: failed to update domain status: %v", dErr)
				}
				r.audit("domain", fmt.Sprintf("%d", desired.domain.ID), "route_push_failed", pErr.Error())
				continue
			}
			r.audit("domain", fmt.Sprintf("%d", desired.domain.ID), "route_pushed", "pushed missing route to agent")
			if dErr := r.markInboundApplied(desired, fqdn); dErr != nil {
				log.Printf("reconciler: failed to mark domain applied: %v", dErr)
			}
			continue
		}

		// Route exists — check for config mismatch.
		if routesMatch(desired.route, actual) {
			// All good — keep last_synced fresh so the dashboard reflects the
			// most recent successful reconciliation.
			if dErr := r.markInboundApplied(desired, fqdn); dErr != nil {
				log.Printf("reconciler: failed to mark domain applied: %v", dErr)
			}
			continue
		}

		// Config mismatch detected.
		if desired.domain.ManualConfig {
			// Respect manual config — warn but don't overwrite.
			log.Printf("reconciler: drift detected for %s (manual_config=true), skipping correction", fqdn)
			r.audit("domain", fmt.Sprintf("%d", desired.domain.ID), "drift_detected", "manual config — not overwriting")
			continue
		}

		// Push corrected route.
		log.Printf("reconciler: fixing drift for %s on agent %s", fqdn, agent.ID)
		if pErr := r.agentClient.PushRoute(ctx, agent.APIURL, agentToken, desired.route); pErr != nil {
			log.Printf("reconciler: failed to fix drift for %s: %v", fqdn, pErr)
			if dErr := r.markInboundError(desired, fmt.Sprintf("drift fix failed: %v", pErr)); dErr != nil {
				log.Printf("reconciler: failed to update domain status: %v", dErr)
			}
			r.audit("domain", fmt.Sprintf("%d", desired.domain.ID), "drift_fix_failed", pErr.Error())
			continue
		}
		r.audit("domain", fmt.Sprintf("%d", desired.domain.ID), "drift_fixed", "pushed corrected route to agent")
		// Route the drift-fix through the same applied path as the push/match cases so
		// it honors the §78 degraded check (a central-TLS domain with no issued cert
		// is marked "degraded", not a bare "active" that hides the plaintext downgrade).
		if dErr := r.markInboundApplied(desired, fqdn); dErr != nil {
			log.Printf("reconciler: failed to mark domain applied: %v", dErr)
		}
	}

	// Check for unmanaged routes (on agent but not in DB). A route that
	// stays is reported once, not on every cycle; one that went away and
	// came back is reported again.
	unmanaged := map[string]bool{}
	for fqdn := range actualByFQDN {
		if _, desired := desiredByFQDN[fqdn]; !desired {
			unmanaged[fqdn] = true
		}
	}
	for _, fqdn := range r.newUnmanagedRoutes(agent.ID, unmanaged) {
		log.Printf("reconciler: WARNING unmanaged route %s on agent %s", fqdn, agent.ID)
		r.audit("agent", agent.ID, "unmanaged_route", fmt.Sprintf("unmanaged route detected: %s", fqdn))
	}

	return nil
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

func (r *Reconciler) reconcileDNS(ctx context.Context) error {
	domains, err := r.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return fmt.Errorf("listing domains: %w", err)
	}

	for i := range domains {
		r.reconcileDomainDNSByID(ctx, domains[i].ID)
	}
	return nil
}

// reconcileDomainDNSByID converges one domain's record under its DNS lock,
// from a fresh read of the domain: the list a cycle starts from can be stale
// by the time a domain's turn comes (a takeover may have stored a record
// meanwhile).
func (r *Reconciler) reconcileDomainDNSByID(ctx context.Context, domainID int64) {
	lk := r.domainDNSLock(domainID)
	lk.Lock()
	defer lk.Unlock()
	dom, err := r.db.GetDomain(domainID)
	if err != nil {
		if !errors.Is(err, db.ErrDomainNotFound) {
			log.Printf("reconciler: DNS pass for domain %d: %v", domainID, err)
		}
		return
	}
	r.reconcileDomainDNS(ctx, dom)
}

// failDomainDNS records why the domain's DNS record could not be converged:
// on the domain (dns_error, shown as its error until a later pass succeeds),
// in the log and, when audit is set, in the audit log.
func (r *Reconciler) failDomainDNS(dom *models.Domain, msg, audit string) {
	log.Printf("reconciler: domain %d: %s", dom.ID, msg)
	if err := r.db.SetDomainDNSError(dom.ID, msg); err != nil {
		log.Printf("reconciler: %v", err)
	}
	if audit != "" {
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), audit, msg)
	}
}

// dnsReadFailureLimit is how many reconcile passes in a row may fail to read
// a domain's DNS record before the domain shows the error. A single provider
// API blip or rate limit then stays in the log; a lasting failure is still
// reported on the domain.
const dnsReadFailureLimit = 3

// noteDNSReadFailure counts one more consecutive failure to read the domain's
// record and returns the new count. Callers hold the domain's DNS lock.
func (r *Reconciler) noteDNSReadFailure(domainID int64) int {
	n := 1
	if v, ok := r.dnsReadFailures.Load(domainID); ok {
		n = v.(int) + 1
	}
	r.dnsReadFailures.Store(domainID, n)
	return n
}

// dnsConverged clears a DNS error recorded by an earlier pass.
func (r *Reconciler) dnsConverged(dom *models.Domain) {
	if dom.DNSError == "" {
		return
	}
	if err := r.db.ClearDomainDNSError(dom.ID); err != nil {
		log.Printf("reconciler: %v", err)
	}
}

// reconcileDomainDNS converges one domain's CNAME: create or adopt it when the
// domain has none, otherwise fix content and proxy drift. Every way it can
// fail to put the record in place is recorded on the domain (failDomainDNS),
// so a domain without its record always names the reason. Callers hold the
// domain's DNS lock.
func (r *Reconciler) reconcileDomainDNS(ctx context.Context, dom *models.Domain) {
	// Skip domains not in an actionable state.
	if dom.Status == models.DomainStatusDeleting {
		return
	}

	// Cert-only domains: NurProxy issues the cert (DNS-01 challenge records are
	// handled by the issuer) but does NOT manage the public record — the
	// operator owns DNS for their own hand-written vhost (§7).
	if dom.CertOnly {
		return
	}

	// Resolve zone -> provider chain.
	zone, zErr := r.db.GetZone(dom.ZoneID)
	if zErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS not managed: cannot read zone %s: %v", dom.ZoneID, zErr), "")
		return
	}

	prov, pErr := r.db.GetProvider(zone.ProviderID)
	if pErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS not managed: cannot read DNS provider %s of zone %s: %v", zone.ProviderID, zone.Name, pErr), "")
		return
	}

	dnsProvider, pErr := provider.Get(prov.Type)
	if pErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS not managed: DNS provider type %s of zone %s is not available: %v", prov.Type, zone.Name, pErr), "")
		return
	}
	dnsProvider = r.wrapDNS(dnsProvider)

	// Merge zone's external ID into provider config for DNS API calls.
	provConfig := mergeZoneIDIntoConfig(prov.Config, zone.ExternalID)

	fqdn := dom.FQDN(zone.Name)

	// Resolve the CNAME target: the primary server's agent, or with failover
	// backups the agent the failover decision picks (#74).
	agent, aErr := r.selectDNSTarget(dom)
	if aErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS record for %s not created: cannot resolve the failover target: %v", fqdn, aErr), "")
		return
	}

	expectedTarget := agent.FQDN
	if expectedTarget == "" {
		r.failDomainDNS(dom, fmt.Sprintf("DNS record for %s not created: agent %s has no FQDN to point the CNAME at", fqdn, agent.ID), "")
		return
	}

	if dom.DNSRecordID == "" {
		// No record ID on file — resolve by name (adopt an identical existing
		// record, flag a conflict, or create) instead of blind-creating.
		r.ensureDomainCNAME(ctx, dom, fqdn, expectedTarget, dnsProvider, provConfig)
		return
	}

	// Record exists — verify content.
	rec, gErr := dnsProvider.GetRecord(ctx, provConfig, dom.DNSRecordID)
	if gErr != nil {
		// Only a genuine not-found (the record was deleted at the provider) means
		// we should re-resolve by name — adopt the live record if it still exists,
		// else create — never blind-create into "already exists". A transient read
		// error (network/auth/rate-limit) is NOT a miss: re-resolving would adopt a
		// still-managed record as managed=false, flipping it to "adopted" and
		// defeating teardown cleanup (#66/§79). Preserve the stored dns_managed flag
		// and the record id, and retry next cycle.
		if !errors.Is(gErr, provider.ErrRecordNotFound) {
			msg := fmt.Sprintf("cannot read DNS record %s for %s, retrying next cycle: %v", dom.DNSRecordID, fqdn, gErr)
			if n := r.noteDNSReadFailure(dom.ID); n < dnsReadFailureLimit {
				log.Printf("reconciler: domain %d: %s (attempt %d of %d before it is reported)", dom.ID, msg, n, dnsReadFailureLimit)
				return
			}
			r.failDomainDNS(dom, msg, "")
			return
		}
		log.Printf("reconciler: DNS record %s for domain %d no longer exists, re-resolving by name: %v", dom.DNSRecordID, dom.ID, gErr)
		r.ensureDomainCNAME(ctx, dom, fqdn, expectedTarget, dnsProvider, provConfig)
		return
	}

	r.dnsReadFailures.Delete(dom.ID)

	// Record exists and was retrieved — check content and proxy state. The
	// proxy bit only counts as drift when the operator set it explicitly;
	// otherwise whatever the record has is kept (#126).
	wantProxied := desiredProxied(dom, rec.Proxied)
	contentDrift := rec.Content != expectedTarget
	proxiedDrift := rec.Proxied != wantProxied
	if contentDrift || proxiedDrift {
		log.Printf("reconciler: DNS drift for %s: have %s (proxied=%t), want %s (proxied=%t)", fqdn, rec.Content, rec.Proxied, expectedTarget, wantProxied)
		// Patch only the fields that drifted, so a provider that supports it
		// keeps the record's comment, tags and settings.
		var patch provider.RecordPatch
		if contentDrift {
			patch.Content = &expectedTarget
		}
		if proxiedDrift {
			patch.Proxied = &wantProxied
		}
		if uErr := provider.PatchOrUpdate(ctx, dnsProvider, provConfig, dom.DNSRecordID, patch, provider.Record{
			Type:    "CNAME",
			Name:    fqdn,
			Content: expectedTarget,
			TTL:     0,
			Proxied: wantProxied,
		}); uErr != nil {
			r.failDomainDNS(dom, fmt.Sprintf("DNS update failed for %s: %v", fqdn, uErr), "dns_update_failed")
			return
		}
		if contentDrift {
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_updated", fmt.Sprintf("updated CNAME %s: %s -> %s", fqdn, rec.Content, expectedTarget))
		}
		if proxiedDrift {
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_proxied_updated", proxiedChangeDetail(fqdn, rec.Proxied, wantProxied))
		}
	}
	r.dnsConverged(dom)
}

// ensureDomainCNAME makes the domain's CNAME exist and point at target WITHOUT
// ever blind-creating a duplicate. It looks the name up at the provider first
// (so a record left from a prior run, or operator-created, is handled cleanly):
//   - an identical record present  -> adopt it (store its ID, clear stale error)
//   - a different record present   -> explicit conflict error (current vs desired)
//   - nothing present              -> create it
//
// It owns the domain's status + record ID + audit writes for this step.
func (r *Reconciler) ensureDomainCNAME(ctx context.Context, dom *models.Domain, fqdn, target string, dnsProvider provider.Provider, provConfig json.RawMessage) {
	existing, lErr := lookupRecordsByName(ctx, dnsProvider, provConfig, fqdn)
	if lErr != nil {
		// Lookup failed (transient API/auth). Don't create blind — retry next cycle.
		r.failDomainDNS(dom, fmt.Sprintf("DNS lookup for %s failed, retrying next cycle: %v", fqdn, lErr), "")
		return
	}

	// A CNAME NurProxy created for this name and released by a rename (the
	// domain is back at its old name) is taken back whatever it points at; the
	// content check on the next pass retargets it. Without this it would count as
	// a foreign conflict while its own cleanup waits for the name to be free.
	for i := range existing {
		if !strings.EqualFold(existing[i].Type, "CNAME") {
			continue
		}
		owned, queued, qErr := r.db.QueuedDomainDNSRecord(existing[i].ID, dom.ZoneID)
		if qErr != nil {
			r.failDomainDNS(dom, fmt.Sprintf("DNS record for %s not created: cannot check the DNS cleanup queue, retrying next cycle: %v", fqdn, qErr), "")
			return
		}
		if !queued || !owned {
			continue
		}
		if _, dErr := r.db.AdoptDomainDNSRecord(dom.ID, dom.Subdomain, existing[i].ID, dom.ZoneID); dErr != nil {
			if errors.Is(dErr, db.ErrDomainRenamed) {
				log.Printf("reconciler: did not take back DNS record %s for domain %d: %v", existing[i].ID, dom.ID, dErr)
			} else {
				r.failDomainDNS(dom, fmt.Sprintf("could not take back DNS record %s for %s, retrying next cycle: %v", existing[i].ID, fqdn, dErr), "")
			}
			return
		}
		r.dnsConverged(dom)
		if dErr := r.db.ResetDomainPending(dom.ID); dErr != nil {
			log.Printf("reconciler: failed to clear domain status: %v", dErr)
		}
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_reclaimed",
			fmt.Sprintf("took back queued CNAME %s -> %s (created by NurProxy)", fqdn, existing[i].Content))
		return
	}

	if adopt := matchingRecord(existing, "CNAME", target); adopt != nil {
		// Identical record already exists — adopt it instead of creating a duplicate
		// ("it's the record we'd set anyway, just skip"). managed=false: we did NOT
		// create this record, so teardown must never delete it (§79). An adopted
		// record still queued after a rename leaves the queue here.
		if _, dErr := r.db.AdoptDomainDNSRecord(dom.ID, dom.Subdomain, adopt.ID, dom.ZoneID); dErr != nil {
			// ErrDomainRenamed: the record belongs to a name the domain left,
			// nothing was written, and the next pass resolves the new name.
			if errors.Is(dErr, db.ErrDomainRenamed) {
				log.Printf("reconciler: did not store adopted DNS record ID for domain %d: %v", dom.ID, dErr)
			} else {
				r.failDomainDNS(dom, fmt.Sprintf("could not store adopted DNS record %s for %s, retrying next cycle: %v", adopt.ID, fqdn, dErr), "")
			}
			return
		}
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_adopted", fmt.Sprintf("adopted existing CNAME %s -> %s (%s)", fqdn, target, proxiedWord(adopt.Proxied)))
		// The adopted record keeps its proxy state unless the operator set one.
		if pErr := r.enforceProxied(ctx, dom, fqdn, adopt, dnsProvider, provConfig); pErr != nil {
			r.failDomainDNS(dom, fmt.Sprintf("DNS update failed: could not set the proxy state of %s: %v", fqdn, pErr), "")
			return
		}
		// Clear any stale DNS error; the proxy apply sets the real status next.
		r.dnsConverged(dom)
		if dErr := r.db.ResetDomainPending(dom.ID); dErr != nil {
			log.Printf("reconciler: failed to clear domain status: %v", dErr)
		}
		return
	}

	if len(existing) > 0 {
		// A record with this name exists but is NOT the one we want. Never overwrite
		// a record we didn't create — surface an explicit, actionable error.
		msg := fmt.Sprintf("a DNS record for %s already exists that does not match the desired CNAME → %s. Current: %s. Resolve it at your DNS provider (delete it or point it at %s); NurProxy won't overwrite a record it didn't create.", fqdn, target, describeRecords(existing), target)
		r.failDomainDNS(dom, msg, "dns_conflict")
		return
	}

	// Nothing exists — create it. With no operator setting a new record starts
	// DNS-only, as before #126, unless it replaces a record released by a
	// rename or zone move: then it keeps that record's proxy state (#151).
	proxied, wait := r.newRecordProxied(dom, dnsProvider)
	if wait != "" {
		// Not an error on the domain: only a renamed or moved domain waits
		// here, bounded by the cleanup wait, and the old record's state is
		// read by the cleanup phase, whose failures show up in health and
		// the log.
		log.Printf("reconciler: not creating the DNS record for %s yet: %s", fqdn, wait)
		return
	}
	recordID, cErr := dnsProvider.CreateRecord(ctx, provConfig, provider.Record{Type: "CNAME", Name: fqdn, Content: target, TTL: 0, Proxied: proxied})
	if cErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS create failed for CNAME %s -> %s: %v", fqdn, target, cErr), "dns_create_failed")
		return
	}
	r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_created", fmt.Sprintf("created CNAME %s -> %s (%s)", fqdn, target, proxiedWord(proxied)))
	// managed=true: NurProxy created this record, so teardown may delete it (§79).
	// Stored only while the domain still has this name; a rename that landed
	// meanwhile makes the new record stale at once, so it is queued instead.
	sErr := r.db.SetDomainDNSRecordIfNamed(dom.ID, dom.Subdomain, dom.ZoneID, recordID, true)
	switch {
	case errors.Is(sErr, db.ErrDomainRenamed):
		r.queueStaleCreatedRecord(dom, fqdn, target, recordID, proxied)
	case sErr != nil:
		r.failDomainDNS(dom, fmt.Sprintf("created CNAME %s (record %s) but could not store it on the domain: %v", fqdn, recordID, sErr), "")
	default:
		r.dnsConverged(dom)
	}
}

// queueStaleCreatedRecord queues a record created for a name the domain left
// while the record was being created, so it is cleaned up like any other
// released record instead of being forgotten at the provider.
func (r *Reconciler) queueStaleCreatedRecord(dom *models.Domain, fqdn, target, recordID string, proxied bool) {
	log.Printf("reconciler: domain %d was renamed while its record %s for %s was created; queueing it for cleanup", dom.ID, recordID, fqdn)
	if err := r.db.QueueDomainDNSRecord(db.DomainDNSCleanup{
		DomainID: dom.ID, FQDN: fqdn, RecordID: recordID, Owned: true,
		Content: target, Proxied: &proxied, ZoneID: dom.ZoneID,
	}); err != nil {
		log.Printf("reconciler: cannot queue stale record %s for %s, it stays at the provider: %v", recordID, fqdn, err)
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_delete_failed", fmt.Sprintf("record %s at %s created during a rename could not be queued: %v", recordID, fqdn, err))
		return
	}
	r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_cleanup_queued", fmt.Sprintf("record %s at %s was created while the domain was renamed", recordID, fqdn))
}

// desiredProxied is the Cloudflare proxy bit a domain's record should carry:
// the operator's explicit setting, or the record's current state when the
// setting is unset, so an adopted or taken-over record is never flipped
// without being asked (#126).
func desiredProxied(dom *models.Domain, current bool) bool {
	if dom.Proxied != nil {
		return *dom.Proxied
	}
	return current
}

// enforceProxied sets rec's proxy bit to the domain's explicit setting when
// they differ, keeping everything else about the record. An unset setting
// never touches the record. The change is audited.
func (r *Reconciler) enforceProxied(ctx context.Context, dom *models.Domain, fqdn string, rec *provider.Record, p provider.Provider, cfg json.RawMessage) error {
	want := desiredProxied(dom, rec.Proxied)
	if rec.Proxied == want {
		return nil
	}
	upd := *rec
	upd.Proxied = want
	if err := provider.PatchOrUpdate(ctx, p, cfg, rec.ID, provider.RecordPatch{Proxied: &want}, upd); err != nil {
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_update_failed", err.Error())
		return err
	}
	r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_proxied_updated", proxiedChangeDetail(fqdn, rec.Proxied, want))
	rec.Proxied = want
	return nil
}

// proxiedWord names a record's proxy state for audit text.
func proxiedWord(proxied bool) string {
	if proxied {
		return "proxied"
	}
	return "DNS only"
}

// proxiedChangeDetail is the audit text for a proxy-state change.
func proxiedChangeDetail(fqdn string, from, to bool) string {
	return fmt.Sprintf("set %s from %s to %s (operator setting)", fqdn, proxiedWord(from), proxiedWord(to))
}

// lookupRecordsByName returns the provider's records whose name equals fqdn
// (normalized), so the reconciler can adopt or diff before creating. An empty
// result means the name is free.
func lookupRecordsByName(ctx context.Context, p provider.Provider, config json.RawMessage, fqdn string) ([]provider.Record, error) {
	recs, err := p.ListRecords(ctx, config, fqdn, "")
	if err != nil {
		return nil, err
	}
	out := make([]provider.Record, 0, len(recs))
	for _, rec := range recs {
		if normalizeDNSName(rec.Name) == normalizeDNSName(fqdn) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// matchingRecord returns the first record of the given type whose content equals
// content (normalized), i.e. the record NurProxy would itself create — the signal
// to adopt rather than re-create. Returns nil when none matches.
func matchingRecord(records []provider.Record, recordType, content string) *provider.Record {
	for i := range records {
		rec := &records[i]
		if strings.EqualFold(rec.Type, recordType) && sameRecordContent(rec.Content, content) {
			return rec
		}
	}
	return nil
}

// firstRecordOfType returns the first record of the given type, or nil.
func firstRecordOfType(records []provider.Record, recordType string) *provider.Record {
	for i := range records {
		if strings.EqualFold(records[i].Type, recordType) {
			return &records[i]
		}
	}
	return nil
}

// sameRecordContent compares record contents tolerant of case and a trailing dot
// (CNAME targets the provider may canonicalize); IPs compare unchanged.
func sameRecordContent(a, b string) bool {
	return normalizeDNSName(a) == normalizeDNSName(b)
}

// normalizeDNSName lowercases and trims surrounding space and any trailing dot.
func normalizeDNSName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// describeRecords renders a record set as "TYPE → content, …" for conflict
// messages that show the operator the current on-provider state.
func describeRecords(records []provider.Record) string {
	parts := make([]string, 0, len(records))
	for _, rec := range records {
		part := fmt.Sprintf("%s → %s", rec.Type, rec.Content)
		if rec.Proxied {
			part += " (proxied)"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

// ---------------------------------------------------------------------------
// Agent A records (FQDN -> public IP) and DDNS
// ---------------------------------------------------------------------------

// reconcileAgentDNS ensures every adopted agent has an A record for its FQDN
// pointing at its current public IP. In DDNS mode the record is updated whenever
// the IP changes; in static mode it is created once and left untouched (an admin
// can force an update through the API).
func (r *Reconciler) reconcileAgentDNS(ctx context.Context) error {
	agents, err := r.db.ListAgents()
	if err != nil {
		return fmt.Errorf("listing agents: %w", err)
	}

	for i := range agents {
		a := &agents[i]
		if a.Status != models.AgentStatusAdopted && a.Status != models.AgentStatusOffline {
			continue
		}
		if a.PublicIP == "" {
			continue // nothing to point the record at yet
		}

		// Find the zone (among the agent's assigned zones) that the FQDN lives in.
		zones, zErr := r.db.ListAgentZones(a.ID)
		if zErr != nil {
			log.Printf("reconciler: cannot list zones for agent %s: %v", a.ID, zErr)
			continue
		}
		zone := matchZoneForFQDN(a.FQDN, zones)
		if zone == nil {
			// FQDN not covered by any assigned zone — we can't create its A record,
			// and every domain CNAME pointing at this FQDN will dangle. Surface a
			// clear, actionable error instead of failing silently.
			msg := fmt.Sprintf("FQDN %q is not inside any assigned DNS zone — set the agent's anchor to a host within one of its zones (e.g. host.%s) or assign the matching zone", a.FQDN, firstZoneName(zones))
			r.setAgentDNSError(a, msg)
			continue
		}
		// FQDN is inside a managed zone — clear any prior "outside zone" error.
		r.setAgentDNSError(a, "")

		prov, pErr := r.db.GetProvider(zone.ProviderID)
		if pErr != nil {
			log.Printf("reconciler: cannot get provider %s for agent %s: %v", zone.ProviderID, a.ID, pErr)
			continue
		}
		dnsProvider, gErr := provider.Get(prov.Type)
		if gErr != nil {
			log.Printf("reconciler: provider %s not registered: %v", prov.Type, gErr)
			continue
		}
		dnsProvider = r.wrapDNS(dnsProvider)
		provConfig := mergeZoneIDIntoConfig(prov.Config, zone.ExternalID)

		// Always ensure the IPv4 A record. Also ensure an IPv6 AAAA record when the
		// agent reported a routable IPv6 — both families coexist on the same FQDN,
		// each tracked by its own provider record ID so DDNS updates them
		// independently.
		r.ensureAgentAddressRecord(ctx, a, dnsProvider, provConfig, "A", a.PublicIP, a.DNSRecordID, func(id string, owned bool) {
			if stored, ok := r.persistAgentAnchor(a, "A", id, zone.ID, owned); ok {
				a.DNSRecordID, a.DNSRecordOwned, a.DNSRecordZoneID = id, stored, zone.ID
			}
		})
		if a.PublicIP6 != "" {
			r.ensureAgentAddressRecord(ctx, a, dnsProvider, provConfig, "AAAA", a.PublicIP6, a.DNSRecordID6, func(id string, owned bool) {
				if stored, ok := r.persistAgentAnchor(a, "AAAA", id, zone.ID, owned); ok {
					a.DNSRecordID6, a.DNSRecordOwned6, a.DNSRecordZoneID6 = id, stored, zone.ID
				}
			})
		}
	}

	return nil
}

// ensureAgentAddressRecord creates, adopts, or (in DDNS mode) updates a single
// address record — A or AAAA — for the agent's anchor FQDN. A and AAAA legitimately
// coexist on the same name, so the only hard conflict is a CNAME already sitting
// there. persist stores the resolved provider record ID (in memory + DB) for the
// family, with owned=true only when this call created the record; recordID is
// the currently stored ID ("" if none yet). All failures are logged + audited
// and never abort the surrounding reconcile loop.
func (r *Reconciler) ensureAgentAddressRecord(ctx context.Context, a *models.Agent, dnsProvider provider.Provider, provConfig json.RawMessage, recordType, ip, recordID string, persist func(id string, owned bool)) {
	action := strings.ToLower(recordType) + "_record" // "a_record" | "aaaa_record"
	rec := provider.Record{Type: recordType, Name: a.FQDN, Content: ip, TTL: 0}

	if recordID == "" {
		// Resolve by name before creating: the record may already exist (prior run /
		// operator), and blind-creating would hit the provider's "already exists".
		existing, lErr := lookupRecordsByName(ctx, dnsProvider, provConfig, a.FQDN)
		if lErr != nil {
			log.Printf("reconciler: %s lookup for agent %s failed, retrying next cycle: %v", recordType, a.ID, lErr)
			return
		}
		if adopt := firstRecordOfType(existing, recordType); adopt != nil {
			// Only adopt a record whose content ALREADY matches the agent IP — "it's the
			// record we'd set anyway". A record of the same type but a different IP is one
			// NurProxy did not create (an operator's own A/AAAA at this name); never
			// UpdateRecord over it — that would silently clobber a record we don't own,
			// unlike the safe domain-CNAME path. Raise an explicit, actionable conflict
			// instead (mirrors the CNAME-conflict handling below).
			if !sameRecordContent(adopt.Content, ip) {
				msg := fmt.Sprintf("a %s record for %s already exists with a different address (%s, want %s). NurProxy won't overwrite a record it didn't create — point it at %s or remove it at your DNS provider.", recordType, a.FQDN, adopt.Content, ip, ip)
				log.Printf("reconciler: %s record conflict for agent %s: %s", recordType, a.ID, msg)
				r.setAgentDNSError(a, msg)
				r.auditDNS("agent", a.ID, action+"_conflict", msg)
				return
			}
			// Content matches what we'd set: adopt it (record its ID).
			persist(adopt.ID, false)
			r.auditDNS("agent", a.ID, action+"_adopted", fmt.Sprintf("adopted existing %s %s -> %s", recordType, a.FQDN, ip))
			return
		}
		if cname := firstRecordOfType(existing, "CNAME"); cname != nil {
			// A CNAME can't coexist with an address record at the same name.
			msg := fmt.Sprintf("cannot create the %s record for %s: a CNAME already exists there (%s). An address record can't coexist with a CNAME — remove it or pick a different FQDN.", recordType, a.FQDN, describeRecords([]provider.Record{*cname}))
			log.Printf("reconciler: %s record conflict for agent %s: %s", recordType, a.ID, msg)
			r.setAgentDNSError(a, msg)
			r.auditDNS("agent", a.ID, action+"_conflict", msg)
			return
		}
		newID, cErr := dnsProvider.CreateRecord(ctx, provConfig, rec)
		if cErr != nil {
			log.Printf("reconciler: failed to create %s record for agent %s: %v", recordType, a.ID, cErr)
			r.auditDNS("agent", a.ID, action+"_create_failed", cErr.Error())
			return
		}
		persist(newID, true)
		r.auditDNS("agent", a.ID, action+"_created", fmt.Sprintf("created %s %s -> %s", recordType, a.FQDN, ip))
		return
	}

	// Static mode: created once, never auto-updated.
	if a.DNSMode != models.DNSModeDDNS {
		return
	}

	// DDNS mode: update only when the IP actually changed.
	existing, gErr := dnsProvider.GetRecord(ctx, provConfig, recordID)
	if gErr != nil {
		// The provider gives a generic error for transient failures and genuine
		// 404s alike. Recreating here would risk duplicate records on a transient
		// error, so skip and retry next cycle instead.
		log.Printf("reconciler: cannot read %s record %s for agent %s, skipping this cycle: %v", recordType, recordID, a.ID, gErr)
		return
	}
	if existing.Content == ip {
		return // already up to date — avoid an unnecessary API call
	}
	rec.Proxied = existing.Proxied
	if uErr := provider.PatchOrUpdate(ctx, dnsProvider, provConfig, recordID, provider.RecordPatch{Content: &ip}, rec); uErr != nil {
		log.Printf("reconciler: failed to update %s record for agent %s: %v", recordType, a.ID, uErr)
		r.auditDNS("agent", a.ID, action+"_update_failed", uErr.Error())
		return
	}
	r.auditDNS("agent", a.ID, "ddns_updated", fmt.Sprintf("updated %s %s: %s -> %s", recordType, a.FQDN, existing.Content, ip))
}

// setAgentDNSError persists an orchestrator-side DNS error for the agent, but
// only when it actually changed — avoiding a write (and audit-log spam) on every
// reconcile cycle for a steady-state condition. It keeps the in-memory agent in
// sync so later phases in the same cycle see the new value.
func (r *Reconciler) setAgentDNSError(a *models.Agent, msg string) {
	if a.DNSError == msg {
		return
	}
	if err := r.db.SetAgentDNSError(a.ID, msg); err != nil {
		log.Printf("reconciler: failed to set dns_error for agent %s: %v", a.ID, err)
		return
	}
	a.DNSError = msg
	if msg != "" {
		r.auditDNS("agent", a.ID, "dns_error", msg)
	} else {
		r.auditDNS("agent", a.ID, "dns_error_cleared", "FQDN now resolves to an assigned zone")
	}
}

// firstZoneName returns a representative zone name for use in hints, or a
// placeholder when the agent has no assigned zones.
func firstZoneName(zones []models.Zone) string {
	if len(zones) > 0 {
		return zones[0].Name
	}
	return "example.com"
}

// matchZoneForFQDN returns the zone whose name is the longest suffix of fqdn
// (so "host.sub.example.com" prefers "sub.example.com" over "example.com").
func matchZoneForFQDN(fqdn string, zones []models.Zone) *models.Zone {
	var best *models.Zone
	for i := range zones {
		z := &zones[i]
		if fqdn == z.Name || strings.HasSuffix(fqdn, "."+z.Name) {
			if best == nil || len(z.Name) > len(best.Name) {
				best = z
			}
		}
	}
	return best
}

// ---------------------------------------------------------------------------
// Deletions
// ---------------------------------------------------------------------------

// reconcileDeletions tears down domains whose status is "deleting": it removes
// the CNAME record at the DNS provider, removes the route from the agent, then
// deletes the domain row from the database.
func (r *Reconciler) reconcileDeletions(ctx context.Context) error {
	domains, err := r.db.ListDomains(db.DomainFilter{Status: string(models.DomainStatusDeleting)})
	if err != nil {
		return fmt.Errorf("listing domains to delete: %w", err)
	}

	// affectedAgents collects the agents whose desired set changed, so after the
	// rows are gone we re-push their (now smaller) intent set over the dial-out
	// stream. The agent prunes the orphaned vhost on apply — no inbound probe
	// (invariant #2), no ghost vhost (§3).
	affectedAgents := make(map[string]bool)

	for i := range domains {
		r.teardownDomainLocked(ctx, domains[i].ID, affectedAgents)
	}

	// Re-push each affected agent's now-smaller desired set over its stream so it
	// prunes the deleted domains' vhosts promptly (the periodic cycle would also
	// catch it, but this makes delete prompt). Best-effort: an offline agent simply
	// prunes on its next apply.
	for agentID := range affectedAgents {
		if err := r.PushAgentRoutes(agentID); err != nil {
			log.Printf("reconciler: re-push after delete failed for agent %s: %v", agentID, err)
		}
	}

	return nil
}

// teardownDomainLocked tears down one domain marked for deletion under its DNS
// lock, from a fresh read of the row, so a takeover that finished in the
// meantime has its record deleted with the domain instead of orphaned.
func (r *Reconciler) teardownDomainLocked(ctx context.Context, domainID int64, affectedAgents map[string]bool) {
	lk := r.domainDNSLock(domainID)
	lk.Lock()
	defer lk.Unlock()
	dom, err := r.db.GetDomain(domainID)
	if err != nil {
		if !errors.Is(err, db.ErrDomainNotFound) {
			log.Printf("reconciler: teardown of domain %d: %v", domainID, err)
		}
		return
	}
	if dom.Status != models.DomainStatusDeleting {
		return
	}
	r.teardownDomain(ctx, dom, affectedAgents)
}

// teardownDomain removes one domain's DNS record (only one NurProxy created),
// config artifact, row and certificate. A step that fails leaves the domain in
// "deleting" for the next cycle.
func (r *Reconciler) teardownDomain(ctx context.Context, dom *models.Domain, affectedAgents map[string]bool) {
	// Note the owning agent before teardown so we can re-push its set afterwards.
	if srv, sErr := r.db.GetServer(dom.ServerID); sErr == nil {
		affectedAgents[srv.AgentID] = true
	}

	// DNS record cleanup, deleting ONLY records NurProxy created (DNSManaged):
	// an adopted record predates NurProxy and must never be removed, or we would
	// destroy the operator's own DNS. Deletion is idempotent — a record already
	// gone at the provider (provider.ErrRecordNotFound) counts as success, so
	// teardown is never wedged in "deleting" forever — while any OTHER error
	// keeps the domain around to retry rather than masking a real failure. On
	// success or already-absent we CLEAR the stored record id immediately, so a
	// later-step failure this cycle does not re-attempt a delete against an id
	// that no longer exists.
	if dom.DNSRecordID != "" && dom.DNSManaged {
		zone, prov, dnsProvider, ok := r.resolveDNS(dom.ZoneID)
		if !ok {
			// The zone→provider chain is unresolvable, so the managed record cannot
			// be deleted at the provider. Tearing the row down anyway would orphan
			// that record permanently — nothing would be left to retry the delete.
			// Keep the domain in "deleting" and retry next cycle, like any other
			// failed record delete.
			log.Printf("reconciler: cannot resolve DNS provider for zone %s, deferring teardown of domain %d (managed record %s)", dom.ZoneID, dom.ID, dom.DNSRecordID)
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_delete_failed", fmt.Sprintf("zone/provider unresolvable for managed record %s; teardown deferred", dom.DNSRecordID))
			return
		}
		provConfig := mergeZoneIDIntoConfig(prov.Config, zone.ExternalID)
		dErr := dnsProvider.DeleteRecord(ctx, provConfig, dom.DNSRecordID)
		switch {
		case dErr == nil:
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_deleted", fmt.Sprintf("deleted record %s", dom.DNSRecordID))
		case errors.Is(dErr, provider.ErrRecordNotFound):
			// Already removed at the provider — proceed with the rest of teardown.
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_delete_skipped", fmt.Sprintf("record %s already absent", dom.DNSRecordID))
		default:
			log.Printf("reconciler: failed to delete DNS record %s for domain %d: %v", dom.DNSRecordID, dom.ID, dErr)
			r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_delete_failed", dErr.Error())
			// Keep the domain around so we retry next cycle.
			return
		}
		// Record gone: clear its id and the managed flag so a later-step
		// failure this cycle does not re-attempt a delete against a dead id.
		if uErr := r.db.UpdateDomainDNSRecord(dom.ID, "", false); uErr != nil {
			log.Printf("reconciler: failed to clear DNS record id for domain %d: %v", dom.ID, uErr)
		}
		dom.DNSRecordID = ""
	} else if dom.DNSRecordID != "" && !dom.DNSManaged {
		log.Printf("reconciler: leaving adopted DNS record %s for domain %d in place (NurProxy did not create it)", dom.DNSRecordID, dom.ID)
		r.auditDNS("domain", fmt.Sprintf("%d", dom.ID), "dns_left_adopted", fmt.Sprintf("kept operator-owned record %s", dom.DNSRecordID))
	}

	// Route cleanup on the host rides the dial-out stream (the re-push after this
	// loop), not an inbound call to the agent — the orchestrator never probes the
	// agent inbound (invariant #2). Deleting the artifact below shrinks the desired
	// set; the re-push then makes the agent prune the orphaned vhost.

	// Standby routes on failover backup agents (#74) go the same way as the
	// primary route: a tombstone where the agent renders nginx/apache, the
	// artifact row dropped, and a re-push. Their rows in domain_backups go
	// with the domain row.
	standbyAgents, sbErr := r.tearDownStandby(dom)
	if sbErr != nil {
		log.Printf("reconciler: cannot persist standby route deletions for domain %d, retrying next cycle: %v", dom.ID, sbErr)
		return
	}
	for _, agentID := range standbyAgents {
		affectedAgents[agentID] = true
	}

	// Remove the domain's config artifact from the central store so no ghost
	// vhost/artifact lingers (§3). Best-effort: a missing artifact (never
	// applied) is fine.
	artifactID := artifactIDForDomain(dom.ID)
	if !dom.CertOnly {
		srv, srvErr := r.db.GetServer(dom.ServerID)
		if srvErr != nil {
			log.Printf("reconciler: cannot persist route deletion identity for domain %d", dom.ID)
			return
		}
		agent, agentErr := r.db.GetAgent(srv.AgentID)
		zone, zoneErr := r.db.GetZone(dom.ZoneID)
		if agentErr != nil || zoneErr != nil {
			log.Printf("reconciler: cannot persist route deletion identity for domain %d", dom.ID)
			return
		}
		backend := backendForAgent(agent)
		if backend == "nginx" || backend == "apache" {
			deletion := helperprotocol.ManagedDeletion{ResourceID: artifactID, Host: dom.FQDN(zone.Name), Backend: backend}
			if tombstoneErr := r.db.UpsertManagedRouteTombstone(agent.ID, deletion, time.Now().UTC()); tombstoneErr != nil {
				log.Printf("reconciler: cannot persist route deletion for domain %d: %v", dom.ID, tombstoneErr)
				return
			}
		}
	}
	if _, aErr := r.db.GetConfigArtifact(artifactID); aErr == nil {
		if dErr := r.db.DeleteConfigArtifact(artifactID); dErr != nil {
			log.Printf("reconciler: failed to delete artifact %s for domain %d: %v", artifactID, dom.ID, dErr)
		} else {
			r.audit("config_artifact", artifactID, "remove", "domain deleted")
		}
	}

	// Finally remove the domain row.
	if dErr := r.db.DeleteDomain(dom.ID); dErr != nil {
		log.Printf("reconciler: failed to delete domain row %d: %v", dom.ID, dErr)
		return
	}
	r.audit("domain", fmt.Sprintf("%d", dom.ID), "deleted", "domain removed after cleanup")

	// The host's central certificate goes with its last domain — unless another
	// live domain still resolves to the same host (certs are keyed by host and
	// shared), in which case it stays for that consumer.
	r.cleanupCertForDomain(dom)
}

// cleanupCertForDomain deletes the stored central certificate for a torn-down
// domain's host, so a deleted domain's key material does not accumulate in the
// store (and keep being renewed) forever. Certs are keyed by FQDN host and can
// be shared across domain rows, so the cert survives as long as ANY non-deleting
// domain still resolves to the host. Best-effort: the domain row is already
// gone, so a failure here is logged (the cert lingers until its next consumer's
// teardown) rather than wedging the teardown.
func (r *Reconciler) cleanupCertForDomain(dom *models.Domain) {
	zone, err := r.db.GetZone(dom.ZoneID)
	if err != nil {
		log.Printf("reconciler: cannot resolve zone %s for deleted domain %d, leaving its certificate (if any) in place: %v", dom.ZoneID, dom.ID, err)
		return
	}
	host := dom.FQDN(zone.Name)
	if _, err := r.db.GetCertificate(host); err != nil {
		// No stored cert is the normal case (self-acme/off domains). Anything
		// else (DB failure, key decryption) must not be mistaken for "nothing to
		// clean up" — log it so the lingering cert row is visible.
		if !errors.Is(err, db.ErrCertNotFound) {
			log.Printf("reconciler: cannot look up certificate for %s, leaving it in place: %v", host, err)
		}
		return
	}
	served, err := r.db.HostServed(host)
	if err != nil {
		log.Printf("reconciler: cannot check remaining domains for host %s, keeping its certificate: %v", host, err)
		return
	}
	if served {
		// Another live domain resolves to the same host: the cert is still that
		// domain's — never delete a shared cert out from under its consumer.
		log.Printf("reconciler: keeping certificate for %s (another domain still serves this host)", host)
		return
	}
	if strings.HasPrefix(host, "*.") {
		// A catch-all "*" domain shares its cert with the zone's wildcard
		// opt-in domains; delete it only when none of them is left.
		deleted, dErr := r.db.DeleteWildcardCertIfUnused(host, dom.ZoneID)
		if dErr != nil {
			log.Printf("reconciler: failed to delete certificate for %s: %v", host, dErr)
			return
		}
		if deleted {
			r.audit("certificate", host, "deleted", "removed with domain teardown; no remaining domain uses this certificate")
		} else {
			log.Printf("reconciler: keeping certificate for %s (wildcard domains of the zone still use it)", host)
		}
		return
	}
	if dErr := r.db.DeleteCertificate(host); dErr != nil {
		log.Printf("reconciler: failed to delete certificate for %s: %v", host, dErr)
		return
	}
	r.audit("certificate", host, "deleted", "removed with domain teardown; no remaining domain serves this host")
}

// resolveDNS resolves a zone ID to its zone, provider, and DNS provider plugin.
// It returns ok=false (after logging) if any step fails.
func (r *Reconciler) resolveDNS(zoneID string) (*models.Zone, *models.Provider, provider.Provider, bool) {
	zone, err := r.db.GetZone(zoneID)
	if err != nil {
		log.Printf("reconciler: cannot get zone %s: %v", zoneID, err)
		return nil, nil, nil, false
	}
	prov, err := r.db.GetProvider(zone.ProviderID)
	if err != nil {
		log.Printf("reconciler: cannot get provider %s for zone %s: %v", zone.ProviderID, zone.ID, err)
		return nil, nil, nil, false
	}
	dnsProvider, err := provider.Get(prov.Type)
	if err != nil {
		log.Printf("reconciler: DNS provider %s not registered: %v", prov.Type, err)
		return nil, nil, nil, false
	}
	return zone, prov, r.wrapDNS(dnsProvider), true
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type desiredRoute struct {
	domain   *models.Domain
	fqdn     string
	zoneName string
	// route is the rendered Caddy route JSON, kept for the inbound-HTTP fallback
	// path (the agent's local REST API still speaks Caddy JSON for same-host /
	// port-forwarded setups).
	route json.RawMessage
	// intent is the backend-neutral Route pushed over the live stream (the
	// canonical wire format, §3/B1): the agent renders it natively and reports
	// back the rendered artifact.
	intent proxymodel.Route
	// artifactID is the stable, orchestrator-assigned identity of this domain's
	// config artifact, echoed back by the agent in its apply-ACK so the rendered
	// content round-trips into the correct store row.
	artifactID string
	// standby marks a failover standby route on a backup agent (#74). Its
	// applies do not set the domain's status, which follows the primary.
	standby bool
}

// artifactIDForDomain derives the stable artifact identity for a generated
// (model-backed) domain config. It is deterministic per domain so the agent can
// echo it back across reconnects without the orchestrator persisting a mapping
// before the first apply-ACK.
func artifactIDForDomain(domainID int64) string {
	return fmt.Sprintf("dom-%d", domainID)
}

// mergeZoneIDIntoConfig injects the zone's external ID into the provider config
// so the DNS provider can target the correct zone.
func mergeZoneIDIntoConfig(providerConfig string, zoneExternalID string) json.RawMessage {
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(providerConfig), &cfg); err != nil {
		cfg = make(map[string]interface{})
	}
	cfg["zone_id"] = zoneExternalID
	merged, _ := json.Marshal(cfg)
	return json.RawMessage(merged)
}

// extractHostFromRoute pulls the first host out of a Caddy route JSON blob.
func extractHostFromRoute(raw json.RawMessage) string {
	var partial struct {
		Match []struct {
			Host []string `json:"host"`
		} `json:"match"`
	}
	if err := json.Unmarshal(raw, &partial); err != nil {
		return ""
	}
	if len(partial.Match) > 0 && len(partial.Match[0].Host) > 0 {
		return partial.Match[0].Host[0]
	}
	return ""
}

// routesMatch compares two Caddy route JSON blobs for semantic equality. It
// delegates to the shared caddyeq comparator (the single source of truth for
// Caddy semantic equality, also used to gate version writes in §4/§11), so the
// reconciler's reload-suppression and the store's phantom-version suppression
// stay in lock-step.
func routesMatch(a, b json.RawMessage) bool {
	return caddyeq.Equal(string(a), string(b))
}

// audit records a reconciler event with the system source (the reconciler is the
// orchestrator acting on its own).
func (r *Reconciler) audit(entityType, entityID, action, details string) {
	r.auditWithSource(models.AuditSourceSystem, entityType, entityID, action, details)
}

// auditDNS records a DNS-record event. In DNS sandbox mode its source is
// "dryrun" — so a simulated CNAME/A/TXT change can never be mistaken for a real
// one — otherwise it is the normal system source. Only record-mutation events
// use this; route/drift/agent events stay on audit() (system), because DNS
// sandbox mode does not simulate those.
func (r *Reconciler) auditDNS(entityType, entityID, action, details string) {
	source := models.AuditSourceSystem
	if r.dnsDryRun {
		source = models.AuditSourceDryRun
	}
	r.auditWithSource(source, entityType, entityID, action, details)
}

// auditWithSource is the shared writer: it logs to stderr and the audit table.
func (r *Reconciler) auditWithSource(source models.AuditSource, entityType, entityID, action, details string) {
	log.Printf("reconciler: audit %s/%s %s: %s", entityType, entityID, action, details)
	entry := &models.AuditLogEntry{
		EntityType: entityType,
		EntityID:   entityID,
		Action:     action,
		Actor:      "reconciler",
		Source:     source,
		Details:    details,
	}
	if err := r.db.InsertAuditLog(entry); err != nil {
		log.Printf("reconciler: failed to insert audit log: %v", err)
	}
}

// finalizePendingParentDeletions removes parents (server/agent/zone) whose
// opt-in cascade (#104) was requested, once no domain references them anymore
// — i.e. after reconcileDeletions finished tearing their domains down through
// the audited DNS/cert/artifact path. A parent that still has domains simply
// stays pending for the next cycle; a parent row that is already gone clears
// the intent. Failures are logged and retried next cycle, never fatal.
func (r *Reconciler) finalizePendingParentDeletions() {
	pending, err := r.db.ListPendingParentDeletions()
	if err != nil {
		log.Printf("reconciler: cannot list pending parent deletions: %v", err)
		return
	}
	for _, p := range pending {
		var filter db.DomainFilter
		switch p.EntityType {
		case "server":
			filter = db.DomainFilter{ServerID: p.EntityID}
		case "agent":
			filter = db.DomainFilter{AgentID: p.EntityID}
		case "zone":
			filter = db.DomainFilter{ZoneID: p.EntityID}
		default:
			log.Printf("reconciler: unknown pending deletion entity type %q; dropping", p.EntityType)
			_ = r.db.RemovePendingParentDeletion(p.EntityType, p.EntityID)
			continue
		}
		doms, err := r.db.ListDomains(filter)
		if err != nil {
			log.Printf("reconciler: cannot check domains for pending %s %s: %v", p.EntityType, p.EntityID, err)
			continue
		}
		if len(doms) > 0 {
			continue // teardown still in flight; try again next cycle
		}
		if p.EntityType == "server" {
			// A path route added after the cascade request still needs the
			// server; it has no foreign key to stop the delete.
			refs, err := r.db.ListDomains(db.DomainFilter{RouteServerID: p.EntityID})
			if err != nil || len(refs) > 0 {
				log.Printf("reconciler: pending delete of server %s waits: %d domain(s) still route paths to it (err=%v)", p.EntityID, len(refs), err)
				continue
			}
		}

		var delErr error
		switch p.EntityType {
		case "server":
			delErr = r.db.DeleteServer(p.EntityID)
		case "agent":
			delErr = r.db.DeleteAgent(p.EntityID)
		case "zone":
			delErr = r.db.DeleteZone(p.EntityID)
		}
		if errors.Is(delErr, db.ErrParentInUse) {
			continue // a domain was added since the check; keep the intent
		}
		if delErr != nil {
			// Most likely already gone (deleted manually in the meantime) — either
			// way the intent is fulfilled or moot; clearing it stops the retry loop.
			log.Printf("reconciler: finalizing cascade delete of %s %s: %v (clearing intent)", p.EntityType, p.EntityID, delErr)
		} else {
			r.audit(p.EntityType, p.EntityID, "delete", fmt.Sprintf("cascade finalized (requested by %s)", p.Actor))
			log.Printf("reconciler: cascade delete finalized: %s %s", p.EntityType, p.EntityID)
		}
		if err := r.db.RemovePendingParentDeletion(p.EntityType, p.EntityID); err != nil {
			log.Printf("reconciler: cannot clear pending deletion for %s %s: %v", p.EntityType, p.EntityID, err)
		}
	}
}
