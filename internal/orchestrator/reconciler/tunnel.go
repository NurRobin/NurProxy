package reconciler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// Ingress ports of a tunnel edge: the connector runs on the agent's host and
// forwards to the local proxy there. The orchestrator does not know a
// non-default Caddy port of an agent, so the standard ports are used.
const (
	tunnelHTTPSPort = 443
	tunnelHTTPPort  = 80
)

// tunnelOpTimeout bounds one tunnel provider call.
const tunnelOpTimeout = 30 * time.Second

// tunnelTracker is what the reconciler remembers about tunnel edges between
// cycles. All of it is rebuilt after a restart: features come with the next
// heartbeat, routes are set once more, and every stream gets its assignment
// on connect.
type tunnelTracker struct {
	mu sync.Mutex
	// features are the agent features of each agent's latest heartbeat.
	features map[string][]string
	// sent is the key of the assignment delivered on the agent's current
	// stream (tunnelAssignmentKey); no entry means nothing was delivered yet.
	sent map[string]string
	// routes is the digest of the routes last set at the provider, per agent.
	routes map[string]string
	// errors is the last error written for an agent's tunnel, so a failure
	// that repeats every cycle is audited once.
	errors map[string]string
}

func (t *tunnelTracker) init() {
	if t.features == nil {
		t.features = map[string][]string{}
		t.sent = map[string]string{}
		t.routes = map[string]string{}
		t.errors = map[string]string{}
	}
}

// eventPublisher is the part of the agent hub that sends one stream event.
type eventPublisher interface {
	Publish(agentID string, ev agenthub.Event) bool
}

// SetDryRunTunnel routes every tunnel provider call through the in-memory
// sandbox (NP_TUNNEL_DRY_RUN).
func (r *Reconciler) SetDryRunTunnel(on bool) {
	r.tunnelDryRun = on
}

// tunnelImpl returns the tunnel type, wrapped in the dry provider when the
// tunnel sandbox is on.
func (r *Reconciler) tunnelImpl(typ string) (tunnel.Provider, error) {
	p, err := tunnel.Get(typ)
	if err != nil {
		return nil, err
	}
	if r.tunnelDryRun {
		return tunneldry.Wrap(p, nil), nil
	}
	return p, nil
}

// agentTunnelLock serializes everything that changes one agent's tunnel:
// the cycle, the API-triggered passes and the assignment sends.
func (r *Reconciler) agentTunnelLock(agentID string) *sync.Mutex {
	l, _ := r.agentTunnelLocks.LoadOrStore(agentID, &sync.Mutex{})
	return l.(*sync.Mutex)
}

// tunnelName is the tunnel's name at the provider. It is derived from the
// agent ID, which never changes, so a rename keeps the tunnel and a lost
// external ID finds it again.
func tunnelName(agentID string) string {
	return "nurproxy-" + agentID
}

// tunnelAccess is a tunnel edge's tunnel access, resolved.
type tunnelAccess struct {
	access *models.TunnelProvider
	impl   tunnel.Provider
}

func (a tunnelAccess) config() json.RawMessage { return json.RawMessage(a.access.Config) }

func (r *Reconciler) resolveTunnelAccess(providerID string) (tunnelAccess, error) {
	acc, err := r.db.GetTunnelProvider(providerID)
	if err != nil {
		return tunnelAccess{}, err
	}
	impl, err := r.tunnelImpl(acc.Type)
	if err != nil {
		return tunnelAccess{}, err
	}
	return tunnelAccess{access: acc, impl: impl}, nil
}

// reconcileTunnels creates the tunnel of every tunnel edge, keeps its routes
// in line with the edge's domains and delivers the connector assignment. It
// runs before the domain DNS phases, so a domain's CNAME only points at a
// tunnel that exists. Tunnels of agents that left tunnel mode are removed
// after the DNS phases (removeLeftTunnels).
func (r *Reconciler) reconcileTunnels(ctx context.Context) error {
	rows, err := r.db.ListAgentTunnels()
	if err != nil {
		return fmt.Errorf("listing agent tunnels: %w", err)
	}
	for i := range rows {
		r.ensureAgentTunnelByID(ctx, rows[i].AgentID)
	}
	return nil
}

// removeLeftTunnels deletes the tunnels of agents that are no longer tunnel
// edges. It runs after the domain DNS phases have pointed their records back
// at the anchor; a tunnel some record still points at stays
// (removeLeftAgentTunnel). A tunnel that stays or a failed delete keeps the row
// and is retried next cycle: the row is the cleanup queue, and the connector
// token stays valid until the provider has deleted the tunnel.
func (r *Reconciler) removeLeftTunnels(ctx context.Context) error {
	rows, err := r.db.ListAgentTunnels()
	if err != nil {
		return fmt.Errorf("listing agent tunnels: %w", err)
	}
	for i := range rows {
		agent, aErr := r.db.GetAgent(rows[i].AgentID)
		if aErr != nil || agent.DNSMode == models.DNSModeTunnel {
			continue
		}
		// The routes' client IP source follows the tunnel and the records
		// (ApplyAgentClientIP).
		if rErr := r.removeLeftAgentTunnel(ctx, agent.ID); rErr != nil {
			log.Printf("reconciler: removing the tunnel of agent %s: %v", agent.ID, rErr)
			if agent.Status != models.AgentStatusAdopted {
				continue
			}
			if pErr := r.reconcileRoutes(ctx, agent); pErr != nil {
				log.Printf("reconciler: routes for agent %s failed: %v", agent.ID, pErr)
			}
		} else if pErr := r.PushAgentRoutes(agent.ID); pErr != nil {
			log.Printf("reconciler: pushing agent %s after its tunnel was removed: %v", agent.ID, pErr)
		}
	}
	return nil
}

// ensureAgentTunnelByID runs the tunnel pass for one tunnel edge under its
// lock, from a fresh read of the row and the agent.
func (r *Reconciler) ensureAgentTunnelByID(ctx context.Context, agentID string) {
	lk := r.agentTunnelLock(agentID)
	lk.Lock()
	defer lk.Unlock()
	row, err := r.db.GetAgentTunnel(agentID)
	if err != nil {
		if !errors.Is(err, db.ErrAgentTunnelNotFound) {
			log.Printf("reconciler: reading the tunnel of agent %s: %v", agentID, err)
		}
		return
	}
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		log.Printf("reconciler: tunnel pass for agent %s: %v", agentID, err)
		return
	}
	if agent.DNSMode != models.DNSModeTunnel {
		return // removeLeftTunnels takes it down after the DNS phases
	}
	if agent.Status != models.AgentStatusAdopted && agent.Status != models.AgentStatusOffline {
		return
	}
	r.ensureAgentTunnel(ctx, agent, row)
}

// ensureAgentTunnel makes the tunnel exist, sets its routes and sends the
// assignment. Callers hold the agent's tunnel lock.
func (r *Reconciler) ensureAgentTunnel(ctx context.Context, agent *models.Agent, row *models.AgentTunnel) {
	ta, err := r.resolveTunnelAccess(row.TunnelProviderID)
	if err != nil {
		r.setTunnelError(agent, row, fmt.Sprintf("tunnel access %s unusable: %v", row.TunnelProviderID, err))
		return
	}
	opCtx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
	tun, err := ta.impl.EnsureTunnel(opCtx, ta.config(), tunnel.Spec{Name: tunnelName(agent.ID), ExistingID: row.ExternalID})
	cancel()
	if err != nil {
		r.setTunnelError(agent, row, "creating the tunnel failed: "+err.Error())
		return
	}
	if tun.ID != row.ExternalID || tun.Target != row.Target || tun.ConnectorToken != row.Token {
		action, detail := "tunnel_created", fmt.Sprintf("tunnel %s at %s, domains point at %s", tun.ID, ta.access.Name, tun.Target)
		if row.ExternalID != "" {
			action = "tunnel_updated"
			if row.ExternalID != tun.ID {
				detail = fmt.Sprintf("tunnel %s replaced by %s at %s, domains point at %s", row.ExternalID, tun.ID, ta.access.Name, tun.Target)
			} else {
				detail = fmt.Sprintf("tunnel %s at %s: target or connector token changed", tun.ID, ta.access.Name)
			}
		}
		row.ExternalID, row.Target, row.Token = tun.ID, tun.Target, tun.ConnectorToken
		if row.Status == models.AgentTunnelPending || row.Status == models.AgentTunnelError {
			row.Status, row.StatusDetail, row.StatusAt = models.AgentTunnelDown, r.connectorWaitDetail(agent.ID, ta), time.Now().UTC()
		}
		if uErr := r.db.UpsertAgentTunnel(row); uErr != nil {
			log.Printf("reconciler: storing the tunnel of agent %s: %v", agent.ID, uErr)
			return
		}
		r.forgetTunnelRoutes(agent.ID)
		r.audit("agent", agent.ID, action, detail)
	}

	routes, skipped, err := r.tunnelRoutes(agent.ID)
	if err != nil {
		log.Printf("reconciler: building the tunnel routes of agent %s: %v", agent.ID, err)
		return
	}
	for _, s := range skipped {
		log.Printf("reconciler: tunnel of agent %s: not routing %s", agent.ID, s)
	}
	if digest := tunnelRoutesDigest(routes); digest != r.tunnelRoutesSet(agent.ID) {
		opCtx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
		err := ta.impl.SetRoutes(opCtx, ta.config(), row.ExternalID, routes)
		cancel()
		if err != nil {
			r.setTunnelError(agent, row, "setting the tunnel routes failed: "+err.Error())
			return
		}
		r.noteTunnelRoutes(agent.ID, digest)
		names := make([]string, len(routes))
		for i, rt := range routes {
			names[i] = rt.Hostname
		}
		r.audit("agent", agent.ID, "tunnel_routes_set", fmt.Sprintf("tunnel %s routes %d hostname(s): %s", row.ExternalID, len(routes), strings.Join(names, ", ")))
	}

	if row.Status == models.AgentTunnelPending || row.Status == models.AgentTunnelError {
		if sErr := r.db.SetAgentTunnelStatus(agent.ID, models.AgentTunnelDown, r.connectorWaitDetail(agent.ID, ta), 0, time.Now().UTC()); sErr != nil {
			log.Printf("reconciler: tunnel status of agent %s: %v", agent.ID, sErr)
		}
	} else if row.Status == models.AgentTunnelDown && strings.HasPrefix(row.StatusDetail, connectorMissingPrefix) != r.connectorMissing(agent.ID, ta) {
		// The connector feature appeared or went away since the detail was
		// written.
		if sErr := r.db.SetAgentTunnelStatus(agent.ID, models.AgentTunnelDown, r.connectorWaitDetail(agent.ID, ta), row.Connections, time.Now().UTC()); sErr != nil {
			log.Printf("reconciler: tunnel status of agent %s: %v", agent.ID, sErr)
		}
	}
	r.clearTunnelError(agent.ID)
	r.sendTunnelAssignmentLocked(agent.ID)
}

// connectorMissingPrefix starts the status detail of a tunnel whose agent
// does not announce the connector feature.
const connectorMissingPrefix = "the agent does not run a connector"

// connectorWaitDetail explains a tunnel that exists but is not connected yet.
func (r *Reconciler) connectorWaitDetail(agentID string, ta tunnelAccess) string {
	if r.connectorMissing(agentID, ta) {
		return fmt.Sprintf("%s for this tunnel type (agent feature %s); install it on the agent's host", connectorMissingPrefix, ta.impl.Info().Connector)
	}
	return "waiting for the agent's connector"
}

// connectorMissing reports whether the agent's latest heartbeat lacks the
// connector feature of the tunnel type. Unknown (no heartbeat since start)
// counts as not missing.
func (r *Reconciler) connectorMissing(agentID string, ta tunnelAccess) bool {
	features, known := r.agentFeatures(agentID)
	return known && !slices.Contains(features, ta.impl.Info().Connector)
}

// setTunnelError stores a failed tunnel step on the row and audits it once
// per distinct message.
func (r *Reconciler) setTunnelError(agent *models.Agent, row *models.AgentTunnel, msg string) {
	log.Printf("reconciler: tunnel of agent %s: %s", agent.ID, msg)
	if err := r.db.SetAgentTunnelStatus(agent.ID, models.AgentTunnelError, msg, row.Connections, time.Now().UTC()); err != nil {
		log.Printf("reconciler: tunnel status of agent %s: %v", agent.ID, err)
	}
	t := &r.tunnels
	t.mu.Lock()
	t.init()
	repeated := t.errors[agent.ID] == msg
	t.errors[agent.ID] = msg
	t.mu.Unlock()
	if !repeated {
		r.audit("agent", agent.ID, "tunnel_error", msg)
	}
}

func (r *Reconciler) clearTunnelError(agentID string) {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	delete(t.errors, agentID)
}

// tunnelRoutes is the desired route list of a tunnel edge: one route per
// domain served by one of its servers. HTTPS goes to the local proxy with
// the hostname as TLS server name, so the proxy picks the domain's own
// certificate; a domain without TLS goes to the plain HTTP port. skipped
// says which domains are left out and why.
func (r *Reconciler) tunnelRoutes(agentID string) (routes []tunnel.Route, skipped []string, err error) {
	domains, err := r.db.ListDomains(db.DomainFilter{AgentID: agentID})
	if err != nil {
		return nil, nil, err
	}
	zones := map[string]string{}
	seen := map[string]bool{}
	for i := range domains {
		dom := &domains[i]
		if dom.Status == models.DomainStatusDeleting || dom.CertOnly {
			continue
		}
		name, ok := zones[dom.ZoneID]
		if !ok {
			z, zErr := r.db.GetZone(dom.ZoneID)
			if zErr != nil {
				skipped = append(skipped, fmt.Sprintf("domain %d: zone %s: %v", dom.ID, dom.ZoneID, zErr))
				continue
			}
			name = z.Name
			zones[dom.ZoneID] = name
		}
		fqdn := strings.ToLower(dom.FQDN(name))
		if reason := tunnelRouteRefusal(dom); reason != "" {
			skipped = append(skipped, fmt.Sprintf("%s: %s", fqdn, reason))
			continue
		}
		if seen[fqdn] {
			continue
		}
		seen[fqdn] = true
		routes = append(routes, tunnelRouteFor(dom, fqdn))
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Hostname < routes[j].Hostname })
	return routes, skipped, nil
}

// tunnelRouteFor is the tunnel route of one domain.
func tunnelRouteFor(dom *models.Domain, fqdn string) tunnel.Route {
	if dom.SSLMode == models.SSLModeOff {
		return tunnel.Route{Hostname: fqdn, Service: fmt.Sprintf("http://localhost:%d", tunnelHTTPPort)}
	}
	return tunnel.Route{Hostname: fqdn, Service: fmt.Sprintf("https://localhost:%d", tunnelHTTPSPort), OriginServerName: fqdn}
}

// Reasons a domain cannot be served through a tunnel. The API refuses them
// with these codes; the reconciler leaves such a domain out of the routes.
const (
	TunnelRefusalWildcard        = "tunnel_wildcard_unsupported"
	TunnelRefusalForceHTTPSNoTLS = "tunnel_force_https_without_tls"
)

// tunnelRouteRefusal returns why dom cannot get a tunnel route, "" when it
// can.
func tunnelRouteRefusal(dom *models.Domain) string {
	if strings.HasPrefix(dom.Subdomain, "*") {
		return "wildcard domains cannot be served through a tunnel edge yet"
	}
	if dom.SSLMode == models.SSLModeOff && dom.ForceHTTPS {
		return "force HTTPS needs TLS on the local proxy behind a tunnel; with TLS off the redirect would loop"
	}
	return ""
}

// TunnelRouteRefusal is tunnelRouteRefusal with its API code.
func TunnelRouteRefusal(dom *models.Domain) (code, reason string) {
	reason = tunnelRouteRefusal(dom)
	switch {
	case reason == "":
		return "", ""
	case strings.HasPrefix(dom.Subdomain, "*"):
		return TunnelRefusalWildcard, reason
	default:
		return TunnelRefusalForceHTTPSNoTLS, reason
	}
}

func tunnelRoutesDigest(routes []tunnel.Route) string {
	h := sha256.New()
	for _, rt := range routes {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\n", rt.Hostname, rt.Service, rt.OriginServerName)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (r *Reconciler) tunnelRoutesSet(agentID string) string {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	return t.routes[agentID]
}

func (r *Reconciler) noteTunnelRoutes(agentID, digest string) {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	t.routes[agentID] = digest
}

func (r *Reconciler) forgetTunnelRoutes(agentID string) {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	delete(t.routes, agentID)
}

// RemoveAgentTunnel deletes the agent's tunnel at the provider, then its
// row, and tells the agent to stop its connector, whatever the agent's DNS
// mode. It is used before the agent is deleted. A tunnel that is already
// gone at the provider counts as deleted. On failure the row stays with
// status error and the error is returned.
func (r *Reconciler) RemoveAgentTunnel(ctx context.Context, agentID string) error {
	lk := r.agentTunnelLock(agentID)
	lk.Lock()
	defer lk.Unlock()
	return r.removeAgentTunnelLocked(ctx, agentID, false)
}

// removeLeftAgentTunnel is RemoveAgentTunnel for an agent that left tunnel
// mode. Under the tunnel lock it reads the agent again and keeps the tunnel
// when the agent is a tunnel edge once more: a re-entry with the same tunnel
// access keeps the row, and deleting it then would leave a tunnel edge
// without a tunnel that no pass creates again. A re-entry while the tunnel
// is being deleted at the provider (it does not take the lock) is caught
// when the row is released: the row is then reset to pending, and the next
// tunnel pass creates a new tunnel.
func (r *Reconciler) removeLeftAgentTunnel(ctx context.Context, agentID string) error {
	lk := r.agentTunnelLock(agentID)
	lk.Lock()
	defer lk.Unlock()
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		return err
	}
	if agent.DNSMode == models.DNSModeTunnel {
		return nil
	}
	row, err := r.db.GetAgentTunnel(agentID)
	if errors.Is(err, db.ErrAgentTunnelNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.ExternalID != "" && row.Target != "" {
		domains, err := r.anchorDomains(agentID, row.Target)
		if err != nil {
			return fmt.Errorf("listing the domains that may point at the tunnel: %w", err)
		}
		if use := r.domainRecordsTargeting(ctx, domains, row.Target); use.why != "" {
			msg := "the tunnel stays until no domain points at it any more: " + use.why
			r.setTunnelError(agent, row, msg)
			return errors.New(msg)
		}
	}
	return r.removeAgentTunnelLocked(ctx, agentID, true)
}

// removeAgentTunnelLocked does the work of RemoveAgentTunnel. Callers hold
// the agent's tunnel lock. With left set the row is released
// (db.ReleaseAgentTunnel) instead of deleted, so an agent that became a
// tunnel edge again meanwhile keeps a row to get a new tunnel from.
func (r *Reconciler) removeAgentTunnelLocked(ctx context.Context, agentID string, left bool) error {
	row, err := r.db.GetAgentTunnel(agentID)
	if errors.Is(err, db.ErrAgentTunnelNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		return err
	}
	if row.ExternalID != "" {
		ta, err := r.resolveTunnelAccess(row.TunnelProviderID)
		if err != nil {
			msg := fmt.Sprintf("deleting the tunnel failed: tunnel access %s unusable: %v", row.TunnelProviderID, err)
			r.setTunnelError(agent, row, msg)
			return errors.New(msg)
		}
		opCtx, cancel := context.WithTimeout(ctx, tunnelOpTimeout)
		dErr := ta.impl.DeleteTunnel(opCtx, ta.config(), row.ExternalID)
		cancel()
		if dErr != nil && !errors.Is(dErr, tunnel.ErrTunnelNotFound) {
			msg := "deleting the tunnel failed: " + dErr.Error()
			r.setTunnelError(agent, row, msg)
			return errors.New(msg)
		}
		r.audit("agent", agentID, "tunnel_deleted", fmt.Sprintf("tunnel %s deleted at %s; its connector token no longer works", row.ExternalID, ta.access.Name))
	}
	if left {
		kept, err := r.db.ReleaseAgentTunnel(agentID)
		if err != nil && !errors.Is(err, db.ErrAgentTunnelNotFound) {
			return err
		}
		if kept {
			r.audit("agent", agentID, "tunnel_reset", "the agent became a tunnel edge again while its tunnel was deleted; a new tunnel is created")
		}
	} else if err := r.db.DeleteAgentTunnel(agentID); err != nil && !errors.Is(err, db.ErrAgentTunnelNotFound) {
		return err
	}
	r.forgetTunnelRoutes(agentID)
	r.clearTunnelError(agentID)
	r.sendTunnelAssignmentLocked(agentID)
	return nil
}

// TunnelModeEntered runs, right after an agent became a tunnel edge, what the
// cycle would do in its order: the tunnel first, then the domain records on
// its target, then the anchor records are released.
func (r *Reconciler) TunnelModeEntered(agentID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*tunnelOpTimeout)
	defer cancel()
	r.ensureAgentTunnelByID(ctx, agentID)
	r.reconcileAgentDomainsDNS(ctx, agentID)
	r.reconcileAgentDNSByID(ctx, agentID)
	// The routes' client IP source changes with the mode.
	if err := r.PushAgentRoutes(agentID); err != nil {
		log.Printf("reconciler: pushing agent %s after it became a tunnel edge: %v", agentID, err)
	}
}

// TunnelModeLeft runs, right after an agent stopped being a tunnel edge, the
// reverse: anchor records first, then the domain records back on the
// anchor, and only then the tunnel is deleted.
func (r *Reconciler) TunnelModeLeft(agentID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*tunnelOpTimeout)
	defer cancel()
	r.reconcileAgentDNSByID(ctx, agentID)
	r.reconcileAgentDomainsDNS(ctx, agentID)
	if err := r.removeLeftAgentTunnel(ctx, agentID); err != nil {
		log.Printf("reconciler: removing the tunnel of agent %s, retrying next cycle: %v", agentID, err)
	}
	if err := r.PushAgentRoutes(agentID); err != nil {
		log.Printf("reconciler: pushing agent %s after it left tunnel mode: %v", agentID, err)
	}
}

// ReconcileTunnelNow runs the tunnel pass for one agent at once, for example
// after one of its domains changed.
func (r *Reconciler) ReconcileTunnelNow(agentID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*tunnelOpTimeout)
	defer cancel()
	r.ensureAgentTunnelByID(ctx, agentID)
}

// reconcileAgentDomainsDNS runs the DNS pass of every domain served by one of
// the agent's servers.
func (r *Reconciler) reconcileAgentDomainsDNS(ctx context.Context, agentID string) {
	domains, err := r.db.ListDomains(db.DomainFilter{AgentID: agentID})
	if err != nil {
		log.Printf("reconciler: listing domains of agent %s: %v", agentID, err)
		return
	}
	r.reconcileDomainsDNS(ctx, domains)
}

// tunnelDNS is where a domain's CNAME points when its agent is a tunnel
// edge.
type tunnelDNS struct {
	// target is the tunnel's target; empty when the agent is no tunnel edge.
	target string
	// proxied: the record must be proxied (tunnel.DNSCNAMEProxiedSameAccount).
	proxied bool
	// wait is set while the tunnel does not exist yet; the record waits.
	wait string
}

// tunnelDNSTarget resolves the CNAME target for a domain whose DNS points at
// agent. A domain with failover backups cannot involve a tunnel edge (no
// failover between tunnel edges and anchored edges in 0.8.0), which is an
// error.
func (r *Reconciler) tunnelDNSTarget(t *dnsTarget) (tunnelDNS, error) {
	if t.failover {
		for i := range t.cands {
			if t.cands[i].Agent.DNSMode == models.DNSModeTunnel {
				return tunnelDNS{}, fmt.Errorf("agent %s is a tunnel edge, and failover with tunnel edges is not supported; remove the backups or the tunnel", t.cands[i].Agent.Name)
			}
		}
		return tunnelDNS{}, nil
	}
	agent := t.agent
	if agent.DNSMode != models.DNSModeTunnel {
		return tunnelDNS{}, nil
	}
	// The routes leave such a domain out (tunnelRoutes); a CNAME on the
	// tunnel would send its visitors to a hostname the tunnel does not serve.
	if t.dom != nil {
		if code, reason := TunnelRouteRefusal(t.dom); code != "" {
			return tunnelDNS{}, fmt.Errorf("the tunnel of agent %s does not route this domain (%s): %s", agent.Name, code, reason)
		}
	}
	row, err := r.db.GetAgentTunnel(agent.ID)
	if err != nil {
		return tunnelDNS{}, fmt.Errorf("agent %s is a tunnel edge without a tunnel: %w", agent.Name, err)
	}
	if row.Target == "" {
		if row.Status == models.AgentTunnelError {
			return tunnelDNS{}, fmt.Errorf("the tunnel of agent %s could not be created: %s", agent.Name, row.StatusDetail)
		}
		return tunnelDNS{wait: "the tunnel of agent " + agent.Name + " is being created"}, nil
	}
	ta, err := r.resolveTunnelAccess(row.TunnelProviderID)
	if err != nil {
		return tunnelDNS{}, fmt.Errorf("tunnel access of agent %s unusable: %w", agent.Name, err)
	}
	return tunnelDNS{target: row.Target, proxied: ta.impl.Info().DNS == tunnel.DNSCNAMEProxiedSameAccount}, nil
}

// withProxied returns a copy of dom whose proxy setting is explicitly on, so
// the record paths enforce it like an operator's choice.
func withProxied(dom *models.Domain) *models.Domain {
	d := *dom
	on := true
	d.Proxied = &on
	return &d
}

// releaseAnchorsForTunnel queues the agent's anchor records for cleanup: a
// tunnel edge has no anchor. The cleanup waits like after a rename, until no
// domain record of the agent points at the anchor any more. A leftover
// "outside every zone" error does not apply to a tunnel edge and is cleared.
// Callers hold the agent's DNS lock.
func (r *Reconciler) releaseAnchorsForTunnel(a *models.Agent) {
	for _, recordType := range []string{"A", "AAAA"} {
		recordID := anchorOf(a, recordType).id
		if recordID == "" {
			continue
		}
		ok, err := r.db.ReleaseAgentAnchorRecord(a.ID, a.FQDN, recordType, recordID, db.AnchorReleaseTunnel)
		if err != nil {
			log.Printf("reconciler: releasing %s record %s of tunnel edge %s: %v", recordType, recordID, a.ID, err)
			continue
		}
		if !ok {
			continue
		}
		putAnchor(a, recordType, storedAnchor{})
		r.auditDNS("agent", a.ID, anchorAction(recordType, "released"),
			fmt.Sprintf("%s record %s at %s released: the agent is a tunnel edge", recordType, recordID, a.FQDN))
	}
	if a.DNSError != "" {
		if err := r.db.SetAgentDNSError(a.ID, ""); err != nil {
			log.Printf("reconciler: clearing dns_error of agent %s: %v", a.ID, err)
			return
		}
		a.DNSError = ""
	}
}

// noteTunnelFeatures remembers the features of an agent's heartbeat. The
// first heartbeat that announces a tunnel connector on a stream that has no
// assignment yet sends it, which covers a stream opened before this process
// knew the agent's features.
func (r *Reconciler) noteTunnelFeatures(agentID string, features []string) {
	t := &r.tunnels
	t.mu.Lock()
	t.init()
	t.features[agentID] = append([]string(nil), features...)
	_, delivered := t.sent[agentID]
	t.mu.Unlock()
	if !delivered && hasTunnelConnector(features) {
		// Not on the heartbeat's goroutine: the send waits for the agent's
		// tunnel lock, which a provider call may hold for a while.
		run := r.tunnelAsync
		if run == nil {
			run = func(f func()) { go f() }
		}
		run(func() { r.sendTunnelAssignment(agentID) })
	}
}

// agentFeatures returns the features of the agent's latest heartbeat and
// whether any were seen since this process started.
func (r *Reconciler) agentFeatures(agentID string) ([]string, bool) {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	f, ok := t.features[agentID]
	return f, ok
}

// TunnelStreamConnected is called when an agent opened a new stream: it gets
// its assignment on it (an empty one when it has no tunnel), once its
// features are known.
func (r *Reconciler) TunnelStreamConnected(agentID string) {
	t := &r.tunnels
	t.mu.Lock()
	t.init()
	delete(t.sent, agentID)
	t.mu.Unlock()
	r.sendTunnelAssignment(agentID)
}

// ForgetTunnelAgent drops what is remembered about a deleted agent.
func (r *Reconciler) ForgetTunnelAgent(agentID string) {
	t := &r.tunnels
	t.mu.Lock()
	defer t.mu.Unlock()
	t.init()
	delete(t.features, agentID)
	delete(t.sent, agentID)
	delete(t.routes, agentID)
	delete(t.errors, agentID)
}

func (r *Reconciler) sendTunnelAssignment(agentID string) {
	lk := r.agentTunnelLock(agentID)
	lk.Lock()
	defer lk.Unlock()
	r.sendTunnelAssignmentLocked(agentID)
}

// hasTunnelConnector reports whether features name the connector of any
// registered tunnel type.
func hasTunnelConnector(features []string) bool {
	for _, info := range tunnel.List() {
		if info.Connector != "" && slices.Contains(features, info.Connector) {
			return true
		}
	}
	return false
}

// tunnelAssignmentFor is what the agent should run: its tunnel while that
// exists, otherwise the empty assignment (stop). An agent that left tunnel mode
// keeps running its connector until the tunnel is deleted, because domain
// records may still point at it (removeLeftAgentTunnel).
// ok is false when the agent cannot run the assignment's connector, or it is
// not known yet whether it can.
func (r *Reconciler) tunnelAssignmentFor(agentID string) (a models.TunnelAssignment, ok bool) {
	features, known := r.agentFeatures(agentID)
	if !known || !hasTunnelConnector(features) {
		return a, false
	}
	if _, err := r.db.GetAgent(agentID); err != nil {
		return a, true
	}
	row, err := r.db.GetAgentTunnel(agentID)
	if err != nil || row.ExternalID == "" || row.Token == "" {
		return a, true
	}
	ta, err := r.resolveTunnelAccess(row.TunnelProviderID)
	if err != nil {
		return a, true
	}
	if !slices.Contains(features, ta.impl.Info().Connector) {
		return a, true
	}
	return models.TunnelAssignment{Type: ta.access.Type, TunnelID: row.ExternalID, Token: row.Token}, true
}

// tunnelAssignmentKey identifies an assignment without keeping its token.
func tunnelAssignmentKey(a models.TunnelAssignment) string {
	sum := sha256.Sum256([]byte(a.Type + "\x00" + a.TunnelID + "\x00" + a.Token))
	return hex.EncodeToString(sum[:])
}

// sendTunnelAssignmentLocked publishes the agent's assignment on its stream
// when it differs from the one delivered there. Only an agent that announced
// a tunnel connector gets it. Callers hold the agent's tunnel lock.
func (r *Reconciler) sendTunnelAssignmentLocked(agentID string) {
	pub, ok := r.hub.(eventPublisher)
	if !ok {
		return
	}
	a, ok := r.tunnelAssignmentFor(agentID)
	if !ok {
		return
	}
	key := tunnelAssignmentKey(a)
	t := &r.tunnels
	t.mu.Lock()
	t.init()
	prev, delivered := t.sent[agentID]
	t.mu.Unlock()
	if delivered && prev == key {
		return
	}
	data, err := json.Marshal(a)
	if err != nil {
		log.Printf("reconciler: encoding the tunnel assignment of agent %s: %v", agentID, err)
		return
	}
	if !pub.Publish(agentID, agenthub.Event{Type: agenthub.EventTunnel, Data: data}) {
		return
	}
	t.mu.Lock()
	t.sent[agentID] = key
	t.mu.Unlock()
	if a.Type == "" {
		log.Printf("reconciler: told agent %s to run no tunnel connector", agentID)
	} else {
		log.Printf("reconciler: sent tunnel %s (%s) to agent %s", a.TunnelID, a.Type, agentID)
	}
}

// ApplyAgentClientIP sets the ClientIP of dom's route on the agent that serves
// it. tunnelTarget is the target of the agent's tunnel (db.AgentTunnelTarget).
// Every request a tunnel edge serves arrives from its local connector, so all
// its generated routes trust the visitor header from loopback only
// (ClientIPSourceTunnel), whatever the domain's proxy setting; a proxied domain
// elsewhere keeps the Cloudflare source caddygen gave it.
//
// An agent that left tunnel mode keeps the tunnel, and visitors from it, until
// no domain record points at it (removeLeftAgentTunnel). Until then its routes
// keep the tunnel source; a visitor who comes in directly is no loopback peer
// and counts with his own address. Only a proxied domain whose record is known
// to point elsewhere again gets the Cloudflare source back.
//
// An agent without the client_ip_header capability gets no ClientIP at all: its
// root helper decodes strictly. A raw route of a file backend is left alone; a
// raw Caddy route may match on client_ip, which the server resolves.
func ApplyAgentClientIP(agent *models.Agent, tunnelTarget string, dom *models.Domain, route *proxymodel.Route) {
	if agent == nil || agent.ProxyCapabilities == nil || !agent.ProxyCapabilities.ClientIPHeader {
		route.ClientIP = nil
		return
	}
	if route.IsRaw() && route.Raw.Backend != "caddy" {
		return
	}
	if agent.DNSMode != models.DNSModeTunnel {
		movedBack := dom.DNSRecordContent != "" && !sameRecordContent(dom.DNSRecordContent, tunnelTarget)
		if tunnelTarget == "" || movedBack && route.ClientIP != nil {
			return
		}
	}
	route.ClientIP = &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceTunnel}
}
