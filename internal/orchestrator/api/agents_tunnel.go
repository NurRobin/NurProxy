package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/tunnel"
)

// TunnelReconciler is what the API needs from the reconciler for tunnel
// edges (REQ-766).
type TunnelReconciler interface {
	// TunnelModeEntered and TunnelModeLeft run the tunnel and DNS passes of
	// an agent that just became, or stopped being, a tunnel edge.
	TunnelModeEntered(agentID string)
	TunnelModeLeft(agentID string)
	// ReconcileTunnelNow updates the routes of the agent's tunnel.
	ReconcileTunnelNow(agentID string)
	// RemoveAgentTunnel deletes the agent's tunnel at the provider and its
	// row; it returns an error when the provider refused.
	RemoveAgentTunnel(ctx context.Context, agentID string) error
	// TunnelStreamConnected sends the assignment on a new stream.
	TunnelStreamConnected(agentID string)
	// ForgetTunnelAgent drops the memory of a deleted agent.
	ForgetTunnelAgent(agentID string)
}

// SetTunnelReconciler wires the reconciler's tunnel side into the API.
func (s *Server) SetTunnelReconciler(t TunnelReconciler) {
	s.tunnels = t
}

// tunnelRemoveTimeout bounds deleting a tunnel at the provider while an
// agent is being deleted.
const tunnelRemoveTimeout = 30 * time.Second

// Codes of a refused tunnel assignment or tunnel domain. tunnel.CodeZone*
// (wrong account, wrong DNS provider) and reconciler.TunnelRefusal* come on
// top.
const (
	codeTunnelFailover        = "tunnel_failover_unsupported"
	codeTunnelProxiedRequired = "tunnel_proxied_required"
	codeTunnelAssigned        = "tunnel_assigned_elsewhere"
	codeTunnelCheckFailed     = "tunnel_check_failed"
	codeTunnelNotAdopted      = "tunnel_agent_not_adopted"
	codeTunnelModeRequired    = "tunnel_mode_endpoint"
	warnTunnelMultiLevel      = "tunnel_multilevel_subdomain"
	cloudflareAdvancedCertURL = "https://developers.cloudflare.com/ssl/edge-certificates/advanced-certificate-manager/"
)

// tunnelRefusal is one reason a domain cannot run through an agent's
// tunnel.
type tunnelRefusal struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	DomainID int64  `json:"domain_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Zone     string `json:"zone,omitempty"`
	// status is the HTTP status the refusal is answered with.
	status int
}

// tunnelWarning is a hint that does not block: a multi-level subdomain needs
// an Advanced Certificate at Cloudflare.
type tunnelWarning struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hostname string `json:"hostname"`
	Link     string `json:"link,omitempty"`
}

// tunnelEdge is a tunnel edge's tunnel with its access resolved.
type tunnelEdge struct {
	row    *models.AgentTunnel
	access *models.TunnelProvider
	impl   tunnel.Provider
}

// agentTunnelEdge returns the tunnel of agentID when the agent is a tunnel
// edge, nil when it is not.
func (s *Server) agentTunnelEdge(agent *models.Agent) (*tunnelEdge, error) {
	if agent.DNSMode != models.DNSModeTunnel {
		return nil, nil
	}
	row, err := s.db.GetAgentTunnel(agent.ID)
	if err != nil {
		return nil, err
	}
	return s.tunnelEdgeFor(row)
}

func (s *Server) tunnelEdgeFor(row *models.AgentTunnel) (*tunnelEdge, error) {
	acc, err := s.db.GetTunnelProvider(row.TunnelProviderID)
	if err != nil {
		return nil, err
	}
	impl, err := tunnel.Get(acc.Type)
	if err != nil {
		return nil, err
	}
	return &tunnelEdge{row: row, access: acc, impl: s.tunnelProvider(impl)}, nil
}

// checkTunnelDomain checks one domain that is (or is about to be) served by
// the tunnel edge te: the domain's settings must work through a tunnel and,
// with zoneCheck, its zone must be one the tunnel can route (same account
// for Cloudflare; that check asks the provider). Certificate-only domains
// have no route and are not checked.
func (s *Server) checkTunnelDomain(ctx context.Context, te *tunnelEdge, dom *models.Domain, zoneCheck bool) ([]tunnelWarning, *tunnelRefusal) {
	if dom.CertOnly {
		return nil, nil
	}
	zone, err := s.db.GetZone(dom.ZoneID)
	if err != nil {
		return nil, &tunnelRefusal{Code: codeTunnelCheckFailed, Message: "zone not found", DomainID: dom.ID, status: http.StatusBadRequest}
	}
	fqdn := dom.FQDN(zone.Name)
	refuse := func(code, msg string, status int) *tunnelRefusal {
		return &tunnelRefusal{Code: code, Message: msg, DomainID: dom.ID, Hostname: fqdn, Zone: zone.Name, status: status}
	}
	if code, reason := reconciler.TunnelRouteRefusal(dom); code != "" {
		return nil, refuse(code, fqdn+": "+reason, http.StatusConflict)
	}
	info := te.impl.Info()
	if info.DNS == tunnel.DNSCNAMEProxiedSameAccount && dom.Proxied != nil && !*dom.Proxied {
		return nil, refuse(codeTunnelProxiedRequired,
			fmt.Sprintf("%s: %s only routes proxied records; set the domain to proxied or leave the setting unset", fqdn, info.Name), http.StatusConflict)
	}
	if dom.ID != 0 {
		backups, err := s.db.ListDomainBackups(dom.ID)
		if err != nil {
			return nil, refuse(codeTunnelCheckFailed, "cannot read the domain's backups", http.StatusInternalServerError)
		}
		if len(backups) > 0 {
			return nil, refuse(codeTunnelFailover,
				fmt.Sprintf("%s has failover backups; failover with tunnel edges is not supported, remove the backups first", fqdn), http.StatusConflict)
		}
	}
	if !zoneCheck {
		return nil, nil
	}
	prov, err := s.db.GetProvider(zone.ProviderID)
	if err != nil {
		return nil, refuse(codeTunnelCheckFailed, "cannot read the zone's DNS provider", http.StatusInternalServerError)
	}
	ref := tunnel.ZoneRef{Name: zone.Name, ExternalID: zone.ExternalID, ProviderType: prov.Type}
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = te.impl.CheckHostname(checkCtx, json.RawMessage(te.access.Config), te.row.ExternalID, fqdn, ref)
	cancel()
	if err != nil {
		var ze *tunnel.ZoneError
		var pe *tunnel.PermissionError
		switch {
		case errors.As(err, &ze):
			return nil, refuse(ze.Code, ze.Error(), http.StatusConflict)
		case errors.As(err, &pe):
			return nil, refuse("tunnel_permission", pe.Error(), http.StatusConflict)
		default:
			return nil, refuse(codeTunnelCheckFailed, fmt.Sprintf("cannot check %s with %s: %v", fqdn, te.access.Name, err), http.StatusBadGateway)
		}
	}
	var warnings []tunnelWarning
	if info.DNS == tunnel.DNSCNAMEProxiedSameAccount && !dom.IsApex() && strings.Contains(dom.Subdomain, ".") {
		warnings = append(warnings, tunnelWarning{
			Code:     warnTunnelMultiLevel,
			Hostname: fqdn,
			Message:  fmt.Sprintf("%s is more than one level below %s. Cloudflare's free Universal SSL certificate only covers one level, so visitors get a certificate error unless the zone has an Advanced Certificate for it", fqdn, zone.Name),
			Link:     cloudflareAdvancedCertURL,
		})
	}
	return warnings, nil
}

// writeTunnelRefusal answers a refused tunnel domain or assignment.
func writeTunnelRefusal(w http.ResponseWriter, ref *tunnelRefusal, more []tunnelRefusal) {
	body := map[string]any{"error": ref.Message, "code": ref.Code}
	if ref.Hostname != "" {
		body["hostname"] = ref.Hostname
		body["zone"] = ref.Zone
	}
	if len(more) > 1 {
		body["domains"] = more
	}
	writeJSON(w, ref.status, body)
}

// checkDomainForTunnel runs checkTunnelDomain when dom's server belongs to a
// tunnel edge. It writes the refusal and returns ok=false when the domain is
// refused.
func (s *Server) checkDomainForTunnel(w http.ResponseWriter, r *http.Request, dom *models.Domain, zoneCheck bool) (warnings []tunnelWarning, ok bool) {
	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		return nil, true // the caller reports the missing server
	}
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil {
		return nil, true
	}
	te, err := s.agentTunnelEdge(agent)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the agent's tunnel: "+err.Error())
		return nil, false
	}
	if te == nil {
		return nil, true
	}
	warnings, ref := s.checkTunnelDomain(r.Context(), te, dom, zoneCheck)
	if ref != nil {
		writeTunnelRefusal(w, ref, nil)
		return nil, false
	}
	return warnings, true
}

// tunnelAgentOfServer returns the agent ID of the server's agent when that
// agent is a tunnel edge, "" otherwise.
func (s *Server) tunnelAgentOfServer(serverID string) string {
	srv, err := s.db.GetServer(serverID)
	if err != nil {
		return ""
	}
	agent, err := s.db.GetAgent(srv.AgentID)
	if err != nil || agent.DNSMode != models.DNSModeTunnel {
		return ""
	}
	return agent.ID
}

// triggerTunnelRoutes updates the tunnel routes of the tunnel edges among
// the given servers' agents, in the background.
func (s *Server) triggerTunnelRoutes(serverIDs ...string) {
	if s.tunnels == nil {
		return
	}
	seen := map[string]bool{}
	for _, id := range serverIDs {
		if agentID := s.tunnelAgentOfServer(id); agentID != "" && !seen[agentID] {
			seen[agentID] = true
			go s.tunnels.ReconcileTunnelNow(agentID)
		}
	}
}

// agentTunnelResponse is an agent's tunnel as the API shows it: never the
// connector token.
type agentTunnelResponse struct {
	models.AgentTunnel
	TunnelType string `json:"tunnel_type"`
	TypeName   string `json:"type_name"`
	AccessName string `json:"access_name"`
	// Connector is the agent feature that runs this tunnel type;
	// ConnectorMissing is true when the agent's latest heartbeat does not
	// announce it (the tunnel exists but nothing will connect it).
	Connector        string `json:"connector"`
	ConnectorMissing bool   `json:"connector_missing"`
	// TerminatesTLS and ClientIPHeader come from the tunnel type, so the
	// dashboard can say that TLS ends at the provider.
	TerminatesTLS  bool   `json:"terminates_tls"`
	ClientIPHeader string `json:"client_ip_header,omitempty"`
	// Report is the agent's latest connector report (memory only).
	Report *models.TunnelReport `json:"report,omitempty"`
}

func (s *Server) newAgentTunnelResponse(te *tunnelEdge) agentTunnelResponse {
	info := te.impl.Info()
	out := agentTunnelResponse{
		AgentTunnel: *te.row, TunnelType: te.access.Type, TypeName: info.Name, AccessName: te.access.Name,
		Connector: info.Connector, TerminatesTLS: info.TerminatesTLS, ClientIPHeader: info.ClientIPHeader,
	}
	if live, ok := s.live.get(te.row.AgentID, time.Now()); ok {
		out.ConnectorMissing = !slices.Contains(live.features, info.Connector)
	}
	out.Report = s.tunnelWatch.report(te.row.AgentID)
	return out
}

// GET /api/v1/agents/{id}/tunnel
func (s *Server) handleGetAgentTunnel(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	row, err := s.db.GetAgentTunnel(id)
	if errors.Is(err, db.ErrAgentTunnelNotFound) {
		writeError(w, http.StatusNotFound, "agent has no tunnel")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read agent tunnel")
		return
	}
	te, err := s.tunnelEdgeFor(row)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot resolve the tunnel access: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.newAgentTunnelResponse(te))
}

// PUT /api/v1/agents/{id}/tunnel — make an adopted agent a tunnel edge of a
// tunnel access. Body: {"tunnel_provider_id": "..."}. Every domain the agent
// serves is checked first; one that the tunnel cannot route refuses the whole
// switch with 409 and its reason code. The answer carries warnings
// (multi-level subdomains) and connector_missing when the agent does not
// announce the tunnel type's connector yet: the tunnel is still created and
// the agent gets it once it does.
func (s *Server) handlePutAgentTunnel(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	var req struct {
		TunnelProviderID string `json:"tunnel_provider_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.TunnelProviderID == "" {
		writeError(w, http.StatusBadRequest, "tunnel_provider_id is required")
		return
	}
	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if agent.Status != models.AgentStatusAdopted && agent.Status != models.AgentStatusOffline {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "only an adopted agent can be a tunnel edge", "code": codeTunnelNotAdopted})
		return
	}
	acc, err := s.db.GetTunnelProvider(req.TunnelProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "tunnel provider not found")
		return
	}
	impl, err := tunnel.Get(acc.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "tunnel type "+acc.Type+" is not available")
		return
	}
	if existing, gErr := s.db.GetAgentTunnel(id); gErr == nil && existing.TunnelProviderID != acc.ID {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "the agent already has a tunnel at another tunnel access; switch it off tunnel mode first, so that tunnel is deleted",
			"code":  codeTunnelAssigned,
		})
		return
	}
	failoverDomains, err := s.db.AgentFailoverDomains(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check failover domains")
		return
	}
	if len(failoverDomains) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":      "the agent serves or backs up domains with failover; failover with tunnel edges is not supported, remove those backups first",
			"code":       codeTunnelFailover,
			"domain_ids": failoverDomains,
		})
		return
	}

	// Check every domain the agent serves against the tunnel before anything
	// changes. The row does not exist yet, so the check runs without a
	// tunnel ID; the zone check does not need one.
	te := &tunnelEdge{row: &models.AgentTunnel{AgentID: id, TunnelProviderID: acc.ID}, access: acc, impl: s.tunnelProvider(impl)}
	if cur, gErr := s.db.GetAgentTunnel(id); gErr == nil {
		te.row = cur
	}
	domains, err := s.db.ListDomains(db.DomainFilter{AgentID: id})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list the agent's domains")
		return
	}
	var warnings []tunnelWarning
	var refused []tunnelRefusal
	for i := range domains {
		if domains[i].Status == models.DomainStatusDeleting {
			continue
		}
		warn, ref := s.checkTunnelDomain(r.Context(), te, &domains[i], true)
		if ref != nil {
			refused = append(refused, *ref)
			continue
		}
		warnings = append(warnings, warn...)
	}
	if len(refused) > 0 {
		writeTunnelRefusal(w, &refused[0], refused)
		return
	}

	row, err := s.db.AssignAgentTunnel(id, acc.ID)
	if errors.Is(err, db.ErrAgentTunnelOtherProvider) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "code": codeTunnelAssigned})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to assign the tunnel: "+err.Error())
		return
	}
	if agent.DNSMode != models.DNSModeTunnel {
		s.audit(r, "agent", id, "tunnel_assign", fmt.Sprintf("tunnel edge of %s (%s); dns_mode %s -> tunnel", acc.Name, acc.Type, agent.DNSMode))
	}
	// A tunnel edge has no open ports by design; its external check is
	// meaningless.
	if err := s.db.ReplaceAgentReachability(id, nil); err != nil {
		log.Printf("tunnel: clearing reachability of agent %s: %v", id, err)
	}
	if err := s.db.DeleteExternalReachability(id); err != nil {
		log.Printf("tunnel: clearing external reachability of agent %s: %v", id, err)
	}
	if s.tunnels != nil {
		go s.tunnels.TunnelModeEntered(id)
	}

	te.row = row
	resp := s.newAgentTunnelResponse(te)
	if warnings == nil {
		warnings = []tunnelWarning{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnel": resp, "connector_missing": resp.ConnectorMissing, "warnings": warnings})
}

// DELETE /api/v1/agents/{id}/tunnel?dns_mode=static|ddns — the agent is an
// anchored edge again (static unless ddns is asked for). Its anchor records
// are written, its domains point back at the anchor, and then its tunnel is
// deleted at the provider. While a domain's record still points at the tunnel it
// stays; that and a failed delete are retried every cycle.
func (s *Server) handleDeleteAgentTunnel(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	mode := models.DNSMode(r.URL.Query().Get("dns_mode"))
	switch mode {
	case "":
		mode = models.DNSModeStatic
	case models.DNSModeStatic, models.DNSModeDDNS:
	default:
		writeError(w, http.StatusBadRequest, "dns_mode must be static or ddns")
		return
	}
	_, rowErr := s.db.GetAgentTunnel(id)
	if agent.DNSMode != models.DNSModeTunnel && errors.Is(rowErr, db.ErrAgentTunnelNotFound) {
		writeError(w, http.StatusNotFound, "agent has no tunnel")
		return
	}
	if agent.DNSMode == models.DNSModeTunnel {
		if err := s.db.SetAgentDNSMode(id, mode); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to set the DNS mode")
			return
		}
		s.audit(r, "agent", id, "tunnel_unassign", fmt.Sprintf("dns_mode tunnel -> %s; the tunnel is deleted once the domains point at the anchor again", mode))
		// Anchor records still waiting for their cleanup are the agent's
		// own again.
		if n, err := s.db.RestoreTunnelAnchors(id); err != nil {
			log.Printf("tunnel: restoring the anchor records of agent %s: %v", id, err)
		} else if n > 0 {
			s.audit(r, "agent", id, "anchor_restored", fmt.Sprintf("%d anchor record(s) taken back from the cleanup queue", n))
		}
	}
	if s.tunnels != nil {
		go s.tunnels.TunnelModeLeft(id)
	}
	s.requestReachCheck(id, 10*time.Second)
	writeJSON(w, http.StatusOK, map[string]any{"message": "agent leaves tunnel mode", "dns_mode": mode})
}

// removeTunnelBeforeAgentDelete deletes the agent's tunnel at the provider
// before the agent row goes (agent_tunnels restricts the delete, and a
// tunnel left at the provider keeps its connector token working). It writes
// the error and returns false when that failed.
func (s *Server) removeTunnelBeforeAgentDelete(w http.ResponseWriter, agentID string) bool {
	if _, err := s.db.GetAgentTunnel(agentID); errors.Is(err, db.ErrAgentTunnelNotFound) {
		return true
	}
	if s.tunnels == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the agent has a tunnel and tunnels are not managed by this orchestrator", "code": "tunnel_delete_failed"})
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), tunnelRemoveTimeout)
	defer cancel()
	if err := s.tunnels.RemoveAgentTunnel(ctx, agentID); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "the agent's tunnel could not be deleted at the provider, so the agent was kept (its connector token would keep working): " + err.Error(),
			"code":  "tunnel_delete_failed",
		})
		return false
	}
	return true
}

// tunnelEventDelay is how long a tunnel must keep its state before
// tunnel_down or tunnel_recovered is written, like backend checks: a
// connector restart is not an outage.
const tunnelEventDelay = 60 * time.Second

// tunnelTrack follows one agent's connector across heartbeats.
type tunnelTrack struct {
	at     time.Time
	up     bool
	first  time.Time
	detail string
	// reported is set once tunnel_down was written and until
	// tunnel_recovered follows; downSince is when that outage began.
	reported  bool
	downSince time.Time
	report    *models.TunnelReport
}

// tunnelWatchState turns connector reports into debounced tunnel_down and
// tunnel_recovered events, one pair per agent.
type tunnelWatchState struct {
	mu     sync.Mutex
	agents map[string]*tunnelTrack
	// delay replaces tunnelEventDelay when set (dry-run sandbox only).
	delay time.Duration
}

// SetTunnelEventDelay shortens how long a tunnel must keep its state before
// tunnel_down or tunnel_recovered is written. Only the dry-run sandbox sets
// it, so end-to-end tests need not wait a minute per event.
func (s *Server) SetTunnelEventDelay(d time.Duration) {
	s.tunnelWatch.mu.Lock()
	defer s.tunnelWatch.mu.Unlock()
	s.tunnelWatch.delay = d
}

func (tw *tunnelWatchState) forget(agentID string) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	delete(tw.agents, agentID)
}

func (tw *tunnelWatchState) report(agentID string) *models.TunnelReport {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if t, ok := tw.agents[agentID]; ok && t.report != nil && time.Since(t.at) <= liveReportTTL {
		rep := *t.report
		return &rep
	}
	return nil
}

// observe takes one heartbeat's view of the connector and returns the event
// to write ("" for none) with its details. lastReported says whether the
// newest tunnel event already written for the agent is a tunnel_down, and
// when; it is asked when the agent is new to the watch.
func (tw *tunnelWatchState) observe(agentID, agentName string, now time.Time, up bool, detail string, rep *models.TunnelReport,
	lastReported func() (bool, time.Time)) (action, details string) {
	tw.mu.Lock()
	defer tw.mu.Unlock()
	if tw.agents == nil {
		tw.agents = map[string]*tunnelTrack{}
	}
	t := tw.agents[agentID]
	if t == nil || now.Sub(t.at) > liveReportTTL {
		t = &tunnelTrack{up: up, first: now}
		if down, at := lastReported(); down {
			t.reported, t.downSince = true, at
		}
		tw.agents[agentID] = t
	} else if t.up != up {
		t.up, t.first = up, now
	}
	t.at, t.detail = now, detail
	if rep != nil {
		cp := *rep
		t.report = &cp
	} else {
		t.report = nil
	}
	delay := tunnelEventDelay
	if tw.delay > 0 {
		delay = tw.delay
	}
	if now.Sub(t.first) < delay {
		return "", ""
	}
	switch {
	case !up && !t.reported:
		t.reported, t.downSince = true, t.first
		return "tunnel_down", fmt.Sprintf("tunnel of %s is down: %s", agentName, detail)
	case up && t.reported:
		t.reported = false
		down := t.first.Sub(t.downSince).Round(time.Second)
		if down < 0 {
			down = 0
		}
		return "tunnel_recovered", fmt.Sprintf("tunnel of %s is connected again (down for %s)", agentName, down)
	}
	return "", ""
}

// tunnelStatusFromReport maps a connector report to the stored tunnel state.
// A missing report means no connector runs.
func tunnelStatusFromReport(rep *models.TunnelReport, externalID string) (status, detail string, connections int) {
	if rep == nil {
		return models.AgentTunnelDown, "no connector is running on the agent", 0
	}
	if rep.TunnelID != "" && externalID != "" && rep.TunnelID != externalID {
		return models.AgentTunnelDown, fmt.Sprintf("the agent runs tunnel %s, not %s; it gets the right one on its next stream", rep.TunnelID, externalID), 0
	}
	detail = strings.TrimSpace(rep.Error)
	if len([]rune(detail)) > maxProbeErrorInAudit {
		detail = string([]rune(detail)[:maxProbeErrorInAudit-1]) + "…"
	}
	switch rep.State {
	case models.TunnelConnectorConnected:
		return models.AgentTunnelActive, detail, rep.Connections
	case models.TunnelConnectorDegraded:
		return models.AgentTunnelDegraded, detail, rep.Connections
	case models.TunnelConnectorStarting:
		if detail == "" {
			detail = "the connector is starting"
		}
		return models.AgentTunnelDown, detail, rep.Connections
	default:
		if detail == "" {
			detail = "the connector reports " + cmpOr(rep.State, "an unknown state")
		}
		return models.AgentTunnelDown, detail, rep.Connections
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// agentTunnelState is the state of a tunnel edge's tunnel in GET /agents.
type agentTunnelState struct {
	Status       string `json:"status"`
	StatusDetail string `json:"status_detail,omitempty"`
	// Down means no traffic gets through: every domain of the agent is
	// unreachable. A tunnel in state error can still be connected, for
	// example when only its routes could not be updated.
	Down bool `json:"down"`
}

// tunnelStates returns the tunnel state of every tunnel edge, by agent id.
func (s *Server) tunnelStates() map[string]*agentTunnelState {
	rows, err := s.db.ListAgentTunnelStates()
	if err != nil {
		log.Printf("agents: reading tunnel states: %v", err)
		return nil
	}
	out := make(map[string]*agentTunnelState, len(rows))
	for i := range rows {
		row := &rows[i]
		st := &agentTunnelState{Status: row.Status, StatusDetail: row.StatusDetail}
		switch row.Status {
		case models.AgentTunnelDown:
			// The reconciler also sets down when it clears an error; until the
			// next heartbeat only the report knows the connector never dropped.
			st.Down = true
			if rep := s.tunnelWatch.report(row.AgentID); rep != nil {
				status, _, _ := tunnelStatusFromReport(rep, row.ExternalID)
				st.Down = status == models.AgentTunnelDown
			}
		case models.AgentTunnelError:
			if rep := s.tunnelWatch.report(row.AgentID); rep != nil {
				status, _, _ := tunnelStatusFromReport(rep, row.ExternalID)
				st.Down = status == models.AgentTunnelDown
			} else {
				st.Down = row.Connections == 0
			}
		}
		out[row.AgentID] = st
	}
	return out
}

// noteTunnelReport stores what a tunnel edge's heartbeat says about its
// connector and writes debounced tunnel_down / tunnel_recovered events. Only
// an agent that announces the tunnel type's connector and whose tunnel exists
// is watched; a missing report then means the connector does not run. A
// tunnel in state error keeps that state until the reconciler clears it.
func (s *Server) noteTunnelReport(r *http.Request, agent *models.Agent, features []string, rep *models.TunnelReport) {
	if agent.DNSMode != models.DNSModeTunnel {
		s.tunnelWatch.forget(agent.ID)
		return
	}
	row, err := s.db.GetAgentTunnel(agent.ID)
	if err != nil || row.ExternalID == "" {
		s.tunnelWatch.forget(agent.ID)
		return
	}
	te, err := s.tunnelEdgeFor(row)
	if err != nil || !slices.Contains(features, te.impl.Info().Connector) {
		s.tunnelWatch.forget(agent.ID)
		return
	}
	status, detail, conns := tunnelStatusFromReport(rep, row.ExternalID)
	if row.Status != models.AgentTunnelError && (row.Status != status || row.StatusDetail != detail || row.Connections != conns) {
		if err := s.db.SetAgentTunnelStatus(agent.ID, status, detail, conns, time.Now().UTC()); err != nil {
			log.Printf("heartbeat: tunnel status of agent %s: %v", agent.ID, err)
		}
	}
	up := status == models.AgentTunnelActive || status == models.AgentTunnelDegraded
	name := cmpOr(agent.Name, agent.FQDN)
	action, details := s.tunnelWatch.observe(agent.ID, name, time.Now(), up, cmpOr(detail, status), rep, func() (bool, time.Time) {
		last, at, err := s.db.LastAgentTunnelEvent(agent.ID)
		if err != nil {
			log.Printf("heartbeat: reading the last tunnel event of agent %s: %v", agent.ID, err)
		}
		return last == "tunnel_down", at
	})
	if action != "" {
		s.auditAs(r, models.AuditSourceAgent, "agent", agent.ID, action, details)
	}
}

// refuseTunnelModeChange answers a dns_mode change that would enter or leave
// tunnel mode outside the tunnel endpoints. It returns true when it wrote
// the answer.
func refuseTunnelModeChange(w http.ResponseWriter, from models.DNSMode, to models.DNSMode) bool {
	if from == to || (from != models.DNSModeTunnel && to != models.DNSModeTunnel) {
		return false
	}
	msg := "use PUT /api/v1/agents/{id}/tunnel to make an agent a tunnel edge"
	if from == models.DNSModeTunnel {
		msg = "use DELETE /api/v1/agents/{id}/tunnel to switch a tunnel edge back to an anchor"
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "code": codeTunnelModeRequired})
	return true
}

// domainTunnelResponse is a created or updated domain with the warnings of
// its tunnel check.
type domainTunnelResponse struct {
	models.Domain
	Warnings []tunnelWarning `json:"warnings"`
}

// refuseTunnelBackups answers a backup list that involves a tunnel edge:
// failover between tunnel edges and anchored edges is not supported. It
// returns true when it wrote the answer.
func (s *Server) refuseTunnelBackups(w http.ResponseWriter, dom *models.Domain, serverIDs []string) bool {
	if len(serverIDs) == 0 {
		return false
	}
	for _, id := range append([]string{dom.ServerID}, serverIDs...) {
		if agentID := s.tunnelAgentOfServer(id); agentID != "" {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":    "failover with tunnel edges is not supported: agent " + s.agentName(agentID) + " is a tunnel edge",
				"code":     codeTunnelFailover,
				"agent_id": agentID,
			})
			return true
		}
	}
	return false
}
