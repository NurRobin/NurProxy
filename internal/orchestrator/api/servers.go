package api

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/NurRobin/NurProxy/internal/discovery"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/discoverysvc"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// GET /api/v1/agents/{id}/servers
func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	agentID := pathParam(r, "id")

	// Verify agent exists
	if _, err := s.db.GetAgent(agentID); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	servers, err := s.db.ListServersByAgent(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list servers")
		return
	}
	// A cascade delete runs in the reconciler: the server stays listed until
	// its domains are torn down. removing says so, so a dashboard reload keeps
	// showing "Removing…" instead of a server that looks untouched.
	pending := map[string]bool{}
	if dels, pErr := s.db.ListPendingParentDeletions(); pErr == nil {
		for _, p := range dels {
			if p.EntityType == "server" {
				pending[p.EntityID] = true
			}
		}
	}
	// Reachability of each server's ports in use, as the agent last checked
	// it. A failure to work out the ports leaves every server "unknown".
	ports, err := s.usedBackendPorts()
	if err != nil {
		log.Printf("listing servers: backend checks unavailable: %v", err)
	}
	live, known := s.live.get(agentID, time.Now())
	known = known && err == nil
	discovered := s.discoveryLookup()
	out := make([]serverResponse, 0, len(servers))
	for _, srv := range servers {
		out = append(out, serverResponse{
			Server:    srv,
			Removing:  pending[srv.ID],
			Probes:    serverProbes(live, known, srv, ports[srv.ID]),
			Discovery: discovered(srv),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// serverDiscovery is what a discovery source last said about the machine a
// server was imported from.
type serverDiscovery struct {
	// Status is the run state as the source names it ("running", "stopped",
	// ...), empty when it did not say.
	Status string `json:"status"`
	// Addresses are the machine's addresses a backend can be reached on,
	// best first. Empty for a machine that is not running.
	Addresses        []string `json:"addresses"`
	SuggestedAddress string   `json:"suggested_address,omitempty"`
	// SeenAt is the source's last successful run.
	SeenAt *time.Time `json:"seen_at,omitempty"`
}

// discoveryLookup returns a function that answers serverDiscovery for an
// imported server from the stored results, reading each source at most once.
// It answers nil for a server that was not imported or whose machine the
// stored result does not contain.
func (s *Server) discoveryLookup() func(models.Server) *serverDiscovery {
	snapshots := map[string]*discoverysvc.Snapshot{}
	return func(srv models.Server) *serverDiscovery {
		if s.discovery == nil || srv.DiscoverySourceID == "" || srv.ExternalID == "" {
			return nil
		}
		sn, loaded := snapshots[srv.DiscoverySourceID]
		if !loaded {
			var err error
			if sn, err = s.discovery.Snapshot(srv.DiscoverySourceID); err != nil {
				log.Printf("listing servers: stored discovery result of source %s: %v", srv.DiscoverySourceID, err)
				sn = nil
			}
			snapshots[srv.DiscoverySourceID] = sn
		}
		m := sn.Machine(srv.ExternalID)
		if m == nil {
			return nil
		}
		out := &serverDiscovery{Status: m.Status, Addresses: []string{}, SuggestedAddress: m.SuggestedAddress, SeenAt: sn.SeenAt}
		for _, a := range discovery.SortAddresses(m.Addresses) {
			if a.Usable() {
				out.Addresses = append(out.Addresses, a.IP)
			}
		}
		return out
	}
}

// serverResponse is a server as the list endpoint returns it.
type serverResponse struct {
	models.Server
	// Removing is set while a cascade delete of the server is in progress.
	Removing bool `json:"removing,omitempty"`
	// Probes is the agent's latest reachability check of each port a domain
	// or path route uses on this server. Absent when unknown (the agent is
	// too old to check, has not reported in the last two minutes, or has not
	// checked this server yet); an empty list when nothing uses the server.
	Probes *[]models.ServerProbe `json:"probes,omitempty"`
	// Discovery is the machine's state in the stored result of the source
	// the server was imported from. Absent for servers that were not
	// imported and for machines the source no longer reports.
	Discovery *serverDiscovery `json:"discovery,omitempty"`
}

// POST /api/v1/agents/{id}/servers
func (s *Server) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	agentID := pathParam(r, "id")

	agent, err := s.db.GetAgent(agentID)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}

	var req struct {
		Name    string `json:"name"`
		Address string `json:"address"`
		Notes   string `json:"notes"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.TrimSpace(req.Address)
	if req.Name == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "name and address are required")
		return
	}
	if err := validateServerAddress(req.Address); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if s.guardServerName(w, agentID, req.Name, "") {
		return
	}

	srv := &models.Server{
		ID:      uuid.New().String(),
		AgentID: agentID,
		Name:    req.Name,
		Address: req.Address,
		Notes:   req.Notes,
	}

	if err := s.db.CreateServer(srv); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create server")
		return
	}

	s.audit(r, "server", srv.ID, "create", serverAuditDetails(srv.Name, agent.Name))

	writeJSON(w, http.StatusCreated, srv)
}

// PUT /api/v1/servers/{id}
func (s *Server) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	srv, err := s.db.GetServer(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}

	var req struct {
		Name    *string `json:"name"`
		Address *string `json:"address"`
		Notes   *string `json:"notes"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name must not be empty")
			return
		}
		// Only a new name has to be free. A server whose name is left alone
		// stays editable even when a duplicate from before the uniqueness
		// rule shares it; otherwise changing its address would be blocked
		// until some other server is renamed.
		if !strings.EqualFold(name, strings.TrimSpace(srv.Name)) && s.guardServerName(w, srv.AgentID, name, srv.ID) {
			return
		}
		srv.Name = name
	}
	oldAddress := srv.Address
	if req.Address != nil {
		addr := strings.TrimSpace(*req.Address)
		if addr == "" {
			writeError(w, http.StatusBadRequest, "address must not be empty")
			return
		}
		if err := validateServerAddress(addr); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		srv.Address = addr
	}
	if req.Notes != nil {
		srv.Notes = *req.Notes
	}

	if err := s.db.UpdateServer(srv); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update server")
		return
	}

	s.audit(r, "server", id, "update", serverAuditDetails(srv.Name, s.agentName(srv.AgentID)))

	// Every route to this server lives on its own agent: its domains, path
	// routes (same-agent rule) and failover standby routes. Push now so a new
	// address takes effect without waiting for the next reconcile tick.
	if srv.Address != oldAddress {
		s.pushAgent(srv.AgentID)
	}

	writeJSON(w, http.StatusOK, srv)
}

// serverNameTaken is the 409 reason for a server name that already exists on
// the same agent. Two servers with one name are indistinguishable in every
// server picker, so the name has to be unique per agent (case-insensitive).
const serverNameTaken = "name_taken"

// guardServerName writes a 409 and returns true when another server on the
// agent already uses name. exceptID is the server being renamed, if any.
func (s *Server) guardServerName(w http.ResponseWriter, agentID, name, exceptID string) bool {
	servers, err := s.db.ListServersByAgent(agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check server names")
		return true
	}
	for _, other := range servers {
		if other.ID != exceptID && strings.EqualFold(strings.TrimSpace(other.Name), name) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":     fmt.Sprintf("a server named %q already exists on this agent", other.Name),
				"reason":    serverNameTaken,
				"server_id": other.ID,
			})
			return true
		}
	}
	return false
}

// serverAuditDetails is the details text of a server's audit entries:
// "<name> (on <agent>)". The activity log shows it as is, and the part before
// " (" is what names a server after it is deleted.
func serverAuditDetails(name, agent string) string {
	if agent == "" {
		return name
	}
	return name + " (on " + agent + ")"
}

// agentName returns an agent's name, or "" when it cannot be read.
func (s *Server) agentName(id string) string {
	if a, err := s.db.GetAgent(id); err == nil {
		return a.Name
	}
	return ""
}

// serverHostLabelRe matches one DNS label of a server hostname. It mirrors the
// label rule the route model applies to upstream addresses, so an address the
// API accepts also renders.
var serverHostLabelRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

// validateServerAddress accepts what a route can use as its upstream host: an
// IP address (IPv6 with or without brackets) or a DNS name. The port belongs to
// the domain, so "10.0.0.5:8080" is refused with a message that says so;
// accepting it would render as "10.0.0.5:8080:8080".
func validateServerAddress(addr string) error {
	if strings.Contains(addr, "://") || strings.ContainsAny(addr, "/?# \t") {
		return fmt.Errorf("address must be a bare IP address or hostname, without scheme, path or spaces (got %q)", addr)
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return fmt.Errorf("address must not include a port: use %q here and set the port on the domain", host)
	}
	if net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")) != nil {
		return nil
	}
	host := strings.TrimSuffix(addr, ".")
	if host == "" || len(host) > 253 {
		return fmt.Errorf("address %q is not a valid IP address or hostname", addr)
	}
	for _, label := range strings.Split(host, ".") {
		if !serverHostLabelRe.MatchString(label) {
			return fmt.Errorf("address %q is not a valid IP address or hostname", addr)
		}
	}
	return nil
}

// serverDeleteRef names one domain that blocks a server delete, so a UI can
// say which domain to change instead of only how many.
type serverDeleteRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Reasons a server delete is refused with 409. The UI keys its dialog on them:
// only serverInUse can be resolved with ?cascade=true.
const (
	// serverInUse: domains use the server as their upstream or as a failover
	// backup. ?cascade=true deletes those domains and drops the backup entries.
	serverInUse = "in_use"
	// serverPathRoutes: other domains send a path route to the server. Refused
	// even with ?cascade=true; the routes have to be changed first.
	serverPathRoutes = "path_routes"
)

// domainRefs turns domains into id + FQDN pairs. A zone that cannot be read
// leaves the bare subdomain as the name.
func (s *Server) domainRefs(doms []models.Domain) []serverDeleteRef {
	zoneNames := map[string]string{}
	if zones, err := s.db.ListZones(); err == nil {
		for _, z := range zones {
			zoneNames[z.ID] = z.Name
		}
	}
	refs := make([]serverDeleteRef, 0, len(doms))
	for _, d := range doms {
		name := d.Subdomain
		if zn, ok := zoneNames[d.ZoneID]; ok {
			name = d.FQDN(zn)
		}
		refs = append(refs, serverDeleteRef{ID: d.ID, Name: name})
	}
	return refs
}

// guardRouteServer refuses to delete a server that other domains still use as
// a path route upstream. It writes a 409 listing those domains and returns
// true when deletion must abort. Domains whose own server is this one are
// left to the in-use check and the cascade.
func (s *Server) guardRouteServer(w http.ResponseWriter, id string) bool {
	doms, err := s.db.ListDomains(db.DomainFilter{RouteServerID: id})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check for path routes using this server")
		return true
	}
	var names []string
	var blocking []models.Domain
	for _, d := range doms {
		if d.ServerID != id {
			names = append(names, d.Subdomain)
			blocking = append(blocking, d)
		}
	}
	if len(names) == 0 {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":   fmt.Sprintf("server is the upstream of path routes on %d domain(s); remove those routes first", len(names)),
		"reason":  serverPathRoutes,
		"cascade": false,
		"domains": names,
		"refs":    s.domainRefs(blocking),
	})
	return true
}

// guardServerInUse refuses a plain delete while domains use the server as
// their upstream or as a failover backup. Both are answered in one 409 so the
// operator sees everything a cascade would touch before confirming it.
// "domains" keeps the upstream subdomains (the shape agents and zones answer
// with); "refs" and "backup_refs" carry id + FQDN for the dialog.
func (s *Server) guardServerInUse(w http.ResponseWriter, id string) bool {
	own, err := s.db.ListDomains(db.DomainFilter{ServerID: id})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check for dependent domains")
		return true
	}
	backupIDs, err := s.db.DomainsBackedByServer(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check backup references")
		return true
	}
	if len(own) == 0 && len(backupIDs) == 0 {
		return false
	}
	var backups []models.Domain
	for _, bid := range backupIDs {
		if d, err := s.db.GetDomain(bid); err == nil {
			backups = append(backups, *d)
		}
	}
	names := make([]string, 0, len(own))
	for _, d := range own {
		names = append(names, d.Subdomain)
	}
	msg := fmt.Sprintf("server still has %d domain(s); delete them first", len(own))
	if len(own) == 0 {
		msg = fmt.Sprintf("server is a backup for %d domain(s); remove it from their backup servers first", len(backupIDs))
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":          msg,
		"reason":         serverInUse,
		"cascade":        true,
		"domains":        names,
		"refs":           s.domainRefs(own),
		"backup_domains": backupIDs,
		"backup_refs":    s.domainRefs(backups),
	})
	return true
}

// DELETE /api/v1/servers/{id}
func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	// Read before the delete so the audit line can still name what was removed.
	var details string
	if old, err := s.db.GetServer(id); err == nil {
		details = serverAuditDetails(old.Name, s.agentName(old.AgentID))
	}

	// Path routes reference servers inside proxy_config, out of reach of any
	// foreign key, and are refused even with ?cascade=true: deleting a whole
	// domain because one of its paths points here would go too far.
	if s.guardRouteServer(w, id) {
		return
	}

	if cascadeRequested(r) {
		// A server that is a failover backup (#74) holds standby routes on its
		// agent; it leaves the backup lists before the domains are torn down.
		if s.guardBackupServer(w, id, true) {
			return
		}
		s.cascadeDeleteParent(w, r, "server", id, db.DomainFilter{ServerID: id})
		return
	}

	// Refuse while domains still reference this server; they must be torn down
	// through the reconciler first (see guardChildDomains).
	if s.guardServerInUse(w, id) {
		return
	}

	if err := s.db.DeleteServer(id); err != nil {
		writeParentDeleteError(w, "server", err)
		return
	}

	s.audit(r, "server", id, "delete", details)

	writeJSON(w, http.StatusOK, map[string]string{"message": "server deleted"})
}
