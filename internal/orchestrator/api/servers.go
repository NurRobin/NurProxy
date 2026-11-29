package api

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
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
	if servers == nil {
		servers = []models.Server{}
	}
	writeJSON(w, http.StatusOK, servers)
}

// POST /api/v1/agents/{id}/servers
func (s *Server) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	agentID := pathParam(r, "id")

	// Verify agent exists
	if _, err := s.db.GetAgent(agentID); err != nil {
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

	req.Address = strings.TrimSpace(req.Address)
	if req.Name == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "name and address are required")
		return
	}
	if err := validateServerAddress(req.Address); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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

	s.audit(r, "server", srv.ID, "create", srv.Name)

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
		srv.Name = *req.Name
	}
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

	s.audit(r, "server", id, "update", srv.Name)

	writeJSON(w, http.StatusOK, srv)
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

// guardRouteServer refuses to delete a server that other domains still use as
// a path route upstream. It writes a 409 listing those domains and returns
// true when deletion must abort. Domains whose own server is this one are
// left to guardChildDomains and the cascade.
func (s *Server) guardRouteServer(w http.ResponseWriter, id string) bool {
	doms, err := s.db.ListDomains(db.DomainFilter{RouteServerID: id})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check for path routes using this server")
		return true
	}
	var names []string
	for _, d := range doms {
		if d.ServerID != id {
			names = append(names, d.Subdomain)
		}
	}
	if len(names) == 0 {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":   fmt.Sprintf("server is the upstream of path routes on %d domain(s); remove those routes first", len(names)),
		"domains": names,
	})
	return true
}

// DELETE /api/v1/servers/{id}
func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	// Path routes reference servers inside proxy_config, out of reach of any
	// foreign key, and are refused even with ?cascade=true: deleting a whole
	// domain because one of its paths points here would go too far.
	if s.guardRouteServer(w, id) {
		return
	}

	// Refuse while domains still reference this server; they must be torn down
	// through the reconciler first (see guardChildDomains).
	// A server that is a failover backup (#74) holds standby routes on its
	// agent; it leaves the backup lists before it can go.
	if s.guardBackupServer(w, id, cascadeRequested(r)) {
		return
	}
	if cascadeRequested(r) {
		s.cascadeDeleteParent(w, r, "server", id, db.DomainFilter{ServerID: id})
		return
	}
	if s.guardChildDomains(w, "server", db.DomainFilter{ServerID: id}) {
		return
	}

	if err := s.db.DeleteServer(id); err != nil {
		writeParentDeleteError(w, "server", err)
		return
	}

	s.audit(r, "server", id, "delete", "")

	writeJSON(w, http.StatusOK, map[string]string{"message": "server deleted"})
}
