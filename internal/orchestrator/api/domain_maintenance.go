package api

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// domainMaintenanceResponse is a domain's maintenance mode as the domain
// dialog and the CLI show it.
type domainMaintenanceResponse struct {
	Enabled bool       `json:"enabled"`
	Until   *time.Time `json:"until,omitempty"`
	Allow   []string   `json:"allow"`
	// Active reports whether the domain is in maintenance now: switched on
	// and its end time not reached.
	Active bool `json:"active"`
	// Page is the domain's own maintenance page; without one it shows the
	// standard page (DefaultHTML).
	Page domainMaintenancePage `json:"page"`
	// MaxBytes is the size limit of the own page.
	MaxBytes int `json:"max_bytes"`
	// DefaultHTML is the standard maintenance page NurProxy ships.
	DefaultHTML string `json:"default_html"`
	// UnsupportedAgents names the agents serving the domain that cannot
	// render maintenance; they keep proxying the domain.
	UnsupportedAgents []string `json:"unsupported_agents"`
}

type domainMaintenancePage struct {
	Set       bool       `json:"set"`
	HTML      string     `json:"html,omitempty"`
	Digest    string     `json:"digest,omitempty"`
	Size      int        `json:"size,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// GET /api/v1/domains/{id}/maintenance
func (s *Server) handleGetDomainMaintenance(w http.ResponseWriter, r *http.Request) {
	dom, ok := s.errorPageDomain(w, r)
	if !ok {
		return
	}
	s.writeDomainMaintenance(w, dom)
}

// PUT /api/v1/domains/{id}/maintenance changes the domain's maintenance mode.
// Every field of the body (models.MaintenanceUpdate) is optional:
// {"enabled": bool, "until": RFC 3339 time or null, "allow": [IP or CIDR],
// "html": own page, or null for the standard page}.
func (s *Server) handleUpdateDomainMaintenance(w http.ResponseWriter, r *http.Request) {
	dom, ok := s.errorPageDomain(w, r)
	if !ok {
		return
	}
	var req models.MaintenanceUpdate
	if err := readJSONLimit(r, &req, maxErrorPageBody); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	change, err := s.db.UpdateDomainMaintenance(dom.ID, req, time.Now())
	var fe *models.MaintenanceFieldError
	switch {
	case err == nil:
	case errors.As(err, &fe):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fe.Message, "field": fe.Field})
		return
	case errors.Is(err, db.ErrDomainPagesTooLarge):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "field": "html"})
		return
	case errors.Is(err, db.ErrDomainNotFound):
		writeError(w, http.StatusNotFound, "domain not found")
		return
	default:
		log.Printf("api: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to store the domain's maintenance mode")
		return
	}
	if change.Changed() {
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "maintenance_set",
			dom.Subdomain+": "+db.DescribeMaintenance(change.Before, change.PageBefore)+" → "+db.DescribeMaintenance(change.After, change.PageAfter))
		s.pushDomainAgents(dom.ID)
	}
	updated, err := s.db.GetDomain(dom.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	s.writeDomainMaintenance(w, updated)
}

func (s *Server) writeDomainMaintenance(w http.ResponseWriter, dom *models.Domain) {
	resp := domainMaintenanceResponse{
		Enabled: dom.Maintenance.Enabled, Until: dom.Maintenance.Until, Allow: dom.Maintenance.Allow,
		Active:   dom.Maintenance.Active(time.Now()),
		MaxBytes: proxymodel.MaxErrorPageBytes, DefaultHTML: errorpage.DefaultMaintenance(),
		UnsupportedAgents: s.agentsWithout(dom.ID, reconciler.ServesMaintenance),
	}
	if resp.Allow == nil {
		resp.Allow = []string{}
	}
	page, info, err := s.db.DomainMaintenancePage(dom.ID)
	switch {
	case errors.Is(err, db.ErrNoDomainMaintenancePage):
	case err != nil:
		log.Printf("api: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to read the domain's maintenance page")
		return
	default:
		resp.Page = domainMaintenancePage{Set: true, HTML: page.HTML, Digest: info.Digest, Size: info.Size, UpdatedAt: &info.UpdatedAt}
	}
	writeJSON(w, http.StatusOK, resp)
}

// agentsWithout names the agents serving domainID for which serves is false.
func (s *Server) agentsWithout(domainID int64, serves func(*models.Agent) bool) []string {
	out := []string{}
	agentIDs, err := s.db.AgentsServingDomain(domainID)
	if err != nil {
		log.Printf("api: %v", err)
	}
	for _, id := range agentIDs {
		a, err := s.db.GetAgent(id)
		if err != nil {
			continue
		}
		if !serves(a) {
			out = append(out, a.Name)
		}
	}
	return out
}
