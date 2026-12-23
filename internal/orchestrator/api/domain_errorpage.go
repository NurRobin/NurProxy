package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// domainErrorPageResponse is a domain's own error page as the domain dialog
// edits it.
type domainErrorPageResponse struct {
	// Set reports whether the domain has its own page. Without one it shows
	// the global page (if that is on).
	Set       bool       `json:"set"`
	HTML      string     `json:"html,omitempty"`
	Digest    string     `json:"digest,omitempty"`
	Size      int        `json:"size,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	// MaxBytes is the size limit of one page.
	MaxBytes int `json:"max_bytes"`
	// DefaultHTML is the page NurProxy ships, as a starting point.
	DefaultHTML string `json:"default_html"`
	// UnsupportedAgents names the agents serving the domain that cannot
	// serve custom error pages; they keep their proxy's own error response.
	UnsupportedAgents []string `json:"unsupported_agents"`
}

// fillErrorPages sets the size and digest of each domain's own error page.
func (s *Server) fillErrorPages(doms []models.Domain) {
	if err := s.db.FillDomainErrorPages(doms); err != nil {
		log.Printf("api: reading domain error pages: %v", err)
	}
}

// GET /api/v1/domains/{id}/error-page
func (s *Server) handleGetDomainErrorPage(w http.ResponseWriter, r *http.Request) {
	dom, ok := s.errorPageDomain(w, r)
	if !ok {
		return
	}
	resp := s.newDomainErrorPageResponse(dom.ID)
	page, info, err := s.db.DomainErrorPage(dom.ID)
	switch {
	case errors.Is(err, db.ErrNoDomainErrorPage):
	case err != nil:
		log.Printf("api: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to read the domain's error page")
		return
	default:
		resp.Set, resp.HTML, resp.Digest, resp.Size, resp.UpdatedAt = true, page.HTML, info.Digest, info.Size, &info.UpdatedAt
	}
	writeJSON(w, http.StatusOK, resp)
}

// PUT /api/v1/domains/{id}/error-page sets the domain's own page. Body
// {"html": "..."}; {"html": null} removes it, so the domain shows the global
// page again.
func (s *Server) handleUpdateDomainErrorPage(w http.ResponseWriter, r *http.Request) {
	dom, ok := s.errorPageDomain(w, r)
	if !ok {
		return
	}
	var req struct {
		HTML json.RawMessage `json:"html"`
	}
	if err := readJSONLimit(r, &req, maxErrorPageBody); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.HTML) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "html is required (null removes the page)", "field": "html"})
		return
	}
	if isJSONNull(req.HTML) {
		s.removeDomainErrorPage(w, r, dom)
		return
	}
	var html string
	if err := json.Unmarshal(req.HTML, &html); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "html must be a string or null", "field": "html"})
		return
	}
	if err := db.ValidateDomainErrorPageHTML(html); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "field": "html"})
		return
	}
	if err := s.domainErrorPageFits(dom.ID, html); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "field": "html"})
		return
	}
	var beforeDesc = "none"
	if _, info, err := s.db.DomainErrorPage(dom.ID); err == nil {
		beforeDesc = describePage(info.Size, info.Digest)
	}
	info, err := s.db.SetDomainErrorPage(dom.ID, html)
	if err != nil {
		log.Printf("api: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to store the domain's error page")
		return
	}
	if after := describePage(info.Size, info.Digest); after != beforeDesc {
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "error_page_set", dom.Subdomain+": "+beforeDesc+" → "+after)
		s.pushDomainAgents(dom.ID)
	}
	resp := s.newDomainErrorPageResponse(dom.ID)
	resp.Set, resp.HTML, resp.Digest, resp.Size, resp.UpdatedAt = true, html, info.Digest, info.Size, &info.UpdatedAt
	writeJSON(w, http.StatusOK, resp)
}

// DELETE /api/v1/domains/{id}/error-page
func (s *Server) handleDeleteDomainErrorPage(w http.ResponseWriter, r *http.Request) {
	dom, ok := s.errorPageDomain(w, r)
	if !ok {
		return
	}
	s.removeDomainErrorPage(w, r, dom)
}

func (s *Server) removeDomainErrorPage(w http.ResponseWriter, r *http.Request, dom *models.Domain) {
	_, info, readErr := s.db.DomainErrorPage(dom.ID)
	removed, err := s.db.DeleteDomainErrorPage(dom.ID)
	if err != nil {
		log.Printf("api: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to remove the domain's error page")
		return
	}
	if removed {
		before := "custom page"
		if readErr == nil {
			before = describePage(info.Size, info.Digest)
		}
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "error_page_removed", dom.Subdomain+": "+before+" → none")
		s.pushDomainAgents(dom.ID)
	}
	writeJSON(w, http.StatusOK, s.newDomainErrorPageResponse(dom.ID))
}

func (s *Server) errorPageDomain(w http.ResponseWriter, r *http.Request) (*models.Domain, bool) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid domain ID")
		return nil, false
	}
	dom, err := s.db.GetDomain(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "domain not found")
		return nil, false
	}
	return dom, true
}

func (s *Server) newDomainErrorPageResponse(domainID int64) domainErrorPageResponse {
	resp := domainErrorPageResponse{MaxBytes: proxymodel.MaxErrorPageBytes, DefaultHTML: errorpage.Default(), UnsupportedAgents: []string{}}
	agentIDs, err := s.db.AgentsServingDomain(domainID)
	if err != nil {
		log.Printf("api: %v", err)
	}
	for _, id := range agentIDs {
		a, err := s.db.GetAgent(id)
		if err != nil {
			continue
		}
		if a.ProxyCapabilities == nil || !a.ProxyCapabilities.ErrorPage {
			resp.UnsupportedAgents = append(resp.UnsupportedAgents, a.Name)
		}
	}
	return resp
}

// domainErrorPageFits checks that every agent serving the domain stays within
// proxymodel.MaxErrorPagesBytes of distinct pages with html as the domain's
// error page (db.DomainPagesFit).
func (s *Server) domainErrorPageFits(domainID int64, html string) error {
	err := s.db.DomainPagesFit(domainID, &html, nil)
	if errors.Is(err, db.ErrDomainPagesTooLarge) {
		// The message without the sentinel's prefix, as before.
		return errors.New(strings.TrimPrefix(err.Error(), db.ErrDomainPagesTooLarge.Error()+": "))
	}
	return err
}

// pushDomainAgents pushes the routes of every agent serving the domain,
// best-effort.
func (s *Server) pushDomainAgents(domainID int64) {
	if s.pusher == nil {
		return
	}
	agentIDs, err := s.db.AgentsServingDomain(domainID)
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	for _, id := range agentIDs {
		if err := s.pusher.PushAgentRoutes(id); err != nil {
			log.Printf("push: failed to push routes to agent %s: %v", id, err)
		}
	}
}

// describePage is the audit text of a page: size and digest, never the HTML.
func describePage(size int, digest string) string {
	if len(digest) > 12 {
		digest = digest[:12]
	}
	return fmt.Sprintf("custom page (%d bytes, sha256 %s)", size, digest)
}
