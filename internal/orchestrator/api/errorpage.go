package api

import (
	"fmt"
	"log"
	"net/http"

	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maxErrorPageBody bounds a PUT /settings/error-page body: the HTML may grow
// up to six times when JSON escapes every byte (\u00xx).
const maxErrorPageBody = 6*proxymodel.MaxErrorPageBytes + 4<<10

// errorPageResponse is the global error page as the dashboard edits it.
type errorPageResponse struct {
	errorpage.Setting
	// DefaultHTML is the page NurProxy ships, for the preview and as a
	// starting point for a custom page.
	DefaultHTML string `json:"default_html"`
	// MaxBytes is the size limit of a custom page.
	MaxBytes int `json:"max_bytes"`
}

func newErrorPageResponse(s errorpage.Setting) errorPageResponse {
	return errorPageResponse{Setting: s, DefaultHTML: errorpage.Default(), MaxBytes: proxymodel.MaxErrorPageBytes}
}

// GET /api/v1/settings/error-page
func (s *Server) handleGetErrorPage(w http.ResponseWriter, r *http.Request) {
	setting, err := s.db.ErrorPageSetting()
	if err != nil {
		log.Printf("api: reading error page setting: %v", err)
		writeError(w, http.StatusInternalServerError, "failed to read the error page setting")
		return
	}
	writeJSON(w, http.StatusOK, newErrorPageResponse(setting))
}

// PUT /api/v1/settings/error-page stores the global error page and pushes
// every agent, so the page appears (or goes) without waiting for the
// reconcile cycle. Agents that cannot serve error pages are left unchanged.
func (s *Server) handleUpdateErrorPage(w http.ResponseWriter, r *http.Request) {
	var req errorpage.Setting
	if err := readJSONLimit(r, &req, maxErrorPageBody); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Mode == "" {
		req.Mode = errorpage.ModeBuiltin
	}
	encoded, err := req.Encode()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "field": "html"})
		return
	}
	before, err := s.db.ErrorPageSetting()
	if err != nil {
		// An unreadable stored value is replaced; the audit says so.
		before = errorpage.Setting{Mode: errorpage.ModeBuiltin}
	}
	if err := s.db.SetSetting(errorpage.SettingKey, encoded); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update the error page setting")
		return
	}
	if before != req {
		s.audit(r, "setting", errorpage.SettingKey, "update", errorPageChange(before, req))
		s.pushAllAgents()
	}
	writeJSON(w, http.StatusOK, newErrorPageResponse(req))
}

// errorPageChange is the audit text of an error page change. It names the
// state and, for a custom page, its size and digest, never the HTML.
func errorPageChange(before, after errorpage.Setting) string {
	return describeErrorPage(before) + " → " + describeErrorPage(after)
}

func describeErrorPage(s errorpage.Setting) string {
	if !s.Enabled {
		return "off"
	}
	if s.Mode == errorpage.ModeCustom {
		return fmt.Sprintf("custom page (%d bytes, sha256 %s)", len(s.HTML), proxymodel.ErrorPageDigest(s.HTML)[:12])
	}
	return "built-in page"
}

// pushAllAgents pushes every agent's desired routes, best-effort.
func (s *Server) pushAllAgents() {
	if s.pusher == nil {
		return
	}
	agents, err := s.db.ListAgents()
	if err != nil {
		log.Printf("push: listing agents: %v", err)
		return
	}
	for _, a := range agents {
		if err := s.pusher.PushAgentRoutes(a.ID); err != nil {
			log.Printf("push: failed to push routes to agent %s: %v", a.ID, err)
		}
	}
}
