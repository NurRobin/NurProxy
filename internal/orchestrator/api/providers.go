package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/dryrun"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// dnsProvider wraps a resolved provider in the dry-run sandbox decorator when the
// orchestrator runs in DNS sandbox mode, so provider setup (validate + list
// zones) works against the in-memory mock instead of needing live credentials
// (#93). Returns p unchanged on a normal instance.
func (s *Server) dnsProvider(p provider.Provider) provider.Provider {
	if s.dnsDryRun {
		return dryrun.Wrap(p, nil)
	}
	return p
}

// GET /api/v1/providers
func (s *Server) handleListProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.db.ListProviders()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list providers")
		return
	}
	if providers == nil {
		providers = []models.Provider{}
	}
	// Strip config from response (it's tagged json:"-" but just to be safe)
	type providerResponse struct {
		ID        string    `json:"id"`
		Type      string    `json:"type"`
		Name      string    `json:"name"`
		IsDefault bool      `json:"is_default"`
		CreatedAt time.Time `json:"created_at"`
		// SupportsProxied tells the dashboard whether to offer the per-domain
		// proxy setting for this provider's zones (#126).
		SupportsProxied bool `json:"supports_proxied"`
	}
	resp := make([]providerResponse, len(providers))
	for i, p := range providers {
		resp[i] = providerResponse{
			ID:        p.ID,
			Type:      p.Type,
			Name:      p.Name,
			IsDefault: p.IsDefault,
			CreatedAt: p.CreatedAt,

			SupportsProxied: provider.SupportsProxied(p.Type),
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/v1/providers
func (s *Server) handleCreateProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string          `json:"type"`
		Name   string          `json:"name"`
		Config json.RawMessage `json:"config"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Type == "" || req.Name == "" {
		writeError(w, http.StatusBadRequest, "type and name are required")
		return
	}
	if len(req.Config) == 0 {
		writeError(w, http.StatusBadRequest, "config is required")
		return
	}

	// Validate config via provider
	prov, err := provider.Get(req.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown provider type: "+req.Type)
		return
	}
	prov = s.dnsProvider(prov)
	if err := prov.ValidateConfig(context.Background(), req.Config); err != nil {
		writeError(w, http.StatusBadRequest, "config validation failed: "+err.Error())
		return
	}

	p := &models.Provider{
		ID:     uuid.New().String(),
		Type:   req.Type,
		Name:   req.Name,
		Config: string(req.Config),
	}

	if err := s.db.CreateProvider(p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create provider")
		return
	}

	s.audit(r, "provider", p.ID, "create", p.Name)

	writeJSON(w, http.StatusCreated, map[string]string{
		"id":   p.ID,
		"name": p.Name,
	})
}

// GET /api/v1/providers/{id}
func (s *Server) handleGetProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	p, err := s.db.GetProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider not found")
		return
	}
	// Strip config
	p.Config = ""
	writeJSON(w, http.StatusOK, p)
}

// PUT /api/v1/providers/{id}
func (s *Server) handleUpdateProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	existing, err := s.db.GetProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider not found")
		return
	}

	var req struct {
		Name   *string          `json:"name"`
		Config *json.RawMessage `json:"config"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// What changed, for the activity log: "name cf → cf2, token replaced".
	var changes []string
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name must not be empty", "field": "name"})
			return
		}
		if name != existing.Name {
			changes = append(changes, "name "+existing.Name+" → "+name)
		}
		existing.Name = name
	}
	if req.Config != nil {
		// Validate new config
		prov, err := provider.Get(existing.Type)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown provider type")
			return
		}
		prov = s.dnsProvider(prov)
		if err := prov.ValidateConfig(r.Context(), *req.Config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "config validation failed: " + err.Error(), "field": "config"})
			return
		}
		existing.Config = string(*req.Config)
		changes = append(changes, "token replaced")
	}

	if err := s.db.UpdateProvider(existing); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update provider")
		return
	}

	if len(changes) > 0 {
		s.audit(r, "provider", id, "update", strings.Join(changes, ", "))
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "provider updated"})
}

// DELETE /api/v1/providers/{id} — refuses with 409 and the zone names while
// zones still belong to the provider: those zones' domains depend on its
// token, so they have to be removed (or their domains moved) first. With
// ?with_zones=true empty zones are removed together with the provider; a zone
// that still has domains keeps blocking (listed in zones_with_domains).
func (s *Server) handleDeleteProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	p, err := s.db.GetProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider not found")
		return
	}
	zones, err := s.db.ListZonesByProvider(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list the provider's zones")
		return
	}
	if len(zones) > 0 {
		names := make([]string, len(zones))
		for i, z := range zones {
			names[i] = z.Name
		}
		// Zones that still carry domains block the delete in every mode; only
		// empty zones can go along with the provider.
		var inUse []string
		for _, z := range zones {
			doms, err := s.db.ListDomains(db.DomainFilter{ZoneID: z.ID})
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to check the zones for domains")
				return
			}
			if len(doms) > 0 {
				inUse = append(inUse, z.Name)
			}
		}
		if r.URL.Query().Get("with_zones") != "true" || len(inUse) > 0 {
			msg := fmt.Sprintf("provider still has %d zone(s): %s. Remove them first", len(zones), strings.Join(names, ", "))
			if len(inUse) > 0 {
				msg = fmt.Sprintf("zone(s) %s still have domains. Delete or move those domains first", strings.Join(inUse, ", "))
			}
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":              msg,
				"zones":              names,
				"zones_with_domains": nonNilStrings(inUse),
			})
			return
		}
		for _, z := range zones {
			if err := s.db.DeleteZone(z.ID); err != nil {
				writeParentDeleteError(w, "zone "+z.Name, err)
				return
			}
			s.audit(r, "zone", z.ID, "delete", z.Name+" (with its provider)")
		}
	}

	if err := s.db.DeleteProvider(id); err != nil {
		if errors.Is(err, db.ErrProviderNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete provider")
		return
	}

	s.audit(r, "provider", id, "delete", p.Name)

	writeJSON(w, http.StatusOK, map[string]string{"message": "provider deleted"})
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// POST /api/v1/providers/{id}/test — checks a provider's credentials and lists
// the zones they can see, each marked "added" when the provider already has
// it. Without a config in the body the stored one is used (to add zones);
// with one, that config is tested without being saved (to rotate a token).
func (s *Server) handleTestExistingProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	p, err := s.db.GetProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider not found")
		return
	}
	var req struct {
		Config json.RawMessage `json:"config"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	cfg := json.RawMessage(p.Config)
	if len(req.Config) > 0 && string(req.Config) != "null" {
		cfg = req.Config
	}

	prov, err := provider.Get(p.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown provider type: "+p.Type)
		return
	}
	prov = s.dnsProvider(prov)
	if err := prov.ValidateConfig(r.Context(), cfg); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "message": err.Error()})
		return
	}
	zones, err := prov.ListZones(r.Context(), cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"valid":   true,
			"message": "Token is valid, but failed to list zones: " + err.Error(),
		})
		return
	}
	existing, err := s.db.ListZonesByProvider(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	type zoneResp struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Added bool   `json:"added"`
	}
	out := make([]zoneResp, len(zones))
	for i, z := range zones {
		added := false
		for _, e := range existing {
			if (e.ExternalID != "" && e.ExternalID == z.ID) || strings.EqualFold(e.Name, z.Name) {
				added = true
				break
			}
		}
		out[i] = zoneResp{ID: z.ID, Name: z.Name, Added: added}
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "message": "Token is valid", "zones": out})
}

// POST /api/v1/providers/test
func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string          `json:"type"`
		Config json.RawMessage `json:"config"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Type == "" {
		writeError(w, http.StatusBadRequest, "type is required")
		return
	}

	prov, err := provider.Get(req.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown provider type: "+req.Type)
		return
	}
	prov = s.dnsProvider(prov)

	if err := prov.ValidateConfig(context.Background(), req.Config); err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid":   false,
			"message": err.Error(),
		})
		return
	}

	// On success, also return available zones so the frontend can offer selection
	zones, err := prov.ListZones(context.Background(), req.Config)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid":   true,
			"message": "Token is valid, but failed to list zones: " + err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"valid":   true,
		"message": "Token is valid",
		"zones":   zones,
	})
}

// GET /api/v1/providers/{id}/zones
func (s *Server) handleListProviderZones(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	zones, err := s.db.ListZonesByProvider(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	if zones == nil {
		zones = []models.Zone{}
	}

	writeJSON(w, http.StatusOK, zones)
}
