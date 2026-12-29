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

// providerTypeResponse is one installable provider type: its metadata
// (capabilities, form fields, required permissions) and its JSON schema.
type providerTypeResponse struct {
	provider.ProviderInfo
	ConfigSchema json.RawMessage `json:"config_schema"`
}

// GET /api/v1/providers/types — the provider types this orchestrator can use,
// so the dashboard builds its forms from data instead of per-provider code.
func (s *Server) handleListProviderTypes(w http.ResponseWriter, r *http.Request) {
	infos := provider.List()
	out := make([]providerTypeResponse, 0, len(infos))
	for _, info := range infos {
		p, err := provider.Get(info.ID)
		if err != nil {
			continue
		}
		if info.ConfigFields == nil {
			info.ConfigFields = []provider.ConfigField{}
		}
		if info.Permissions == nil {
			info.Permissions = []string{}
		}
		if info.RecordTypes == nil {
			info.RecordTypes = []string{}
		}
		schema := p.ConfigSchema()
		if !json.Valid(schema) {
			schema = json.RawMessage(`{}`)
		}
		out = append(out, providerTypeResponse{ProviderInfo: info, ConfigSchema: schema})
	}
	writeJSON(w, http.StatusOK, out)
}

// checkProviderConfig runs the checks every provider config goes through
// before it is stored or tested: required fields first (a clear "X is
// required" instead of an API error), then the provider's own validation.
func (s *Server) checkProviderConfig(ctx context.Context, prov provider.Provider, cfg json.RawMessage) error {
	if err := provider.CheckRequiredConfig(prov.Info(), cfg); err != nil {
		return err
	}
	return s.dnsProvider(prov).ValidateConfig(ctx, cfg)
}

// configChanges names what an edit changed, for the activity log: "token
// replaced" when a secret field changed, "settings changed" for any other
// declared field.
func configChanges(info provider.ProviderInfo, stored, next json.RawMessage) []string {
	var a, b map[string]any
	_ = json.Unmarshal(stored, &a)
	_ = json.Unmarshal(next, &b)
	secret, other := false, false
	for _, f := range info.ConfigFields {
		if fmt.Sprint(a[f.Key]) == fmt.Sprint(b[f.Key]) {
			continue
		}
		if f.Secret {
			secret = true
		} else {
			other = true
		}
	}
	var out []string
	if secret {
		out = append(out, "token replaced")
	}
	if other {
		out = append(out, "settings changed")
	}
	return out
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
		// ListsZones false means zones are entered by hand; ApexCNAME false
		// means the zones' apex cannot carry a domain.
		ListsZones bool `json:"lists_zones"`
		ApexCNAME  bool `json:"apex_cname"`
	}
	resp := make([]providerResponse, len(providers))
	for i, p := range providers {
		var info provider.ProviderInfo
		if prov, err := provider.Get(p.Type); err == nil {
			info = prov.Info()
		}
		resp[i] = providerResponse{
			ID:        p.ID,
			Type:      p.Type,
			Name:      p.Name,
			IsDefault: p.IsDefault,
			CreatedAt: p.CreatedAt,

			SupportsProxied: info.SupportsProxied,
			ListsZones:      info.ListsZones,
			ApexCNAME:       info.ApexCNAME,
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
	if err := s.checkProviderConfig(r.Context(), prov, req.Config); err != nil {
		writeConfigError(w, err)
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
	// Only the declared non-secret fields go back, so an edit form can start
	// from them; secrets and the zone ID never leave the server.
	public := map[string]any{}
	if prov, err := provider.Get(p.Type); err == nil {
		public = provider.PublicConfig(prov.Info(), json.RawMessage(p.Config))
	}
	p.Config = ""
	writeJSON(w, http.StatusOK, struct {
		*models.Provider
		PublicConfig map[string]any `json:"public_config"`
	}{p, public})
}

// writeConfigError answers a rejected provider config with 400, naming the
// missing field when there is one.
func writeConfigError(w http.ResponseWriter, err error) {
	body := map[string]string{"error": "config validation failed: " + err.Error(), "field": "config"}
	var mf *provider.MissingFieldError
	if errors.As(err, &mf) {
		body["config_field"] = mf.Field
	}
	writeJSON(w, http.StatusBadRequest, body)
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
		prov, err := provider.Get(existing.Type)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown provider type")
			return
		}
		// Secret fields left empty keep their stored value, so changing the
		// server address does not mean typing the key again.
		cfg, err := provider.KeepSecrets(prov.Info(), json.RawMessage(existing.Config), *req.Config)
		if err != nil {
			writeConfigError(w, err)
			return
		}
		if err := s.checkProviderConfig(r.Context(), prov, cfg); err != nil {
			writeConfigError(w, err)
			return
		}
		changes = append(changes, configChanges(prov.Info(), json.RawMessage(existing.Config), cfg)...)
		existing.Config = string(cfg)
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
	prov, err := provider.Get(p.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown provider type: "+p.Type)
		return
	}
	cfg := json.RawMessage(p.Config)
	if len(req.Config) > 0 && string(req.Config) != "null" {
		if cfg, err = provider.KeepSecrets(prov.Info(), cfg, req.Config); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"valid": false, "message": err.Error()})
			return
		}
	}
	if err := s.checkProviderConfig(r.Context(), prov, cfg); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "message": err.Error()})
		return
	}
	if !prov.Info().ListsZones {
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "message": "Credentials are valid", "lists_zones": false})
		return
	}
	zones, err := s.dnsProvider(prov).ListZones(r.Context(), cfg)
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
	if err := s.checkProviderConfig(r.Context(), prov, req.Config); err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"valid":   false,
			"message": err.Error(),
		})
		return
	}
	// A provider that cannot list zones has its zones typed in next.
	if !prov.Info().ListsZones {
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "message": "Credentials are valid", "lists_zones": false})
		return
	}

	// On success, also return available zones so the frontend can offer selection
	zones, err := s.dnsProvider(prov).ListZones(r.Context(), req.Config)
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
