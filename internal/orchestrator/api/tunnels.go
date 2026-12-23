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
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// tunnelProvider wraps a tunnel type in the dry provider when the tunnel
// sandbox is on, so tunnel accesses work with dummy credentials.
func (s *Server) tunnelProvider(p tunnel.Provider) tunnel.Provider {
	if s.tunnelDryRun {
		return tunneldry.Wrap(p, nil)
	}
	return p
}

// tunnelTypeResponse is one tunnel type with its form description and schema.
type tunnelTypeResponse struct {
	tunnel.Info
	ConfigSchema json.RawMessage `json:"config_schema"`
}

// GET /api/v1/tunnel-providers/types
func (s *Server) handleListTunnelTypes(w http.ResponseWriter, r *http.Request) {
	infos := tunnel.List()
	out := make([]tunnelTypeResponse, 0, len(infos))
	for _, info := range infos {
		p, err := tunnel.Get(info.ID)
		if err != nil {
			continue
		}
		if info.ConfigFields == nil {
			info.ConfigFields = []provider.ConfigField{}
		}
		if info.Permissions == nil {
			info.Permissions = []string{}
		}
		if info.ZoneProviders == nil {
			info.ZoneProviders = []string{}
		}
		schema := p.ConfigSchema()
		if !json.Valid(schema) {
			schema = json.RawMessage(`{}`)
		}
		out = append(out, tunnelTypeResponse{Info: info, ConfigSchema: schema})
	}
	writeJSON(w, http.StatusOK, out)
}

// checkTunnelConfig runs the required-field check, then the type's own
// validation (credentials and permissions).
func (s *Server) checkTunnelConfig(ctx context.Context, p tunnel.Provider, cfg json.RawMessage) error {
	if err := provider.CheckRequiredConfig(p.Info().FormInfo(), cfg); err != nil {
		return err
	}
	return s.tunnelProvider(p).ValidateConfig(ctx, cfg)
}

// tunnelConfigFailure is the body of a rejected tunnel config: the message,
// and the missing field or permission when there is one.
func tunnelConfigFailure(err error) map[string]any {
	body := map[string]any{"message": err.Error()}
	var mf *provider.MissingFieldError
	if errors.As(err, &mf) {
		body["config_field"] = mf.Field
	}
	var pe *tunnel.PermissionError
	if errors.As(err, &pe) {
		body["code"] = "tunnel_permission"
		body["permission"] = pe.Need
	}
	return body
}

func writeTunnelConfigError(w http.ResponseWriter, err error) {
	body := tunnelConfigFailure(err)
	body["error"] = "config validation failed: " + err.Error()
	body["field"] = "config"
	delete(body, "message")
	writeJSON(w, http.StatusBadRequest, body)
}

func writeTunnelTestResult(w http.ResponseWriter, err error) {
	if err != nil {
		body := tunnelConfigFailure(err)
		body["valid"] = false
		writeJSON(w, http.StatusOK, body)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "message": "Credentials are valid"})
}

// tunnelProviderResponse is a tunnel access as the API shows it: never the
// config, never a token.
type tunnelProviderResponse struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	TypeName  string    `json:"type_name"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	// Tunnels counts the agent tunnels this access carries; while it is not
	// zero the access cannot be deleted.
	Tunnels int `json:"tunnels"`
}

func newTunnelProviderResponse(p models.TunnelProvider, tunnels int) tunnelProviderResponse {
	typeName := p.Type
	if t, err := tunnel.Get(p.Type); err == nil {
		typeName = t.Info().Name
	}
	return tunnelProviderResponse{ID: p.ID, Type: p.Type, TypeName: typeName, Name: p.Name, CreatedAt: p.CreatedAt, Tunnels: tunnels}
}

// GET /api/v1/tunnel-providers
func (s *Server) handleListTunnelProviders(w http.ResponseWriter, r *http.Request) {
	list, err := s.db.ListTunnelProviders()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list tunnel providers")
		return
	}
	counts, err := s.db.CountAgentTunnelsByProvider()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count tunnels")
		return
	}
	out := make([]tunnelProviderResponse, len(list))
	for i, p := range list {
		out[i] = newTunnelProviderResponse(p, counts[p.ID])
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/tunnel-providers
func (s *Server) handleCreateTunnelProvider(w http.ResponseWriter, r *http.Request) {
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
	tp, err := tunnel.Get(req.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown tunnel type: "+req.Type)
		return
	}
	if err := s.checkTunnelConfig(r.Context(), tp, req.Config); err != nil {
		writeTunnelConfigError(w, err)
		return
	}
	p := &models.TunnelProvider{ID: uuid.New().String(), Type: req.Type, Name: req.Name, Config: string(req.Config)}
	if err := s.db.CreateTunnelProvider(p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create tunnel provider")
		return
	}
	s.audit(r, "tunnel_provider", p.ID, "create", p.Name)
	writeJSON(w, http.StatusCreated, newTunnelProviderResponse(*p, 0))
}

// GET /api/v1/tunnel-providers/{id} — with the declared non-secret config
// fields, for an edit form to start from.
func (s *Server) handleGetTunnelProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.db.GetTunnelProvider(pathParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "tunnel provider not found")
		return
	}
	public := map[string]any{}
	if tp, err := tunnel.Get(p.Type); err == nil {
		public = provider.PublicConfig(tp.Info().FormInfo(), json.RawMessage(p.Config))
	}
	counts, err := s.db.CountAgentTunnelsByProvider()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count tunnels")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		tunnelProviderResponse
		PublicConfig map[string]any `json:"public_config"`
	}{newTunnelProviderResponse(*p, counts[p.ID]), public})
}

// PUT /api/v1/tunnel-providers/{id} — secret fields left empty keep their
// stored value.
func (s *Server) handleUpdateTunnelProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	existing, err := s.db.GetTunnelProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "tunnel provider not found")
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
	var changes []string
	var accountField string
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
		tp, err := tunnel.Get(existing.Type)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown tunnel type")
			return
		}
		form := tp.Info().FormInfo()
		cfg, err := provider.KeepSecrets(form, json.RawMessage(existing.Config), *req.Config)
		if err != nil {
			writeTunnelConfigError(w, err)
			return
		}
		accountField = changedAccountField(tp.Info(), json.RawMessage(existing.Config), cfg)
		if accountField != "" {
			// Refused early, before the remote credential check; the
			// conditional update below closes the window after it.
			counts, err := s.db.CountAgentTunnelsByProvider()
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to count tunnels")
				return
			}
			if counts[id] > 0 {
				writeAccountInUse(w, accountField)
				return
			}
		}
		if err := s.checkTunnelConfig(r.Context(), tp, cfg); err != nil {
			writeTunnelConfigError(w, err)
			return
		}
		changes = append(changes, configChanges(form, json.RawMessage(existing.Config), cfg)...)
		existing.Config = string(cfg)
	}
	update := s.db.UpdateTunnelProvider
	if accountField != "" {
		update = s.db.UpdateTunnelProviderUnused
	}
	if err := update(existing); err != nil {
		if errors.Is(err, db.ErrTunnelProviderInUse) {
			writeAccountInUse(w, accountField)
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update tunnel provider")
		return
	}
	if len(changes) > 0 {
		s.audit(r, "tunnel_provider", id, "update", strings.Join(changes, ", "))
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "tunnel provider updated"})
}

// writeAccountInUse answers a refused account change of a tunnel access
// that carries agent tunnels.
func writeAccountInUse(w http.ResponseWriter, field string) {
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": "the account of a tunnel access that carries agent tunnels cannot change: those tunnels live in the old account. Switch the agents off tunnel mode first, or add a second tunnel access for the other account",
		"code":  "tunnel_provider_account_in_use",
		"field": field,
	})
}

// changedAccountField returns the first of info's account fields whose value
// differs between the stored and the next config, "" when none does.
// Surrounding blanks and letter case do not count as a change (account IDs
// are hex, compared case-insensitively by the provider too). A field the next
// config leaves out or empty is not a change either: the config check that
// follows refuses it as missing.
func changedAccountField(info tunnel.Info, stored, next json.RawMessage) string {
	var a, b map[string]any
	_ = json.Unmarshal(stored, &a)
	_ = json.Unmarshal(next, &b)
	for _, key := range info.AccountFields {
		nv, ok := b[key]
		if !ok || nv == nil {
			continue
		}
		nextVal := strings.TrimSpace(fmt.Sprint(nv))
		if nextVal == "" {
			continue
		}
		storedVal := ""
		if sv, ok := a[key]; ok && sv != nil {
			storedVal = strings.TrimSpace(fmt.Sprint(sv))
		}
		if !strings.EqualFold(storedVal, nextVal) {
			return key
		}
	}
	return ""
}

// DELETE /api/v1/tunnel-providers/{id} — refused with 409 while agent
// tunnels use the access: their tunnels have to be deleted at the provider
// first, or their connector tokens keep working.
func (s *Server) handleDeleteTunnelProvider(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	p, err := s.db.GetTunnelProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "tunnel provider not found")
		return
	}
	if err := s.db.DeleteTunnelProvider(id); err != nil {
		switch {
		case errors.Is(err, db.ErrTunnelProviderInUse):
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "tunnel provider still carries agent tunnels. Switch those agents off tunnel mode first",
				"code":  "tunnel_provider_in_use",
			})
		case errors.Is(err, db.ErrTunnelProviderNotFound):
			writeError(w, http.StatusNotFound, "tunnel provider not found")
		default:
			writeError(w, http.StatusInternalServerError, "failed to delete tunnel provider")
		}
		return
	}
	s.audit(r, "tunnel_provider", id, "delete", p.Name)
	writeJSON(w, http.StatusOK, map[string]string{"message": "tunnel provider deleted"})
}

// POST /api/v1/tunnel-providers/test — checks a config that is not stored.
func (s *Server) handleTestTunnelProvider(w http.ResponseWriter, r *http.Request) {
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
	tp, err := tunnel.Get(req.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown tunnel type: "+req.Type)
		return
	}
	writeTunnelTestResult(w, s.checkTunnelConfig(r.Context(), tp, req.Config))
}

// POST /api/v1/tunnel-providers/{id}/test — checks the stored config, or a
// changed one (secrets left empty keep the stored value) without saving it.
func (s *Server) handleTestExistingTunnelProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.db.GetTunnelProvider(pathParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "tunnel provider not found")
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
	tp, err := tunnel.Get(p.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown tunnel type: "+p.Type)
		return
	}
	cfg := json.RawMessage(p.Config)
	if len(req.Config) > 0 && string(req.Config) != "null" {
		if cfg, err = provider.KeepSecrets(tp.Info().FormInfo(), cfg, req.Config); err != nil {
			writeTunnelTestResult(w, err)
			return
		}
	}
	writeTunnelTestResult(w, s.checkTunnelConfig(r.Context(), tp, cfg))
}
