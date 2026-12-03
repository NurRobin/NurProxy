package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
)

// maxAPIKeyName caps a key's name; it is a label, not a description.
const maxAPIKeyName = 64

// newAPIKey generates a key and its display hint ("np_a…wxyz").
func newAPIKey() (key, hint string, err error) {
	key, err = auth.GenerateAPIKey()
	if err != nil {
		return "", "", err
	}
	if len(key) > 8 {
		hint = key[:4] + "…" + key[len(key)-4:]
	}
	return key, hint, nil
}

// GET /api/v1/api-keys — every active key with its preview and last use; the
// secret itself is never returned after creation.
func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.db.ListAPIKeys()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list API keys")
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// POST /api/v1/api-keys {name, replace} — creates a named key and returns it
// once. A name in use is refused with 409 unless replace is set: then the
// key of that name gets a new secret in one step (rotation), so a client
// that authenticates with the old secret can rotate its own key.
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Replace bool   `json:"replace"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if utf8.RuneCountInString(name) > maxAPIKeyName {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("name must be at most %d characters", maxAPIKeyName))
		return
	}
	key, hint, err := newAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate API key")
		return
	}
	var created *db.APIKey
	if req.Replace {
		if created, err = s.db.ReplaceAPIKey(name, auth.HashToken(key), hint); err == nil {
			// The new secret starts unused; forget the throttle so its first use shows.
			s.apiKeyTouched.Delete(created.ID)
		}
	} else {
		created, err = s.db.CreateAPIKey(name, auth.HashToken(key), hint)
	}
	if errors.Is(err, db.ErrAPIKeyNameTaken) {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "an API key with this name already exists",
			"code":  "name_taken",
		})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save API key")
		return
	}
	s.audit(r, "system", "admin", "generate_api_key", "name: "+name)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         created.ID,
		"name":       created.Name,
		"hint":       created.Hint,
		"created_at": created.CreatedAt,
		"api_key":    key,
	})
}

// DELETE /api/v1/api-keys/{id} — revokes one key; the others keep working.
func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(pathParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid key id")
		return
	}
	deleted, err := s.db.DeleteAPIKey(id)
	if errors.Is(err, db.ErrAPIKeyNotFound) {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke API key")
		return
	}
	s.events.CloseKey(apiKeyCredential(id))
	s.audit(r, "system", "admin", "revoke_api_key", "name: "+deleted.Name)
	writeJSON(w, http.StatusOK, map[string]string{"message": "API key revoked"})
}

// deprecatedAPIKeyEndpoint marks an answer of the single-key endpoints
// (/api/v1/api-key) as deprecated in favor of /api/v1/api-keys, and logs the
// first such call so an operator learns that a script still uses them.
func (s *Server) deprecatedAPIKeyEndpoint(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Link", `</api/v1/api-keys>; rel="successor-version"`)
	s.legacyAPIKeyLogged.Do(func() {
		log.Printf("deprecated: %s /api/v1/api-key was called; it will be removed in a later release, use /api/v1/api-keys (nurproxy apikey of this version does)", r.Method)
	})
}

// GET /api/v1/api-key — the single-key view older clients use: whether the
// "default" key exists, with its preview. Deprecated: GET /api/v1/api-keys.
func (s *Server) handleGetAPIKey(w http.ResponseWriter, r *http.Request) {
	s.deprecatedAPIKeyEndpoint(w, r)
	k, err := s.db.GetAPIKeyByName(db.DefaultAPIKeyName)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"exists": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exists": true, "masked": k.Hint})
}

// POST /api/v1/api-key — creates or rotates the "default" key and returns it
// once. Other named keys are untouched. Deprecated: POST /api/v1/api-keys
// with {"name":"default","replace":true}.
func (s *Server) handleGenerateAPIKey(w http.ResponseWriter, r *http.Request) {
	s.deprecatedAPIKeyEndpoint(w, r)
	key, hint, err := newAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate API key")
		return
	}
	rotated, err := s.db.ReplaceAPIKey(db.DefaultAPIKeyName, auth.HashToken(key), hint)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save API key")
		return
	}
	// The new secret starts unused; forget the throttle so its first use shows.
	s.apiKeyTouched.Delete(rotated.ID)
	s.audit(r, "system", "admin", "generate_api_key", "name: "+db.DefaultAPIKeyName)
	writeJSON(w, http.StatusCreated, map[string]string{"api_key": key})
}

// DELETE /api/v1/api-key — revokes the "default" key. Deprecated: DELETE
// /api/v1/api-keys/{id}.
func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	s.deprecatedAPIKeyEndpoint(w, r)
	k, err := s.db.GetAPIKeyByName(db.DefaultAPIKeyName)
	if err == nil {
		if _, err := s.db.DeleteAPIKey(k.ID); err != nil && !errors.Is(err, db.ErrAPIKeyNotFound) {
			writeError(w, http.StatusInternalServerError, "failed to revoke API key")
			return
		}
		s.audit(r, "system", "admin", "revoke_api_key", "name: "+db.DefaultAPIKeyName)
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "API key revoked"})
}
