package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/dnsname"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// GET /api/v1/zones
func (s *Server) handleListAllZones(w http.ResponseWriter, r *http.Request) {
	zones, err := s.db.ListZones()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	if zones == nil {
		zones = []models.Zone{}
	}
	writeJSON(w, http.StatusOK, zones)
}

// POST /api/v1/zones
func (s *Server) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProviderID string `json:"provider_id"`
		ExternalID string `json:"external_id"`
		Name       string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ProviderID == "" || req.Name == "" {
		writeError(w, http.StatusBadRequest, "provider_id and name are required")
		return
	}

	// Validate provider exists
	prov, err := s.db.GetProvider(req.ProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "provider not found")
		return
	}
	if req.ExternalID, req.Name, err = manualZone(prov.Type, req.ExternalID, req.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := s.db.ListZones()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	if z := findExistingZone(existing, req.ProviderID, req.ExternalID, req.Name); z != nil {
		s.writeExistingZone(w, z, req.ProviderID)
		return
	}

	if err := s.checkManualZone(r.Context(), prov, req.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.zoneCreateMu.Lock()
	defer s.zoneCreateMu.Unlock()
	// The write test can take seconds; look again so a concurrent create of
	// the same zone is answered with its row instead of a second one.
	if existing, err = s.db.ListZones(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	if z := findExistingZone(existing, req.ProviderID, req.ExternalID, req.Name); z != nil {
		s.writeExistingZone(w, z, req.ProviderID)
		return
	}

	z := &models.Zone{
		ID:         uuid.New().String(),
		ProviderID: req.ProviderID,
		ExternalID: req.ExternalID,
		Name:       req.Name,
	}

	if err := s.db.CreateZone(z); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create zone")
		return
	}

	s.audit(r, "zone", z.ID, "create", z.Name)

	writeJSON(w, http.StatusCreated, map[string]string{
		"id":   z.ID,
		"name": z.Name,
	})
}

// POST /api/v1/zones/batch
func (s *Server) handleCreateZonesBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProviderID string `json:"provider_id"`
		Zones      []struct {
			ExternalID string `json:"external_id"`
			Name       string `json:"name"`
		} `json:"zones"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ProviderID == "" || len(req.Zones) == 0 {
		writeError(w, http.StatusBadRequest, "provider_id and zones are required")
		return
	}

	// Validate provider exists
	prov, err := s.db.GetProvider(req.ProviderID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "provider not found")
		return
	}
	for i := range req.Zones {
		if req.Zones[i].ExternalID, req.Zones[i].Name, err = manualZone(prov.Type, req.Zones[i].ExternalID, req.Zones[i].Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	existing, err := s.db.ListZones()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	// Every new zone passes its write test before any is stored, so a
	// refused one does not leave the others half added.
	for _, zr := range req.Zones {
		if findExistingZone(existing, req.ProviderID, zr.ExternalID, zr.Name) != nil {
			continue
		}
		if err := s.checkManualZone(r.Context(), prov, zr.Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// ProviderID/ProviderName are set only when an existing zone belongs to
	// another provider than the one asked for: the zone was NOT added to the
	// requested provider, and its DNS calls keep using the other one's token.
	type zoneResp struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Existing     bool   `json:"existing,omitempty"`
		ProviderID   string `json:"provider_id,omitempty"`
		ProviderName string `json:"provider_name,omitempty"`
	}
	resp := []zoneResp{}

	s.zoneCreateMu.Lock()
	defer s.zoneCreateMu.Unlock()
	// Listed again under the lock: the write tests above can take seconds,
	// and a concurrent request may have stored one of these zones meanwhile.
	if existing, err = s.db.ListZones(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list zones")
		return
	}
	for _, zr := range req.Zones {
		// Connecting the same account twice (a reload in the setup wizard, a
		// retried request) must not create the zone a second time: every
		// dropdown would list it twice and domains could land on either copy.
		if z := findExistingZone(existing, req.ProviderID, zr.ExternalID, zr.Name); z != nil {
			zr := zoneResp{ID: z.ID, Name: z.Name, Existing: true}
			if owner := s.zoneOwnedElsewhere(z, req.ProviderID); owner != nil {
				zr.ProviderID, zr.ProviderName = owner.ID, owner.Name
			}
			resp = append(resp, zr)
			continue
		}
		z := &models.Zone{
			ID:         uuid.New().String(),
			ProviderID: req.ProviderID,
			ExternalID: zr.ExternalID,
			Name:       zr.Name,
		}
		if err := s.db.CreateZone(z); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create zone: "+zr.Name)
			return
		}
		s.audit(r, "zone", z.ID, "create", z.Name)
		existing = append(existing, *z)
		resp = append(resp, zoneResp{ID: z.ID, Name: z.Name})
	}

	writeJSON(w, http.StatusCreated, resp)
}

// manualZone prepares a zone of a provider that cannot list its zones: the
// operator typed the name, so it is checked and normalised, and it doubles as
// the external ID the provider calls are scoped with. Zones of providers that
// list their zones pass through unchanged.
func manualZone(providerType, externalID, name string) (string, string, error) {
	prov, err := provider.Get(providerType)
	if err != nil || prov.Info().ListsZones {
		return externalID, name, nil
	}
	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if strings.HasPrefix(zone, "*") || !strings.Contains(zone, ".") {
		return "", "", fmt.Errorf("invalid zone name %q: enter the zone itself, e.g. example.com", name)
	}
	if err := dnsname.ValidateSubdomain(zone); err != nil {
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return "", "", fmt.Errorf("invalid zone name %q: %w", name, err)
	}
	return zone, zone, nil
}

// refusedHint follows a write test the server answered with REFUSED. The
// provider's error already names the key causes; what it cannot know is that
// PowerDNS serves a zone created moments ago only after its zone cache is
// refreshed, and answers REFUSED until then.
const refusedHint = "If the zone was just created on PowerDNS, it is only served after the zone cache refresh " +
	"(zone-cache-refresh-interval, 300 seconds by default); wait and try again."

// checkManualZone proves that NurProxy may write to a zone the operator typed
// in: for a provider that cannot list its zones, the name alone says nothing
// about whether the zone exists on the server or the key may change it. The
// provider's own validation runs with the zone set, which writes and removes
// a test record (RFC 2136: _nurproxy-check). It goes through
// checkProviderConfig, so DNS dry-run keeps it offline. Zones of providers
// that list their zones are not checked here.
func (s *Server) checkManualZone(ctx context.Context, prov *models.Provider, zone string) error {
	p, err := provider.Get(prov.Type)
	if err != nil || p.Info().ListsZones {
		return nil
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(prov.Config), &cfg); err != nil || cfg == nil {
		cfg = map[string]any{}
	}
	cfg["zone_id"] = zone
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("zone %s: %w", zone, err)
	}
	if err := s.checkProviderConfig(ctx, p, raw); err != nil {
		msg := fmt.Sprintf("zone %s: the test write failed: %v", zone, err)
		if strings.Contains(err.Error(), "REFUSED") {
			msg += ". " + refusedHint
		}
		return errors.New(msg)
	}
	return nil
}

// writeExistingZone answers a create request for a zone that is already
// stored, naming its provider when that is not the one asked for.
func (s *Server) writeExistingZone(w http.ResponseWriter, z *models.Zone, requestedProviderID string) {
	resp := map[string]any{"id": z.ID, "name": z.Name, "existing": true}
	if owner := s.zoneOwnedElsewhere(z, requestedProviderID); owner != nil {
		resp["provider_id"] = owner.ID
		resp["provider_name"] = owner.Name
	}
	writeJSON(w, http.StatusOK, resp)
}

// findExistingZone returns the zone a create request would duplicate: one with
// the same provider-side ID (a provider's zone IDs are unique, so the same ID
// under a second provider row is the same zone connected twice), or, when the
// request carries no external ID, one with the same name under the same
// provider. It returns nil when the zone is new.
func findExistingZone(zones []models.Zone, providerID, externalID, name string) *models.Zone {
	for i := range zones {
		z := &zones[i]
		if externalID != "" {
			if z.ExternalID == externalID {
				return z
			}
			continue
		}
		if z.ProviderID == providerID && strings.EqualFold(z.Name, name) {
			return z
		}
	}
	return nil
}

// zoneOwnedElsewhere returns the provider an existing zone belongs to when
// that is not the provider a create request named, and nil when it is the
// same one. The answer then names the owner, so a client does not take
// "existing" for "now managed by the provider I just connected".
func (s *Server) zoneOwnedElsewhere(z *models.Zone, requestedProviderID string) *models.Provider {
	if z.ProviderID == requestedProviderID {
		return nil
	}
	if p, err := s.db.GetProvider(z.ProviderID); err == nil && p != nil {
		return p
	}
	return &models.Provider{ID: z.ProviderID}
}

// DELETE /api/v1/zones/{id}
func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")

	// Refuse while domains still reference this zone; they must be torn down
	// through the reconciler first (see guardChildDomains).
	if cascadeRequested(r) {
		s.cascadeDeleteParent(w, r, "zone", id, db.DomainFilter{ZoneID: id})
		return
	}
	if s.guardChildDomains(w, "zone", db.DomainFilter{ZoneID: id}) {
		return
	}

	// The name goes into the audit entry: once the zone is gone it is the
	// only place the activity log can read it from.
	zoneName := ""
	if z, err := s.db.GetZone(id); err == nil {
		zoneName = z.Name
	}
	if err := s.db.DeleteZone(id); err != nil {
		writeParentDeleteError(w, "zone", err)
		return
	}

	s.audit(r, "zone", id, "delete", zoneName)

	writeJSON(w, http.StatusOK, map[string]string{"message": "zone deleted"})
}
