package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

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
		zoneRequest
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ProviderID == "" || req.Name == "" {
		writeError(w, http.StatusBadRequest, "provider_id and name are required")
		return
	}

	zones, ferr := s.createZones(r, req.ProviderID, []zoneRequest{req.zoneRequest})
	if ferr != nil {
		writeError(w, ferr.code, ferr.msg)
		return
	}
	if zones[0].Existing {
		writeJSON(w, http.StatusOK, zones[0])
		return
	}
	writeJSON(w, http.StatusCreated, zones[0])
}

// POST /api/v1/zones/batch
func (s *Server) handleCreateZonesBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProviderID string        `json:"provider_id"`
		Zones      []zoneRequest `json:"zones"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ProviderID == "" || len(req.Zones) == 0 {
		writeError(w, http.StatusBadRequest, "provider_id and zones are required")
		return
	}

	zones, ferr := s.createZones(r, req.ProviderID, req.Zones)
	if ferr != nil {
		writeError(w, ferr.code, ferr.msg)
		return
	}
	writeJSON(w, http.StatusCreated, zones)
}

// zoneRequest is a zone to add to a provider. ExternalID, the provider's ID
// of the zone, may be left out (resolveZoneID).
type zoneRequest struct {
	ExternalID string `json:"external_id"`
	Name       string `json:"name"`
}

// zoneResult is the answer for one zone of a create request.
// ProviderID/ProviderName are set only when an existing zone belongs to
// another provider than the one asked for: the zone was NOT added to the
// requested provider, and its DNS calls keep using the other one's token.
type zoneResult struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Existing     bool   `json:"existing,omitempty"`
	ProviderID   string `json:"provider_id,omitempty"`
	ProviderName string `json:"provider_name,omitempty"`
}

type zoneError struct {
	code int
	msg  string
}

// createZones adds zones to a provider and answers one result per request, in
// order. A zone that is already there is reported as existing. Nothing is
// stored when one of the zones is refused.
func (s *Server) createZones(r *http.Request, providerID string, reqs []zoneRequest) ([]zoneResult, *zoneError) {
	refuse := func(err error) *zoneError { return &zoneError{http.StatusBadRequest, err.Error()} }
	failed := func(msg string) *zoneError { return &zoneError{http.StatusInternalServerError, msg} }

	prov, err := s.db.GetProvider(providerID)
	if err != nil {
		return nil, &zoneError{http.StatusBadRequest, "provider not found"}
	}
	for i := range reqs {
		if reqs[i].ExternalID, reqs[i].Name, err = manualZone(prov.Type, reqs[i].ExternalID, reqs[i].Name); err != nil {
			return nil, refuse(err)
		}
	}
	existing, err := s.db.ListZones()
	if err != nil {
		return nil, failed("failed to list zones")
	}
	// Every new zone passes its checks before any is stored, so a refused one
	// does not leave the others half added.
	listed := sync.OnceValues(func() ([]provider.Zone, error) { return s.listProviderZones(r.Context(), prov) })
	for i := range reqs {
		z, err := s.findExistingZone(existing, prov, reqs[i])
		if err != nil {
			return nil, failed("failed to compare zones")
		}
		if z != nil && z.ExternalID != "" {
			continue
		}
		if err := s.resolveZoneID(prov, &reqs[i], listed); err != nil {
			return nil, refuse(err)
		}
		if z != nil {
			continue
		}
		if err := s.checkManualZone(r.Context(), prov, reqs[i].Name); err != nil {
			return nil, refuse(err)
		}
	}

	s.zoneCreateMu.Lock()
	defer s.zoneCreateMu.Unlock()
	// Listed again under the lock: the checks above can take seconds, and a
	// concurrent request may have stored one of these zones meanwhile.
	if existing, err = s.db.ListZones(); err != nil {
		return nil, failed("failed to list zones")
	}
	out := make([]zoneResult, 0, len(reqs))
	for _, req := range reqs {
		// Connecting the same account twice (a reload in the setup wizard, a
		// retried request) must not create the zone a second time: every
		// dropdown would list it twice and domains could land on either copy.
		z, err := s.findExistingZone(existing, prov, req)
		if err != nil {
			return nil, failed("failed to compare zones")
		}
		if z != nil {
			// A zone added without its ID before IDs were looked up: no DNS
			// call for it could work, adding it again repairs it.
			if z.ExternalID == "" && req.ExternalID != "" {
				if err := s.db.SetZoneExternalID(z.ID, req.ExternalID); err != nil {
					return nil, failed("failed to store the zone's ID")
				}
				z.ExternalID = req.ExternalID
				s.audit(r, "zone", z.ID, "update", z.Name+": provider zone ID added")
			}
			res := zoneResult{ID: z.ID, Name: z.Name, Existing: true}
			if owner := s.zoneOwnedElsewhere(z, providerID); owner != nil {
				res.ProviderID, res.ProviderName = owner.ID, owner.Name
			}
			out = append(out, res)
			continue
		}
		created := models.Zone{ID: uuid.New().String(), ProviderID: providerID, ExternalID: req.ExternalID, Name: req.Name}
		if err := s.db.CreateZone(&created); err != nil {
			return nil, failed("failed to create zone: " + req.Name)
		}
		s.audit(r, "zone", created.ID, "create", created.Name)
		existing = append(existing, created)
		out = append(out, zoneResult{ID: created.ID, Name: created.Name})
	}
	return out, nil
}

// listProviderZones lists the zones the stored provider's credentials reach.
func (s *Server) listProviderZones(ctx context.Context, prov *models.Provider) ([]provider.Zone, error) {
	p, err := provider.Get(prov.Type)
	if err != nil {
		return nil, err
	}
	return s.dnsProvider(p).ListZones(ctx, json.RawMessage(prov.Config))
}

// resolveZoneID fills in the provider's ID of a zone that was named without
// one. Every DNS call needs it, so a zone whose ID cannot be found is refused.
// DNS dry-run has no zones to look in and needs no ID.
func (s *Server) resolveZoneID(prov *models.Provider, req *zoneRequest, listed func() ([]provider.Zone, error)) error {
	if req.ExternalID != "" || s.dnsDryRun {
		return nil
	}
	p, err := provider.Get(prov.Type)
	if err != nil || !p.Info().ListsZones {
		return nil
	}
	zones, err := listed()
	if err != nil {
		return fmt.Errorf("zone %s: its ID at %s could not be looked up: %w. Try again or pass external_id", req.Name, prov.Name, err)
	}
	canonical := func(name string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")) }
	var match *provider.Zone
	for i := range zones {
		if canonical(zones[i].Name) != canonical(req.Name) {
			continue
		}
		if match != nil && match.ID != zones[i].ID {
			return fmt.Errorf("zone %s: %s has more than one zone of that name (IDs %s and %s); pass external_id to pick one", req.Name, prov.Name, match.ID, zones[i].ID)
		}
		match = &zones[i]
	}
	if match == nil {
		return fmt.Errorf("zone %s: %s does not list a zone of that name; check the name and what its credentials may access", req.Name, prov.Name)
	}
	req.ExternalID, req.Name = match.ID, match.Name
	return nil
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

// findExistingZone returns the zone a create request would duplicate, nil when
// the zone is new. Under the same provider that is the zone with the same
// provider-side ID, or the same name when either side has no ID. Under another
// provider it is the zone with the same ID, and only when both providers mean
// the same zone by it (db.SameZoneSource): most providers use the zone name as
// the ID, so a zone that moves to another provider has the same one there.
func (s *Server) findExistingZone(zones []models.Zone, prov *models.Provider, req zoneRequest) (*models.Zone, error) {
	for i := range zones {
		z := &zones[i]
		if z.ProviderID != prov.ID {
			continue
		}
		if req.ExternalID != "" && z.ExternalID != "" {
			if z.ExternalID == req.ExternalID {
				return z, nil
			}
		} else if strings.EqualFold(z.Name, req.Name) {
			return z, nil
		}
	}
	if req.ExternalID == "" {
		return nil, nil
	}
	for i := range zones {
		z := &zones[i]
		if z.ProviderID == prov.ID || z.ExternalID != req.ExternalID {
			continue
		}
		other, err := s.db.GetProvider(z.ProviderID)
		if err != nil {
			return nil, err
		}
		same, err := s.db.SameZoneSource(prov, other)
		if err != nil {
			return nil, err
		}
		if same {
			return z, nil
		}
	}
	return nil, nil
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
