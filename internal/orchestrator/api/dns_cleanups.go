package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// maxCleanupError caps a cleanup's stored provider error in the API answer.
const maxCleanupError = 300

// dnsCleanup is one old DNS record waiting to be deleted at its provider.
type dnsCleanup struct {
	// Kind is "agent" (an agent's A/AAAA record) or "domain" (a domain's CNAME).
	Kind       string `json:"kind"`
	ID         int64  `json:"id"`
	FQDN       string `json:"fqdn"`
	RecordType string `json:"record_type"`
	// Zone and Provider are names, empty when the object was deleted.
	Zone     string `json:"zone"`
	Provider string `json:"provider"`
	// Owner is the agent's name or the domain's FQDN as it is today, empty
	// when it no longer exists.
	Owner string `json:"owner"`
	// Reason is why the record was released: rename, delete or stale.
	Reason    string    `json:"reason"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"last_error"`
	QueuedAt  time.Time `json:"queued_at"`
}

// GET /api/v1/dns/cleanups — the old DNS records queued for deletion, the ones
// that keep failing first. Read-only: the reconciler retries every queued
// record on each cycle by itself.
func (s *Server) handleListDNSCleanups(w http.ResponseWriter, r *http.Request) {
	agentRows, err := s.db.ListAgentAnchorCleanups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS cleanups")
		return
	}
	domainRows, err := s.db.ListDomainDNSCleanups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS cleanups")
		return
	}

	type place struct {
		zone, provider string
		secrets        []string
	}
	places := map[[2]string]place{}
	lookup := func(zoneID, providerID string) place {
		key := [2]string{zoneID, providerID}
		if p, ok := places[key]; ok {
			return p
		}
		var p place
		if z, err := s.db.GetZone(zoneID); zoneID != "" && err == nil && z != nil {
			p.zone = z.Name
		}
		if prov, err := s.db.GetProvider(providerID); providerID != "" && err == nil && prov != nil {
			p.provider = prov.Name
			p.secrets = configSecrets(prov.Config)
		}
		places[key] = p
		return p
	}

	out := make([]dnsCleanup, 0, len(agentRows)+len(domainRows))
	failing := 0
	for _, c := range agentRows {
		p := lookup(c.ZoneID, c.ProviderID)
		owner := ""
		if a, err := s.db.GetAgent(c.AgentID); err == nil && a != nil {
			owner = a.Name
		}
		out = append(out, dnsCleanup{
			Kind: "agent", ID: c.ID, FQDN: c.FQDN, RecordType: c.RecordType,
			Zone: p.zone, Provider: p.provider, Owner: owner, Reason: c.Reason,
			Attempts: c.Attempts, LastError: cleanupError(c.LastError, p.secrets), QueuedAt: c.CreatedAt.UTC(),
		})
	}
	for _, c := range domainRows {
		// The record is already gone at the provider; the row only keeps a
		// snapshot for the record that replaces it.
		if c.Deleted {
			continue
		}
		p := lookup(c.ZoneID, c.ProviderID)
		owner := ""
		if d, err := s.db.GetDomain(c.DomainID); err == nil && d != nil {
			zone := ""
			if z, err := s.db.GetZone(d.ZoneID); err == nil && z != nil {
				zone = z.Name
			}
			owner = d.FQDN(zone)
		}
		out = append(out, dnsCleanup{
			// Domain records are only ever released by a rename or a zone move.
			Kind: "domain", ID: c.ID, FQDN: c.FQDN, RecordType: "CNAME",
			Zone: p.zone, Provider: p.provider, Owner: owner, Reason: "rename",
			Attempts: c.Attempts, LastError: cleanupError(c.LastError, p.secrets), QueuedAt: c.CreatedAt.UTC(),
		})
	}
	for _, c := range out {
		if c.Attempts > 0 {
			failing++
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if fi, fj := out[i].Attempts > 0, out[j].Attempts > 0; fi != fj {
			return fi
		}
		return out[i].QueuedAt.Before(out[j].QueuedAt)
	})
	writeJSON(w, http.StatusOK, map[string]any{"pending": len(out), "failing": failing, "cleanups": out})
}

// configSecrets returns the string values of a provider config: the token and
// whatever else the provider stores. They are cut out of error texts before
// those leave the server.
func configSecrets(config string) []string {
	var fields map[string]any
	if err := json.Unmarshal([]byte(config), &fields); err != nil {
		return nil
	}
	var out []string
	for _, v := range fields {
		// Short values (a region, "true") are not credentials and would
		// blank out ordinary words.
		if str, ok := v.(string); ok && len(str) >= 8 {
			out = append(out, str)
		}
	}
	return out
}

// cleanupError prepares a stored provider error for the API: the provider's
// own config values are replaced and the text is capped.
func cleanupError(msg string, secrets []string) string {
	for _, secret := range secrets {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	if r := []rune(msg); len(r) > maxCleanupError {
		msg = string(r[:maxCleanupError-1]) + "…"
	}
	return msg
}
