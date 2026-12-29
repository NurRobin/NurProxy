package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// AgentPushSnapshot holds every row the reconciler reads to build one
// agent's desired state. LoadAgentPushSnapshot fills it in a fixed number of
// queries, however many domains the agent serves.
type AgentPushSnapshot struct {
	// Domains are the agent's primary domains, oldest first.
	Domains []models.Domain
	// Standby are the domains the agent holds as failover standby.
	Standby []StandbyDomain
	// Servers holds the servers of Domains and Standby and every server a
	// path route names, by id.
	Servers map[string]models.Server
	// Zones maps a zone id to its name.
	Zones map[string]string
	// Artifacts holds the stored config artifacts of the agent's routes, by id.
	Artifacts map[string]models.ConfigArtifact
	// Certs holds the stored certificates the routes may be served with, by
	// host, without the certificate and key material (CertPEM and KeyPEM are
	// empty). LoadCertBundles reads those for the hosts that are pushed.
	Certs map[string]models.Certificate
	// ErrorPage is the global custom error page, nil while it is off.
	ErrorPage *proxymodel.ErrorPage
	// DomainErrorPages holds the own error pages of Domains and Standby, by
	// domain id. A domain's own page replaces the global one.
	DomainErrorPages map[int64]proxymodel.ErrorPage
	// DomainMaintenancePages holds the own maintenance pages of Domains and
	// Standby, by domain id. Without one a domain in maintenance shows
	// errorpage.DefaultMaintenancePage.
	DomainMaintenancePages map[int64]proxymodel.ErrorPage
	// TunnelTarget is DB.AgentTunnelTarget of the agent.
	TunnelTarget string
	// PagesWireBudget bounds the pages of one push as sent
	// (proxymodel.ErrorPageWireBytes).
	PagesWireBudget int
}

// ErrorPageByDigest returns the global error page, a domain's own error or
// maintenance page, or the standard maintenance page with digest.
func (s *AgentPushSnapshot) ErrorPageByDigest(digest string) (proxymodel.ErrorPage, bool) {
	if s.ErrorPage != nil && s.ErrorPage.Digest == digest {
		return *s.ErrorPage, true
	}
	for _, pages := range []map[int64]proxymodel.ErrorPage{s.DomainErrorPages, s.DomainMaintenancePages} {
		for _, p := range pages {
			if p.Digest == digest {
				return p, true
			}
		}
	}
	if p := errorpage.DefaultMaintenancePage(); p.Digest == digest {
		return p, true
	}
	return proxymodel.ErrorPage{}, false
}

// Cert returns the stored certificate head for host, or nil.
func (s *AgentPushSnapshot) Cert(host string) *models.Certificate {
	if c, ok := s.Certs[host]; ok {
		return &c
	}
	return nil
}

// PathRouteAddrs is DB.PathRouteAddrs over the snapshot's servers.
func (s *AgentPushSnapshot) PathRouteAddrs(dom models.Domain) (map[string]string, error) {
	return pathRouteAddrs(dom, func(id string) (*models.Server, error) {
		if srv, ok := s.Servers[id]; ok {
			return &srv, nil
		}
		return nil, fmt.Errorf("server not found: %s", id)
	})
}

// inChunkSize bounds the parameters of one IN (...) list.
const inChunkSize = 500

// LoadAgentPushSnapshot reads what the reconciler needs to build agentID's
// desired state: its primary and standby domains, their servers, the zones,
// the route artifacts and the certificate heads (no key decryption).
func (d *DB) LoadAgentPushSnapshot(agentID string) (*AgentPushSnapshot, error) {
	domains, err := d.ListDomainsByAgent(agentID)
	if err != nil {
		return nil, err
	}
	standby, standbyServers, err := d.listStandbyPairs(agentID)
	if err != nil {
		return nil, err
	}
	snap := &AgentPushSnapshot{Domains: domains}
	if snap.TunnelTarget, err = d.AgentTunnelTarget(agentID); err != nil {
		return nil, err
	}

	serverIDs := map[string]struct{}{}
	for i := range domains {
		serverIDs[domains[i].ServerID] = struct{}{}
		for _, p := range domains[i].ProxyConfig.Routes {
			if p.ServerID != "" {
				serverIDs[p.ServerID] = struct{}{}
			}
		}
	}
	for _, id := range standbyServers {
		serverIDs[id] = struct{}{}
	}
	if snap.Servers, err = d.serversByID(keysOf(serverIDs)); err != nil {
		return nil, err
	}
	for i, id := range standbyServers {
		// Joined in listStandbyPairs, so the server exists unless it was
		// deleted in between; ListStandbyDomains skips such a pair too.
		if srv, ok := snap.Servers[id]; ok {
			snap.Standby = append(snap.Standby, StandbyDomain{Domain: standby[i], Server: srv})
		}
	}

	zones, err := d.ListZones()
	if err != nil {
		return nil, err
	}
	snap.Zones = make(map[string]string, len(zones))
	for _, z := range zones {
		snap.Zones[z.ID] = z.Name
	}

	artifactIDs := make([]string, 0, len(snap.Domains)+len(snap.Standby))
	hosts := map[string]struct{}{}
	addHosts := func(dom *models.Domain) {
		zoneName, ok := snap.Zones[dom.ZoneID]
		if !ok {
			return
		}
		hosts[dom.FQDN(zoneName)] = struct{}{}
		if wild := caddygen.WildcardCertHost(*dom, zoneName); wild != "" {
			hosts[wild] = struct{}{}
		}
	}
	for i := range snap.Domains {
		artifactIDs = append(artifactIDs, domainArtifactID(snap.Domains[i].ID))
		addHosts(&snap.Domains[i])
	}
	for i := range snap.Standby {
		artifactIDs = append(artifactIDs, StandbyArtifactID(snap.Standby[i].Domain.ID, agentID))
		addHosts(&snap.Standby[i].Domain)
	}
	if snap.Artifacts, err = d.artifactsByID(artifactIDs); err != nil {
		return nil, err
	}
	if snap.Certs, err = d.certHeads(keysOf(hosts)); err != nil {
		return nil, err
	}
	domainIDs := make([]int64, 0, len(snap.Domains)+len(snap.Standby))
	for i := range snap.Domains {
		domainIDs = append(domainIDs, snap.Domains[i].ID)
	}
	for i := range snap.Standby {
		domainIDs = append(domainIDs, snap.Standby[i].Domain.ID)
	}
	if snap.DomainErrorPages, err = d.domainErrorPagesByID(domainIDs); err != nil {
		return nil, err
	}
	if snap.DomainMaintenancePages, err = d.domainPagesByID(maintenancePagesTable, maintenanceDomainIDs(snap)); err != nil {
		return nil, err
	}
	if snap.ErrorPage, err = d.GlobalErrorPage(); err != nil {
		// A broken setting must not stop the push: serve without the page.
		log.Printf("db: global error page setting is unreadable, pushing without it: %v", err)
		snap.ErrorPage = nil
	}
	snap.PagesWireBudget = proxymodel.MaxErrorPagesWireBytes
	if len(snap.DomainErrorPages)+len(snap.DomainMaintenancePages) > 0 {
		// Only own pages can use the budget up.
		if snap.PagesWireBudget, err = d.pagesWireBudget(agentID); err != nil {
			return nil, err
		}
	}
	return snap, nil
}

// maintenanceDomainIDs lists the domains of snap that are switched to
// maintenance; only their maintenance pages can be pushed.
func maintenanceDomainIDs(snap *AgentPushSnapshot) []int64 {
	var ids []int64
	for i := range snap.Domains {
		if snap.Domains[i].Maintenance.Enabled {
			ids = append(ids, snap.Domains[i].ID)
		}
	}
	for i := range snap.Standby {
		if snap.Standby[i].Domain.Maintenance.Enabled {
			ids = append(ids, snap.Standby[i].Domain.ID)
		}
	}
	return ids
}

// LoadCertBundles reads the certificates stored under hosts with their keys
// decrypted, in one query per inChunkSize hosts. A row whose key does not
// decrypt is logged and left out, like a missing one: one unreadable
// certificate must not stop a push.
func (d *DB) LoadCertBundles(hosts []string) (map[string]*models.Certificate, error) {
	out, _, err := d.LoadCertBundlesDigests(hosts)
	return out, err
}

// LoadCertBundlesDigests is LoadCertBundles that also returns each row's
// CertDigests value, from the same query. A certificate whose key does not
// decrypt is left out of the bundles but keeps its digest, so the digests
// cover the same hosts as CertDigests and a push carries the revision the
// reconcile cycle computes.
func (d *DB) LoadCertBundlesDigests(hosts []string) (map[string]*models.Certificate, map[string]string, error) {
	out := make(map[string]*models.Certificate, len(hosts))
	digests := make(map[string]string, len(hosts))
	err := forChunks(hosts, func(ph string, args []any) error {
		rows, err := d.read.Query(`
			SELECT id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source
			FROM certificates WHERE host IN (`+ph+`)`, args...)
		if err != nil {
			return fmt.Errorf("loading certificates: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			raw := &digestScan{rows: rows}
			c, err := d.scanCertificate(raw)
			if err != nil {
				log.Printf("db: skipping unreadable certificate: %v", err)
				if raw.scanned {
					digests[raw.host] = certDigest(raw.cert, raw.key)
				}
				continue
			}
			out[c.Host] = c
			digests[c.Host] = certDigest(raw.cert, raw.key)
		}
		return rows.Err()
	})
	return out, digests, err
}

// digestScan keeps the host, stored cert and encrypted key scanCertificate
// reads (columns 2, 5 and 6 of LoadCertBundles' query).
type digestScan struct {
	rows            *sql.Rows
	scanned         bool
	host, cert, key string
}

func (s *digestScan) Scan(dest ...any) error {
	if err := s.rows.Scan(dest...); err != nil {
		return err
	}
	if len(dest) > 5 {
		s.scanned = true
		if v, ok := dest[1].(*string); ok {
			s.host = *v
		}
		if v, ok := dest[4].(*string); ok {
			s.cert = *v
		}
		if v, ok := dest[5].(*string); ok {
			s.key = *v
		}
	}
	return nil
}

// certDigest is a SHA-256 over a stored certificate and its encrypted key.
func certDigest(cert, encKey string) string {
	h := sha256.New()
	h.Write([]byte(cert))
	h.Write([]byte{0})
	h.Write([]byte(encKey))
	return hex.EncodeToString(h.Sum(nil))
}

// CertDigests returns, per host stored under hosts, a SHA-256 over its
// certificate and its encrypted key, without decrypting the key. The digest
// changes whenever either is rewritten, so it stands for the bundle content
// in a desired-state revision.
func (d *DB) CertDigests(hosts []string) (map[string]string, error) {
	out := make(map[string]string, len(hosts))
	err := forChunks(hosts, func(ph string, args []any) error {
		rows, err := d.read.Query(`SELECT host, cert_pem, key_pem_enc FROM certificates WHERE host IN (`+ph+`)`, args...)
		if err != nil {
			return fmt.Errorf("loading certificate digests: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var host, cert, key string
			if err := rows.Scan(&host, &cert, &key); err != nil {
				return fmt.Errorf("scanning certificate digest: %w", err)
			}
			out[host] = certDigest(cert, key)
		}
		return rows.Err()
	})
	return out, err
}

// certHeads reads the certificates stored under hosts without decrypting
// their keys.
func (d *DB) certHeads(hosts []string) (map[string]models.Certificate, error) {
	out := make(map[string]models.Certificate, len(hosts))
	err := forChunks(hosts, func(ph string, args []any) error {
		rows, err := d.read.Query(`
			SELECT id, host, is_wildcard, expires_at, updated_at, source
			FROM certificates WHERE host IN (`+ph+`)`, args...)
		if err != nil {
			return fmt.Errorf("loading certificate heads: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var c models.Certificate
			var isWildcard int
			var expiresAt, updatedAt string
			if err := rows.Scan(&c.ID, &c.Host, &isWildcard, &expiresAt, &updatedAt, &c.Source); err != nil {
				return fmt.Errorf("scanning certificate head: %w", err)
			}
			c.IsWildcard = isWildcard != 0
			if expiresAt != "" {
				c.ExpiresAt, _ = time.Parse(time.RFC3339, expiresAt)
			}
			c.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
			out[c.Host] = c
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) serversByID(ids []string) (map[string]models.Server, error) {
	out := make(map[string]models.Server, len(ids))
	err := forChunks(ids, func(ph string, args []any) error {
		rows, err := d.read.Query("SELECT "+serverColumns+" FROM servers WHERE id IN ("+ph+")", args...)
		if err != nil {
			return fmt.Errorf("loading servers: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanServer(rows)
			if err != nil {
				return fmt.Errorf("scanning server: %w", err)
			}
			out[s.ID] = *s
		}
		return rows.Err()
	})
	return out, err
}

func (d *DB) artifactsByID(ids []string) (map[string]models.ConfigArtifact, error) {
	out := make(map[string]models.ConfigArtifact, len(ids))
	err := forChunks(ids, func(ph string, args []any) error {
		rows, err := d.read.Query("SELECT "+configArtifactColumns+" FROM config_artifacts WHERE id IN ("+ph+")", args...)
		if err != nil {
			return fmt.Errorf("loading config artifacts: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanConfigArtifact(rows)
			if err != nil {
				return fmt.Errorf("scanning config artifact: %w", err)
			}
			out[a.ID] = *a
		}
		return rows.Err()
	})
	return out, err
}

// listStandbyPairs returns the domains for which one of agentID's servers is
// a backup, with that server's id at the same index, in one query.
func (d *DB) listStandbyPairs(agentID string) ([]models.Domain, []string, error) {
	rows, err := d.read.Query(`
		SELECT `+qualifiedDomainColumns+`, b.server_id
		FROM domain_backups b
		JOIN servers s ON s.id = b.server_id
		JOIN domains d ON d.id = b.domain_id
		WHERE s.agent_id = ?
		ORDER BY d.created_at, d.id`, agentID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing standby domains of agent %s: %w", agentID, err)
	}
	defer rows.Close()
	var domains []models.Domain
	var servers []string
	for rows.Next() {
		var serverID string
		dom, err := scanDomain(appendScan{rows, []any{&serverID}})
		if err != nil {
			return nil, nil, fmt.Errorf("scanning standby domain: %w", err)
		}
		domains = append(domains, *dom)
		servers = append(servers, serverID)
	}
	return domains, servers, rows.Err()
}

// appendScan scans extra trailing columns after the ones its caller asks for.
type appendScan struct {
	rows  *sql.Rows
	extra []any
}

func (a appendScan) Scan(dest ...any) error {
	return a.rows.Scan(append(dest, a.extra...)...)
}

// forChunks calls fn with "?,?,…" and the matching arguments for each run of
// at most inChunkSize values. No values, no call.
func forChunks(values []string, fn func(placeholders string, args []any) error) error {
	for start := 0; start < len(values); start += inChunkSize {
		end := min(start+inChunkSize, len(values))
		chunk := values[start:end]
		if err := fn(strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ","), toAnySlice(chunk)); err != nil {
			return err
		}
	}
	return nil
}

func keysOf(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
