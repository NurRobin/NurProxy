package db

import (
	"database/sql"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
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
	return snap, nil
}

// LoadCertBundles reads the certificates stored under hosts with their keys
// decrypted, in one query per inChunkSize hosts. A row whose key does not
// decrypt is logged and left out, like a missing one: one unreadable
// certificate must not stop a push.
func (d *DB) LoadCertBundles(hosts []string) (map[string]*models.Certificate, error) {
	out := make(map[string]*models.Certificate, len(hosts))
	err := forChunks(hosts, func(ph string, args []any) error {
		rows, err := d.read.Query(`
			SELECT id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source
			FROM certificates WHERE host IN (`+ph+`)`, args...)
		if err != nil {
			return fmt.Errorf("loading certificates: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			c, err := d.scanCertificate(rows)
			if err != nil {
				log.Printf("db: skipping unreadable certificate: %v", err)
				continue
			}
			out[c.Host] = c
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
