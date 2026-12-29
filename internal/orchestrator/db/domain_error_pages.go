package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ErrNoDomainErrorPage is returned when a domain has no own error page.
var ErrNoDomainErrorPage = errors.New("domain has no own error page")

// The tables holding a domain's own pages. Constants, so they may be put
// into a query's text.
const (
	errorPagesTable       = "domain_error_pages"
	maintenancePagesTable = "domain_maintenance_pages"
)

// ValidateDomainErrorPageHTML checks a domain's own error page: not empty,
// valid UTF-8 and at most proxymodel.MaxErrorPageBytes.
func ValidateDomainErrorPageHTML(html string) error {
	if strings.TrimSpace(html) == "" {
		return fmt.Errorf("error page HTML is empty")
	}
	if len(html) > proxymodel.MaxErrorPageBytes {
		return fmt.Errorf("error page HTML is larger than %d KiB", proxymodel.MaxErrorPageBytes>>10)
	}
	if !utf8.ValidString(html) {
		return fmt.Errorf("error page HTML is not valid UTF-8")
	}
	return nil
}

// DomainErrorPage returns the domain's own error page.
func (d *DB) DomainErrorPage(domainID int64) (*proxymodel.ErrorPage, *models.DomainErrorPageInfo, error) {
	var html, digest, updated string
	var size int
	err := d.read.QueryRow(`SELECT html, digest, size, updated_at FROM domain_error_pages WHERE domain_id = ?`, domainID).
		Scan(&html, &digest, &size, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNoDomainErrorPage
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading error page of domain %d: %w", domainID, err)
	}
	return &proxymodel.ErrorPage{Digest: digest, HTML: html}, pageInfo(digest, size, updated), nil
}

// SetDomainErrorPage stores html as the domain's own error page.
func (d *DB) SetDomainErrorPage(domainID int64, html string) (*models.DomainErrorPageInfo, error) {
	if err := ValidateDomainErrorPageHTML(html); err != nil {
		return nil, err
	}
	defer d.flushCritical("domain error page")
	now := time.Now().UTC().Format(time.RFC3339)
	digest := proxymodel.ErrorPageDigest(html)
	_, err := d.sql.Exec(`
		INSERT INTO domain_error_pages (domain_id, html, digest, size, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(domain_id) DO UPDATE SET
			html = excluded.html, digest = excluded.digest,
			size = excluded.size, updated_at = excluded.updated_at`,
		domainID, html, digest, len(html), now)
	if err != nil {
		return nil, fmt.Errorf("storing error page of domain %d: %w", domainID, err)
	}
	return pageInfo(digest, len(html), now), nil
}

// DeleteDomainErrorPage removes the domain's own error page. It reports
// whether there was one.
func (d *DB) DeleteDomainErrorPage(domainID int64) (bool, error) {
	defer d.flushCritical("domain error page")
	res, err := d.sql.Exec(`DELETE FROM domain_error_pages WHERE domain_id = ?`, domainID)
	if err != nil {
		return false, fmt.Errorf("deleting error page of domain %d: %w", domainID, err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FillDomainErrorPages sets ErrorPage (size and digest, no HTML) on every
// domain that has its own page, in one query.
func (d *DB) FillDomainErrorPages(doms []models.Domain) error {
	if len(doms) == 0 {
		return nil
	}
	rows, err := d.read.Query(`SELECT domain_id, digest, size, updated_at FROM domain_error_pages`)
	if err != nil {
		return fmt.Errorf("listing domain error pages: %w", err)
	}
	defer rows.Close()
	infos := map[int64]*models.DomainErrorPageInfo{}
	for rows.Next() {
		var id int64
		var digest, updated string
		var size int
		if err := rows.Scan(&id, &digest, &size, &updated); err != nil {
			return fmt.Errorf("scanning domain error page: %w", err)
		}
		infos[id] = pageInfo(digest, size, updated)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range doms {
		doms[i].ErrorPage = infos[doms[i].ID]
	}
	return nil
}

// AgentsServingDomain returns the agents a domain's routes are pushed to: the
// agent of its server and the agents of its backup servers.
func (d *DB) AgentsServingDomain(domainID int64) ([]string, error) {
	rows, err := d.read.Query(`
		SELECT s.agent_id FROM domains d JOIN servers s ON s.id = d.server_id
		WHERE d.id = ? AND COALESCE(s.agent_id, '') <> ''
		UNION
		SELECT s.agent_id FROM domain_backups b JOIN servers s ON s.id = b.server_id
		WHERE b.domain_id = ? AND COALESCE(s.agent_id, '') <> ''`, domainID, domainID)
	if err != nil {
		return nil, fmt.Errorf("listing agents of domain %d: %w", domainID, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// pageCost is what one page adds to an agent's pages: its size, and its size
// in a push (proxymodel.ErrorPageWireBytes).
type pageCost struct {
	digest     string
	size, wire int
}

func costOf(digest, html string) pageCost {
	return pageCost{digest: digest, size: len(html), wire: proxymodel.ErrorPageWireBytes(html)}
}

// agentErrorPageCosts returns the cost of the own error page of every domain
// agentID serves (primary or standby), by domain id.
func (d *DB) agentErrorPageCosts(agentID string) (map[int64]pageCost, error) {
	rows, err := d.read.Query(`
		SELECT p.domain_id, p.digest, p.html FROM `+errorPagesTable+` p
		WHERE p.domain_id IN (
			SELECT d.id FROM domains d JOIN servers s ON s.id = d.server_id WHERE s.agent_id = ?
			UNION
			SELECT b.domain_id FROM domain_backups b JOIN servers s ON s.id = b.server_id WHERE s.agent_id = ?)`,
		agentID, agentID)
	if err != nil {
		return nil, fmt.Errorf("listing error pages of agent %s: %w", agentID, err)
	}
	defer rows.Close()
	out := map[int64]pageCost{}
	for rows.Next() {
		var id int64
		var digest, html string
		if err := rows.Scan(&id, &digest, &html); err != nil {
			return nil, err
		}
		out[id] = costOf(digest, html)
	}
	return out, rows.Err()
}

// pagesWireBudget is how many bytes of encoded pages a push to agentID may
// carry. A push to an nginx or Apache agent with a root helper is signed and
// carries its pages twice (reconciler publishIntentSet).
func (d *DB) pagesWireBudget(agentID string) (int, error) {
	var managed bool
	err := d.read.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM agents a JOIN recovery_helper_instances h ON h.agent_id = a.id
			WHERE a.id = ? AND a.proxy_mode = 'existing' AND a.detected_proxy_kind IN ('nginx', 'apache'))`, agentID).Scan(&managed)
	if err != nil {
		return 0, fmt.Errorf("reading the page budget of agent %s: %w", agentID, err)
	}
	if managed {
		return proxymodel.MaxManagedErrorPagesWireBytes, nil
	}
	return proxymodel.MaxErrorPagesWireBytes, nil
}

// domainErrorPagesByID reads the own error pages of the given domains.
func (d *DB) domainErrorPagesByID(ids []int64) (map[int64]proxymodel.ErrorPage, error) {
	return d.domainPagesByID(errorPagesTable, ids)
}

// domainPagesByID reads the pages in table of the given domains.
func (d *DB) domainPagesByID(table string, ids []int64) (map[int64]proxymodel.ErrorPage, error) {
	out := map[int64]proxymodel.ErrorPage{}
	for start := 0; start < len(ids); start += inChunkSize {
		if err := d.readDomainPages(table, ids[start:min(start+inChunkSize, len(ids))], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *DB) readDomainPages(table string, ids []int64, out map[int64]proxymodel.ErrorPage) error {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := d.read.Query(`SELECT domain_id, digest, html FROM `+table+` WHERE domain_id IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)`, args...)
	if err != nil {
		return fmt.Errorf("reading %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var p proxymodel.ErrorPage
		if err := rows.Scan(&id, &p.Digest, &p.HTML); err != nil {
			return fmt.Errorf("scanning %s: %w", table, err)
		}
		out[id] = p
	}
	return rows.Err()
}

// ErrDomainPagesTooLarge is returned by DomainPagesFit when an agent serving
// the domain would carry more pages than it can hold.
var ErrDomainPagesTooLarge = errors.New("the pages of an agent would exceed its limit")

// DomainPagesFit checks that every agent serving domainID stays within
// proxymodel.MaxErrorPagesBytes of distinct pages, and within what a push to it
// can carry (pagesWireBudget), when the domain's own error page becomes errorHTML and its own maintenance page maintenanceHTML; nil
// keeps the stored one. It counts what the reconciler loads for a push
// (errorPageBudget): the global error page, every own error page, the own
// maintenance pages of the domains switched to maintenance and, once one of
// them is, the standard maintenance page. A maintenanceHTML being set counts
// even while its domain is not in maintenance, so switching it on later
// finds the room. The reconciler falls back to the global or standard page
// for a domain whose own page does not fit; refusing a change tells the
// operator instead. The error wraps ErrDomainPagesTooLarge.
func (d *DB) DomainPagesFit(domainID int64, errorHTML, maintenanceHTML *string) error {
	agentIDs, err := d.AgentsServingDomain(domainID)
	if err != nil {
		return err
	}
	global, err := d.GlobalErrorPage()
	if err != nil {
		global = nil
	}
	for _, agentID := range agentIDs {
		distinct := map[string]pageCost{}
		add := func(c pageCost) { distinct[c.digest] = c }
		if global != nil {
			add(costOf(global.Digest, global.HTML))
		}
		errorCosts, err := d.agentErrorPageCosts(agentID)
		if err != nil {
			return err
		}
		if errorHTML != nil {
			errorCosts[domainID] = costOf(proxymodel.ErrorPageDigest(*errorHTML), *errorHTML)
		}
		maintenanceCosts, anyInMaintenance, err := d.agentActiveMaintenancePageCosts(agentID)
		if err != nil {
			return err
		}
		if maintenanceHTML != nil {
			maintenanceCosts[domainID] = costOf(proxymodel.ErrorPageDigest(*maintenanceHTML), *maintenanceHTML)
		}
		for _, costs := range []map[int64]pageCost{errorCosts, maintenanceCosts} {
			for _, c := range costs {
				add(c)
			}
		}
		if anyInMaintenance || maintenanceHTML != nil {
			std := errorpage.DefaultMaintenancePage()
			add(costOf(std.Digest, std.HTML))
		}
		size, wire := 0, 0
		for _, c := range distinct {
			size += c.size
			wire += c.wire
		}
		wireBudget, err := d.pagesWireBudget(agentID)
		if err != nil {
			return err
		}
		if size <= proxymodel.MaxErrorPagesBytes && wire <= wireBudget {
			continue
		}
		name := agentID
		if a, err := d.GetAgent(agentID); err == nil {
			name = a.Name
		}
		if size > proxymodel.MaxErrorPagesBytes {
			return fmt.Errorf("%w: the error and maintenance pages of agent %s would total %d KiB, more than the %d KiB one agent can hold; use a smaller page or share one page between domains",
				ErrDomainPagesTooLarge, name, (size+1023)>>10, proxymodel.MaxErrorPagesBytes>>10)
		}
		return fmt.Errorf("%w: the error and maintenance pages of agent %s would take %d KiB to send, more than the %d KiB that fit into one push to it (each <, > and & counts as six characters there); use a page with less markup or share one page between domains",
			ErrDomainPagesTooLarge, name, (wire+1023)>>10, wireBudget>>10)
	}
	return nil
}

// agentActiveMaintenancePageCosts returns the cost of the own maintenance
// page of every domain agentID serves (primary or standby) that
// is switched to maintenance, by domain id, and whether any domain it serves
// is switched to maintenance.
func (d *DB) agentActiveMaintenancePageCosts(agentID string) (map[int64]pageCost, bool, error) {
	rows, err := d.read.Query(`
		SELECT d.id, COALESCE(p.digest, ''), COALESCE(p.html, '')
		FROM domains d LEFT JOIN `+maintenancePagesTable+` p ON p.domain_id = d.id
		WHERE d.maintenance_enabled = 1 AND d.id IN (
			SELECT d2.id FROM domains d2 JOIN servers s ON s.id = d2.server_id WHERE s.agent_id = ?
			UNION
			SELECT b.domain_id FROM domain_backups b JOIN servers s ON s.id = b.server_id WHERE s.agent_id = ?)`,
		agentID, agentID)
	if err != nil {
		return nil, false, fmt.Errorf("listing maintenance pages of agent %s: %w", agentID, err)
	}
	defer rows.Close()
	out := map[int64]pageCost{}
	inMaintenance := false
	for rows.Next() {
		var id int64
		var digest, html string
		if err := rows.Scan(&id, &digest, &html); err != nil {
			return nil, false, err
		}
		inMaintenance = true
		if digest != "" {
			out[id] = costOf(digest, html)
		}
	}
	return out, inMaintenance, rows.Err()
}

func pageInfo(digest string, size int, updated string) *models.DomainErrorPageInfo {
	info := &models.DomainErrorPageInfo{Digest: digest, Size: size}
	if t, err := time.Parse(time.RFC3339, updated); err == nil {
		info.UpdatedAt = t
	}
	return info
}
