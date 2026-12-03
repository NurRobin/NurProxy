package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ErrNoDomainErrorPage is returned when a domain has no own error page.
var ErrNoDomainErrorPage = errors.New("domain has no own error page")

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

// AgentDomainErrorPageSizes returns the digest and size of the own error
// page of every domain agentID serves (primary or standby), by domain id.
func (d *DB) AgentDomainErrorPageSizes(agentID string) (map[int64]models.DomainErrorPageInfo, error) {
	rows, err := d.read.Query(`
		SELECT p.domain_id, p.digest, p.size FROM domain_error_pages p
		WHERE p.domain_id IN (
			SELECT d.id FROM domains d JOIN servers s ON s.id = d.server_id WHERE s.agent_id = ?
			UNION
			SELECT b.domain_id FROM domain_backups b JOIN servers s ON s.id = b.server_id WHERE s.agent_id = ?)`,
		agentID, agentID)
	if err != nil {
		return nil, fmt.Errorf("listing error pages of agent %s: %w", agentID, err)
	}
	defer rows.Close()
	out := map[int64]models.DomainErrorPageInfo{}
	for rows.Next() {
		var id int64
		var info models.DomainErrorPageInfo
		if err := rows.Scan(&id, &info.Digest, &info.Size); err != nil {
			return nil, err
		}
		out[id] = info
	}
	return out, rows.Err()
}

// domainErrorPagesByID reads the own error pages of the given domains.
func (d *DB) domainErrorPagesByID(ids []int64) (map[int64]proxymodel.ErrorPage, error) {
	out := map[int64]proxymodel.ErrorPage{}
	for start := 0; start < len(ids); start += inChunkSize {
		if err := d.readDomainErrorPages(ids[start:min(start+inChunkSize, len(ids))], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *DB) readDomainErrorPages(ids []int64, out map[int64]proxymodel.ErrorPage) error {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := d.read.Query(`SELECT domain_id, digest, html FROM domain_error_pages WHERE domain_id IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)`, args...)
	if err != nil {
		return fmt.Errorf("reading domain error pages: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var p proxymodel.ErrorPage
		if err := rows.Scan(&id, &p.Digest, &p.HTML); err != nil {
			return fmt.Errorf("scanning domain error page: %w", err)
		}
		out[id] = p
	}
	return rows.Err()
}

func pageInfo(digest string, size int, updated string) *models.DomainErrorPageInfo {
	info := &models.DomainErrorPageInfo{Digest: digest, Size: size}
	if t, err := time.Parse(time.RFC3339, updated); err == nil {
		info.UpdatedAt = t
	}
	return info
}
