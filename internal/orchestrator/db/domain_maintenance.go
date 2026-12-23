package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ErrNoDomainMaintenancePage is returned when a domain has no own
// maintenance page.
var ErrNoDomainMaintenancePage = errors.New("domain has no own maintenance page")

// scanMaintenance builds a domain's maintenance mode from its columns. A
// value that does not parse (only a hand edit stores one) is logged and
// read as absent.
func scanMaintenance(domainID int64, enabled int, until, allow string) models.DomainMaintenance {
	m := models.DomainMaintenance{Enabled: enabled != 0}
	if until != "" {
		t, err := time.Parse(time.RFC3339, until)
		if err != nil {
			log.Printf("db: domain %d: maintenance end time %q is unreadable, reading it as none: %v", domainID, until, err)
		} else {
			t = t.UTC()
			m.Until = &t
		}
	}
	if allow != "" && allow != "[]" {
		if err := json.Unmarshal([]byte(allow), &m.Allow); err != nil {
			log.Printf("db: domain %d: maintenance allow list is unreadable, reading it as empty: %v", domainID, err)
			m.Allow = nil
		}
	}
	return m
}

func maintenanceUntilText(until *time.Time) string {
	if until == nil {
		return ""
	}
	return until.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// SetDomainMaintenance stores a domain's maintenance mode and, by page, sets
// or removes its own maintenance page, in one transaction.
func (d *DB) SetDomainMaintenance(domainID int64, m models.DomainMaintenance, page models.MaintenancePageChange, html string) error {
	allow := m.Allow
	if allow == nil {
		allow = []string{}
	}
	allowJSON, err := json.Marshal(allow)
	if err != nil {
		return fmt.Errorf("encoding maintenance allow list: %w", err)
	}
	if page == models.MaintenancePageSet {
		if err := models.ValidateMaintenancePageHTML(html); err != nil {
			return err
		}
	}
	defer d.flushCritical("domain maintenance")
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning maintenance update: %w", err)
	}
	defer tx.Rollback()
	enabled := 0
	if m.Enabled {
		enabled = 1
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := tx.Exec(`
		UPDATE domains SET maintenance_enabled = ?, maintenance_until = ?, maintenance_allow = ?, updated_at = ?
		WHERE id = ?`, enabled, maintenanceUntilText(m.Until), string(allowJSON), now, domainID)
	if err != nil {
		return fmt.Errorf("storing maintenance of domain %d: %w", domainID, err)
	}
	if !rowsChanged(res) {
		return fmt.Errorf("%w: %d", ErrDomainNotFound, domainID)
	}
	switch page {
	case models.MaintenancePageSet:
		digest := proxymodel.ErrorPageDigest(html)
		if _, err := tx.Exec(`
			INSERT INTO domain_maintenance_pages (domain_id, html, digest, size, updated_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(domain_id) DO UPDATE SET
				html = excluded.html, digest = excluded.digest,
				size = excluded.size, updated_at = excluded.updated_at`,
			domainID, html, digest, len(html), now); err != nil {
			return fmt.Errorf("storing maintenance page of domain %d: %w", domainID, err)
		}
	case models.MaintenancePageRemove:
		if _, err := tx.Exec(`DELETE FROM domain_maintenance_pages WHERE domain_id = ?`, domainID); err != nil {
			return fmt.Errorf("deleting maintenance page of domain %d: %w", domainID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing maintenance update: %w", err)
	}
	d.domainChanged(domainID)
	return nil
}

// DomainMaintenancePage returns the domain's own maintenance page.
func (d *DB) DomainMaintenancePage(domainID int64) (*proxymodel.ErrorPage, *models.DomainErrorPageInfo, error) {
	var html, digest, updated string
	var size int
	err := d.read.QueryRow(`SELECT html, digest, size, updated_at FROM domain_maintenance_pages WHERE domain_id = ?`, domainID).
		Scan(&html, &digest, &size, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNoDomainMaintenancePage
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading maintenance page of domain %d: %w", domainID, err)
	}
	return &proxymodel.ErrorPage{Digest: digest, HTML: html}, pageInfo(digest, size, updated), nil
}

// AgentDomainMaintenancePageSizes returns the digest and size of the own
// maintenance page of every domain agentID serves (primary or standby), by
// domain id.
func (d *DB) AgentDomainMaintenancePageSizes(agentID string) (map[int64]models.DomainErrorPageInfo, error) {
	return d.agentDomainPageSizes(maintenancePagesTable, agentID)
}

// ExpiredMaintenance is a domain whose maintenance ExpireDomainMaintenance
// switched off.
type ExpiredMaintenance struct {
	DomainID  int64
	Subdomain string
}

// ExpireDomainMaintenance switches off the maintenance of every domain whose
// end time is at or before now and returns those domains.
func (d *DB) ExpireDomainMaintenance(now time.Time) ([]ExpiredMaintenance, error) {
	at := now.UTC().Format(time.RFC3339)
	rows, err := d.sql.Query(`
		UPDATE domains SET maintenance_enabled = 0, maintenance_until = '', updated_at = ?
		WHERE maintenance_enabled = 1 AND maintenance_until <> '' AND maintenance_until <= ?
		RETURNING id, subdomain`, at, at)
	if err != nil {
		return nil, fmt.Errorf("ending expired maintenance: %w", err)
	}
	defer rows.Close()
	var out []ExpiredMaintenance
	for rows.Next() {
		var e ExpiredMaintenance
		if err := rows.Scan(&e.DomainID, &e.Subdomain); err != nil {
			return nil, fmt.Errorf("scanning expired maintenance: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, e := range out {
		d.domainChanged(e.DomainID)
	}
	return out, nil
}

// MaintenanceChange is what UpdateDomainMaintenance did.
type MaintenanceChange struct {
	Before, After models.DomainMaintenance
	// Page is what happened to the own maintenance page; PageBefore and
	// PageAfter describe it for the audit log ("" = none).
	Page                  models.MaintenancePageChange
	PageBefore, PageAfter *models.DomainErrorPageInfo
}

// Changed reports whether the change altered anything the agents serve.
func (c MaintenanceChange) Changed() bool {
	return c.Before.Enabled != c.After.Enabled ||
		maintenanceUntilText(c.Before.Until) != maintenanceUntilText(c.After.Until) ||
		strings.Join(c.Before.Allow, ",") != strings.Join(c.After.Allow, ",") ||
		pageDigest(c.PageBefore) != pageDigest(c.PageAfter)
}

func pageDigest(info *models.DomainErrorPageInfo) string {
	if info == nil {
		return ""
	}
	return info.Digest
}

// UpdateDomainMaintenance merges u into the domain's maintenance mode, checks
// it (a *models.MaintenanceFieldError names the bad field; a page that would
// not fit wraps ErrDomainPagesTooLarge) and stores it. It is the one path the
// REST API and the MCP tool share.
func (d *DB) UpdateDomainMaintenance(domainID int64, u models.MaintenanceUpdate, now time.Time) (MaintenanceChange, error) {
	dom, err := d.GetDomain(domainID)
	if err != nil {
		return MaintenanceChange{}, err
	}
	next, page, html, err := u.Apply(dom.Maintenance, now)
	if err != nil {
		return MaintenanceChange{}, err
	}
	if dom.CertOnly && next.Enabled {
		return MaintenanceChange{}, &models.MaintenanceFieldError{Field: "enabled", Message: "a cert-only domain serves no route NurProxy could put in maintenance"}
	}
	change := MaintenanceChange{Before: dom.Maintenance, After: next, Page: page}
	if _, info, err := d.DomainMaintenancePage(domainID); err == nil {
		change.PageBefore = info
	} else if !errors.Is(err, ErrNoDomainMaintenancePage) {
		return MaintenanceChange{}, err
	}
	change.PageAfter = change.PageBefore
	switch page {
	case models.MaintenancePageSet:
		if err := d.DomainPagesFit(domainID, nil, &html); err != nil {
			return MaintenanceChange{}, err
		}
		change.PageAfter = &models.DomainErrorPageInfo{Digest: proxymodel.ErrorPageDigest(html), Size: len(html), UpdatedAt: now.UTC()}
	case models.MaintenancePageRemove:
		change.PageAfter = nil
	}
	if err := d.SetDomainMaintenance(domainID, next, page, html); err != nil {
		return MaintenanceChange{}, err
	}
	return change, nil
}

// DescribeMaintenance is the audit text of a maintenance mode and its page.
func DescribeMaintenance(m models.DomainMaintenance, page *models.DomainErrorPageInfo) string {
	parts := []string{"off"}
	if m.Enabled {
		parts[0] = "on"
	}
	if m.Until != nil {
		parts = append(parts, "until "+m.Until.UTC().Format(time.RFC3339))
	}
	if len(m.Allow) > 0 {
		parts = append(parts, fmt.Sprintf("%d allowed address(es)", len(m.Allow)))
	}
	if page != nil {
		digest := page.Digest
		if len(digest) > 12 {
			digest = digest[:12]
		}
		parts = append(parts, fmt.Sprintf("own page (%d bytes, sha256 %s)", page.Size, digest))
	} else {
		parts = append(parts, "standard page")
	}
	return strings.Join(parts, ", ")
}
