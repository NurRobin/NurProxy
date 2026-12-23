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
	return d.writeDomainMaintenance(domainID, m, page, html, nil)
}

// maintenanceRow is a domain's maintenance columns as stored.
type maintenanceRow struct {
	enabled  int
	until    string
	allow    string
	certOnly bool
}

func (d *DB) readMaintenanceRow(domainID int64) (maintenanceRow, error) {
	var r maintenanceRow
	err := d.read.QueryRow(`SELECT maintenance_enabled, maintenance_until, maintenance_allow, cert_only FROM domains WHERE id = ?`, domainID).
		Scan(&r.enabled, &r.until, &r.allow, &r.certOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("%w: %d", ErrDomainNotFound, domainID)
	}
	if err != nil {
		return r, fmt.Errorf("reading maintenance of domain %d: %w", domainID, err)
	}
	return r, nil
}

// errMaintenanceMoved is returned by writeDomainMaintenance when the stored
// maintenance no longer matches the expected row.
var errMaintenanceMoved = errors.New("maintenance changed meanwhile")

// writeDomainMaintenance is SetDomainMaintenance that, with expect, writes
// only while the stored maintenance columns still equal expect and returns
// errMaintenanceMoved otherwise.
func (d *DB) writeDomainMaintenance(domainID int64, m models.DomainMaintenance, page models.MaintenancePageChange, html string, expect *maintenanceRow) error {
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
	query := `UPDATE domains SET maintenance_enabled = ?, maintenance_until = ?, maintenance_allow = ?, updated_at = ? WHERE id = ?`
	args := []any{enabled, maintenanceUntilText(m.Until), string(allowJSON), now, domainID}
	if expect != nil {
		query += ` AND maintenance_enabled = ? AND maintenance_until = ? AND maintenance_allow = ?`
		args = append(args, expect.enabled, expect.until, expect.allow)
	}
	res, err := tx.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("storing maintenance of domain %d: %w", domainID, err)
	}
	if !rowsChanged(res) {
		if expect != nil {
			return errMaintenanceMoved
		}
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

// maintenanceWriteAttempts bounds how often UpdateDomainMaintenance merges
// again after a concurrent change (another update, the end-time switch-off).
const maintenanceWriteAttempts = 5

// beforeMaintenanceWrite, when set by a test, runs between the read and the
// write of UpdateDomainMaintenance.
var beforeMaintenanceWrite func()

// UpdateDomainMaintenance merges u into the domain's maintenance mode, checks
// it (a *models.MaintenanceFieldError names the bad field; a page that would
// not fit wraps ErrDomainPagesTooLarge) and stores it. It is the one path the
// REST API and the MCP tool share. The write only lands on the state the
// merge read: when the maintenance changed in between, the update is merged
// again into the new state, so a partial update never writes back fields it
// did not send.
func (d *DB) UpdateDomainMaintenance(domainID int64, u models.MaintenanceUpdate, now time.Time) (MaintenanceChange, error) {
	for range maintenanceWriteAttempts {
		change, err := d.updateDomainMaintenanceOnce(domainID, u, now)
		if !errors.Is(err, errMaintenanceMoved) {
			return change, err
		}
	}
	return MaintenanceChange{}, fmt.Errorf("maintenance of domain %d kept changing while being updated; try again", domainID)
}

func (d *DB) updateDomainMaintenanceOnce(domainID int64, u models.MaintenanceUpdate, now time.Time) (MaintenanceChange, error) {
	row, err := d.readMaintenanceRow(domainID)
	if err != nil {
		return MaintenanceChange{}, err
	}
	cur := scanMaintenance(domainID, row.enabled, row.until, row.allow)
	next, page, html, err := u.Apply(cur, now)
	if err != nil {
		return MaintenanceChange{}, err
	}
	if row.certOnly && next.Enabled {
		return MaintenanceChange{}, &models.MaintenanceFieldError{Field: "enabled", Message: "a cert-only domain serves no route NurProxy could put in maintenance"}
	}
	change := MaintenanceChange{Before: cur, After: next, Page: page}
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
	if beforeMaintenanceWrite != nil {
		beforeMaintenanceWrite()
	}
	if err := d.writeDomainMaintenance(domainID, next, page, html, &row); err != nil {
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
