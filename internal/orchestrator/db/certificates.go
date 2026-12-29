package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ErrCertNotFound marks a certificate lookup that matched no row, so callers
// can tell "no cert stored for this host" (usually fine) from a real query or
// decryption failure via errors.Is.
var ErrCertNotFound = errors.New("certificate not found")

// ErrDomainDeleting rejects writing a certificate for a domain that is gone or
// being torn down (the teardown would never clean the new row up), and an
// UpdateDomain that would take a domain out of its teardown.
var ErrDomainDeleting = errors.New("domain is missing or being deleted")

// UpsertCertificate inserts or replaces the certificate for a host. The private
// key (KeyPEM) is encrypted with the existing AES-256-GCM key before storage;
// the leaf certificate is public and stored as-is. One certificate per host
// (UNIQUE(host)); re-issuance overwrites in place and bumps updated_at.
func (d *DB) UpsertCertificate(c *models.Certificate) error {
	defer d.flushCritical("certificate")
	if err := d.upsertCertificate(d.sql, c); err != nil {
		return err
	}
	d.certChanged(c.Host)
	return nil
}

// ReplaceCertificateIfUnchanged writes c only while the host's stored cert_pem
// still equals prior ("" meaning no row). It reports false and writes nothing
// when the row changed in between, e.g. an operator import (#80) landed while an
// ACME order for the same host was running.
func (d *DB) ReplaceCertificateIfUnchanged(c *models.Certificate, prior string) (bool, error) {
	defer d.flushCritical("certificate")
	tx, err := d.sql.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning certificate replace: %w", err)
	}
	defer tx.Rollback()
	var current string
	switch err := tx.QueryRow("SELECT cert_pem FROM certificates WHERE host = ?", c.Host).Scan(&current); {
	case errors.Is(err, sql.ErrNoRows):
		current = ""
	case err != nil:
		return false, fmt.Errorf("reading stored certificate: %w", err)
	}
	if current != prior {
		return false, nil
	}
	if err := d.upsertCertificate(tx, c); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing certificate replace: %w", err)
	}
	d.certChanged(c.Host)
	return true, nil
}

// ImportCertificateForDomain stores c for domainID, checking in the same
// transaction that the domain still exists and is not being deleted. A separate
// check-then-write could store the cert just after teardown cleaned up the host,
// leaving an orphan row that nothing removes.
func (d *DB) ImportCertificateForDomain(domainID int64, c *models.Certificate) error {
	defer d.flushCritical("certificate import")
	tx, err := d.sql.Begin()
	if err != nil {
		return fmt.Errorf("beginning certificate import: %w", err)
	}
	defer tx.Rollback()
	var status string
	switch err := tx.QueryRow("SELECT status FROM domains WHERE id = ?", domainID).Scan(&status); {
	case errors.Is(err, sql.ErrNoRows):
		return ErrDomainDeleting
	case err != nil:
		return fmt.Errorf("reading domain status: %w", err)
	}
	if status == string(models.DomainStatusDeleting) {
		return ErrDomainDeleting
	}
	if err := d.upsertCertificate(tx, c); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing certificate import: %w", err)
	}
	d.certChanged(c.Host)
	return nil
}

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func (d *DB) upsertCertificate(exec sqlExecer, c *models.Certificate) error {
	encKey, err := crypto.EncryptString(d.cryptoKey, c.KeyPEM)
	if err != nil {
		return fmt.Errorf("encrypting certificate key: %w", err)
	}

	names, err := json.Marshal(c.Names)
	if err != nil {
		return fmt.Errorf("marshaling certificate names: %w", err)
	}

	now := time.Now().UTC()
	c.UpdatedAt = now
	if c.IssuedAt.IsZero() {
		c.IssuedAt = now
	}

	isWildcard := 0
	if c.IsWildcard {
		isWildcard = 1
	}
	source := c.Source
	if source == "" {
		source = models.CertSourceACME
	}
	expires := ""
	if !c.ExpiresAt.IsZero() {
		expires = c.ExpiresAt.UTC().Format(time.RFC3339)
	}

	_, err = exec.Exec(`
		INSERT INTO certificates (id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET
			names = excluded.names,
			is_wildcard = excluded.is_wildcard,
			cert_pem = excluded.cert_pem,
			key_pem_enc = excluded.key_pem_enc,
			issued_at = excluded.issued_at,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at,
			source = excluded.source,
			keep_imported = CASE WHEN excluded.source = 'imported' THEN certificates.keep_imported ELSE 0 END`,
		c.ID, c.Host, string(names), isWildcard, c.CertPEM, encKey,
		c.IssuedAt.UTC().Format(time.RFC3339), expires, now.Format(time.RFC3339), source,
	)
	if err != nil {
		return fmt.Errorf("upserting certificate: %w", err)
	}
	return nil
}

// GetCertificate retrieves the certificate for a host and decrypts its private
// key. Returns an error if not found.
func (d *DB) GetCertificate(host string) (*models.Certificate, error) {
	row := d.read.QueryRow(`
		SELECT id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source
		FROM certificates WHERE host = ?`, host)
	c, err := d.scanCertificate(row)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: %s", ErrCertNotFound, host)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// CertificateHosts returns the hosts that have a certificate on file. Unlike
// ListCertificates it decrypts nothing.
func (d *DB) CertificateHosts() (map[string]bool, error) {
	rows, err := d.read.Query(`SELECT host FROM certificates`)
	if err != nil {
		return nil, fmt.Errorf("listing certificate hosts: %w", err)
	}
	defer rows.Close()
	hosts := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, fmt.Errorf("scanning certificate host: %w", err)
		}
		hosts[h] = true
	}
	return hosts, rows.Err()
}

// ListCertificates returns all stored certificates with private keys decrypted.
func (d *DB) ListCertificates() ([]models.Certificate, error) {
	rows, err := d.read.Query(`
		SELECT id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source
		FROM certificates ORDER BY host`)
	if err != nil {
		return nil, fmt.Errorf("listing certificates: %w", err)
	}
	defer rows.Close()

	var certs []models.Certificate
	for rows.Next() {
		c, err := d.scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, *c)
	}
	return certs, rows.Err()
}

// CertificatesDueForRenewal returns certificates whose expiry is within the
// given window (e.g. 30 days), driving central renewal (§7). Certificates with
// no recorded expiry are skipped (nothing to compute against).
func (d *DB) CertificatesDueForRenewal(window time.Duration) ([]models.Certificate, error) {
	cutoff := time.Now().UTC().Add(window).Format(time.RFC3339)
	rows, err := d.read.Query(`
		SELECT id, host, names, is_wildcard, cert_pem, key_pem_enc, issued_at, expires_at, updated_at, source
		FROM certificates
		WHERE expires_at != '' AND expires_at <= ?
		ORDER BY expires_at`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("querying certificates due for renewal: %w", err)
	}
	defer rows.Close()

	var certs []models.Certificate
	for rows.Next() {
		c, err := d.scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, *c)
	}
	return certs, rows.Err()
}

// DeleteCertificate removes the certificate for a host.
func (d *DB) DeleteCertificate(host string) error {
	res, err := d.sql.Exec("DELETE FROM certificates WHERE host = ?", host)
	if err != nil {
		return fmt.Errorf("deleting certificate: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("certificate not found: %s", host)
	}
	d.certChanged(host)
	return nil
}

// DeleteWildcardCertIfUnused removes the certificate stored under host
// ("*.<zone>") unless a domain of a zone with that name that is not being
// deleted still uses it; two providers can both have the zone. Two kinds of
// domains use that one cert: a catch-all domain whose subdomain is "*" (its
// FQDN is "*.<zone>") and any domain opted into the zone wildcard cert. Check and delete are one statement, so a domain that starts
// using the cert concurrently either keeps the row or finds it gone and
// triggers a fresh issuance; the row is never removed from under a committed
// user. It reports whether a row was deleted.
func (d *DB) DeleteWildcardCertIfUnused(host string) (bool, error) {
	res, err := d.sql.Exec(`
		DELETE FROM certificates
		WHERE host = ?
		  AND NOT EXISTS (
			SELECT 1 FROM domains
			WHERE zone_id IN (SELECT id FROM zones WHERE name = ?) AND status != ?
			  AND (subdomain = '*' OR json_extract(proxy_config, '$.tls_wildcard') = 1)
		  )`,
		host, strings.TrimPrefix(host, "*."), string(models.DomainStatusDeleting))
	if err != nil {
		return false, fmt.Errorf("deleting unused wildcard certificate %s: %w", host, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("deleting unused wildcard certificate %s: %w", host, err)
	}
	if n > 0 {
		d.certChanged(host)
	}
	return n > 0, nil
}

// scanner abstracts *sql.Row and *sql.Rows for shared scanning.
type scanner interface {
	Scan(dest ...any) error
}

func (d *DB) scanCertificate(s scanner) (*models.Certificate, error) {
	var (
		c          models.Certificate
		namesJSON  string
		isWildcard int
		encKey     string
		issuedAt   string
		expiresAt  string
		updatedAt  string
	)
	if err := s.Scan(&c.ID, &c.Host, &namesJSON, &isWildcard, &c.CertPEM, &encKey, &issuedAt, &expiresAt, &updatedAt, &c.Source); err != nil {
		return nil, err
	}

	c.IsWildcard = isWildcard != 0
	if err := json.Unmarshal([]byte(namesJSON), &c.Names); err != nil {
		return nil, fmt.Errorf("unmarshaling certificate names: %w", err)
	}

	key, err := crypto.DecryptString(d.cryptoKey, encKey)
	if err != nil {
		return nil, fmt.Errorf("decrypting certificate key: %w", err)
	}
	c.KeyPEM = key

	c.IssuedAt, _ = time.Parse(time.RFC3339, issuedAt)
	if expiresAt != "" {
		c.ExpiresAt, _ = time.Parse(time.RFC3339, expiresAt)
	}
	c.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)

	return &c, nil
}

// CertStatus is the outcome of the last issuance or renewal attempt for a
// certificate host (migration 42). A zero LastError means the last attempt
// succeeded or none failed since the row was cleared.
type CertStatus struct {
	Host        string
	LastError   string
	LastErrorAt time.Time
	// Attempts counts consecutive failed attempts since the last success.
	Attempts int
	// AdoptedFrom names the agent and path an adopted certificate came from.
	AdoptedFrom string
}

// RecordCertFailure stores err as the host's last failure and counts the
// attempt. It keeps AdoptedFrom: a failed renewal does not replace the cert.
func (d *DB) RecordCertFailure(host, msg string, at time.Time) error {
	if host == "" {
		return fmt.Errorf("cert status needs a host")
	}
	_, err := d.sql.Exec(`
		INSERT INTO cert_status (host, last_error, last_error_at, attempts, updated_at)
		VALUES (?, ?, ?, 1, datetime('now'))
		ON CONFLICT(host) DO UPDATE SET
			last_error = excluded.last_error,
			last_error_at = excluded.last_error_at,
			attempts = cert_status.attempts + 1,
			updated_at = excluded.updated_at`,
		host, msg, at.UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("recording cert failure for %q: %w", host, err)
	}
	d.certChanged(host)
	return nil
}

// ClearCertStatus forgets the host's last failure and adoption origin after a
// certificate was issued for it. Missing rows are a no-op.
func (d *DB) ClearCertStatus(host string) error {
	if res, err := d.sql.Exec("DELETE FROM cert_status WHERE host = ?", host); err != nil {
		return fmt.Errorf("clearing cert status for %q: %w", host, err)
	} else if rowsChanged(res) {
		d.certChanged(host)
	}
	return nil
}

// SetCertOrigin records where the host's current certificate came from after
// an import ("" for an upload) or an adoption from an agent's disk, and clears
// any earlier failure because a working certificate is now on file.
func (d *DB) SetCertOrigin(host, adoptedFrom string) error {
	_, err := d.sql.Exec(`
		INSERT INTO cert_status (host, adopted_from, updated_at)
		VALUES (?, ?, datetime('now'))
		ON CONFLICT(host) DO UPDATE SET
			last_error = '',
			last_error_at = '',
			attempts = 0,
			adopted_from = excluded.adopted_from,
			updated_at = excluded.updated_at`,
		host, adoptedFrom)
	if err != nil {
		return fmt.Errorf("recording cert origin for %q: %w", host, err)
	}
	d.certChanged(host)
	return nil
}

// ListCertStatus returns every recorded cert status keyed by host.
func (d *DB) ListCertStatus() (map[string]CertStatus, error) {
	rows, err := d.read.Query(`SELECT host, last_error, last_error_at, attempts, adopted_from FROM cert_status`)
	if err != nil {
		return nil, fmt.Errorf("listing cert status: %w", err)
	}
	defer rows.Close()
	out := map[string]CertStatus{}
	for rows.Next() {
		var s CertStatus
		var at string
		if err := rows.Scan(&s.Host, &s.LastError, &at, &s.Attempts, &s.AdoptedFrom); err != nil {
			return nil, fmt.Errorf("scanning cert status: %w", err)
		}
		if at != "" {
			s.LastErrorAt, _ = time.Parse(time.RFC3339, at)
		}
		out[s.Host] = s
	}
	return out, rows.Err()
}

// ListCertificateMeta returns all stored certificates without decrypting
// their private keys. For read-only views that never need the key.
func (d *DB) ListCertificateMeta() ([]models.Certificate, error) {
	rows, err := d.read.Query(`
		SELECT id, host, names, is_wildcard, cert_pem, issued_at, expires_at, updated_at, source
		FROM certificates ORDER BY host`)
	if err != nil {
		return nil, fmt.Errorf("listing certificates: %w", err)
	}
	defer rows.Close()
	var certs []models.Certificate
	for rows.Next() {
		var (
			c                              models.Certificate
			names                          string
			wild                           int
			issuedAt, expiresAt, updatedAt string
		)
		if err := rows.Scan(&c.ID, &c.Host, &names, &wild, &c.CertPEM, &issuedAt, &expiresAt, &updatedAt, &c.Source); err != nil {
			return nil, fmt.Errorf("scanning certificate: %w", err)
		}
		c.IsWildcard = wild != 0
		if err := json.Unmarshal([]byte(names), &c.Names); err != nil {
			return nil, fmt.Errorf("unmarshaling certificate names: %w", err)
		}
		c.IssuedAt, _ = time.Parse(time.RFC3339, issuedAt)
		if expiresAt != "" {
			c.ExpiresAt, _ = time.Parse(time.RFC3339, expiresAt)
		}
		c.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

// ErrCertNotImported rejects keeping a certificate that NurProxy issued itself:
// only an uploaded or adopted certificate can be exempted from renewal.
var ErrCertNotImported = errors.New("certificate was not uploaded or adopted")

// SetCertKeepImported marks the imported certificate stored for host as kept
// (central renewal leaves it alone) or releases it back to renewal. It returns
// ErrCertNotFound without a row and ErrCertNotImported for an ACME certificate.
func (d *DB) SetCertKeepImported(host string, keep bool) error {
	v := 0
	if keep {
		v = 1
	}
	res, err := d.sql.Exec(`UPDATE certificates SET keep_imported = ?, updated_at = ? WHERE host = ? AND source = ?`,
		v, time.Now().UTC().Format(time.RFC3339), host, models.CertSourceImported)
	if err != nil {
		return fmt.Errorf("updating keep flag for %q: %w", host, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		d.certChanged(host)
		return nil
	}
	var source string
	switch err := d.read.QueryRow("SELECT source FROM certificates WHERE host = ?", host).Scan(&source); {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("%w: %s", ErrCertNotFound, host)
	case err != nil:
		return fmt.Errorf("reading certificate %q: %w", host, err)
	}
	return ErrCertNotImported
}

// KeptImportedHosts returns the hosts whose imported certificate the operator
// keeps; central renewal skips them.
func (d *DB) KeptImportedHosts() (map[string]bool, error) {
	rows, err := d.read.Query(`SELECT host FROM certificates WHERE keep_imported = 1 AND source = ?`, models.CertSourceImported)
	if err != nil {
		return nil, fmt.Errorf("listing kept certificates: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, fmt.Errorf("scanning kept certificate: %w", err)
		}
		out[host] = true
	}
	return out, rows.Err()
}
