package db

import (
	"database/sql"
	"fmt"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ListDomainApexRecords returns the address records stored for one apex
// domain, A before AAAA.
func (d *DB) ListDomainApexRecords(domainID int64) ([]models.DomainApexRecord, error) {
	all, err := d.listApexRecords(`WHERE domain_id = ?`, domainID)
	if err != nil {
		return nil, err
	}
	return all[domainID], nil
}

// AllDomainApexRecords returns every stored apex address record by domain.
func (d *DB) AllDomainApexRecords() (map[int64][]models.DomainApexRecord, error) {
	return d.listApexRecords(``)
}

func (d *DB) listApexRecords(where string, args ...any) (map[int64][]models.DomainApexRecord, error) {
	rows, err := d.read.Query(`SELECT domain_id, type, record_id, managed FROM domain_apex_records `+where+` ORDER BY domain_id, type`, args...)
	if err != nil {
		return nil, fmt.Errorf("listing apex records: %w", err)
	}
	defer rows.Close()
	out := map[int64][]models.DomainApexRecord{}
	for rows.Next() {
		var id int64
		var rec models.DomainApexRecord
		var managed int
		if err := rows.Scan(&id, &rec.Type, &rec.RecordID, &managed); err != nil {
			return nil, fmt.Errorf("scanning apex record: %w", err)
		}
		rec.Managed = managed != 0
		out[id] = append(out[id], rec)
	}
	return out, rows.Err()
}

// FillDomainApexRecords sets ApexRecords on each domain.
func (d *DB) FillDomainApexRecords(doms []models.Domain) error {
	if len(doms) == 0 {
		return nil
	}
	all, err := d.AllDomainApexRecords()
	if err != nil {
		return err
	}
	for i := range doms {
		doms[i].ApexRecords = all[doms[i].ID]
	}
	return nil
}

// SetDomainApexRecordIfNamed stores the record of one family the reconciler
// created or found at the apex for the domain, but only while the domain
// still has the subdomain and zone it was resolved for. Otherwise nothing is
// written and ErrDomainRenamed is returned.
func (d *DB) SetDomainApexRecordIfNamed(domainID int64, subdomain, zoneID, recordType, recordID string, managed bool) error {
	return setApexRecordTx(d.sql, domainID, subdomain, zoneID, recordType, recordID, managed)
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func setApexRecordTx(x execer, domainID int64, subdomain, zoneID, recordType, recordID string, managed bool) error {
	res, err := x.Exec(`
		INSERT INTO domain_apex_records (domain_id, type, record_id, managed)
		SELECT id, ?, ?, ? FROM domains WHERE id = ? AND subdomain = ? AND zone_id = ?
		ON CONFLICT(domain_id, type) DO UPDATE SET record_id = excluded.record_id, managed = excluded.managed`,
		recordType, recordID, boolToInt(managed), domainID, subdomain, zoneID)
	if err != nil {
		return fmt.Errorf("storing %s apex record of domain %d: %w", recordType, domainID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrDomainRenamed
	}
	return nil
}

// AdoptDomainApexRecord stores an existing record found at the apex as the
// domain's record of that family. A record still queued for cleanup (the
// domain came back to the apex before it was deleted) leaves the queue and
// keeps the ownership it had; any other record is stored with managed. It
// returns the ownership stored, or ErrDomainRenamed with nothing changed.
func (d *DB) AdoptDomainApexRecord(domainID int64, subdomain, zoneID, recordType, recordID string, managed bool) (bool, error) {
	tx, err := d.sql.Begin()
	if err != nil {
		return false, fmt.Errorf("beginning apex record adopt: %w", err)
	}
	defer tx.Rollback()
	queuedID, owned, queued, err := queuedDomainRecord(tx, recordID, zoneID)
	if err != nil {
		return false, err
	}
	if queued {
		if _, err := tx.Exec(`DELETE FROM domain_dns_cleanups WHERE id = ?`, queuedID); err != nil {
			return false, fmt.Errorf("reclaiming queued DNS record: %w", err)
		}
		managed = owned
	}
	if err := setApexRecordTx(tx, domainID, subdomain, zoneID, recordType, recordID, managed); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing apex record adopt: %w", err)
	}
	return managed, nil
}

// DeleteDomainApexRecord forgets the domain's record of one family. The
// caller has deleted it at the provider or decided to leave it there.
func (d *DB) DeleteDomainApexRecord(domainID int64, recordType string) error {
	if _, err := d.sql.Exec(`DELETE FROM domain_apex_records WHERE domain_id = ? AND type = ?`, domainID, recordType); err != nil {
		return fmt.Errorf("removing %s apex record of domain %d: %w", recordType, domainID, err)
	}
	return nil
}

// releaseApexRecordsTx queues the apex records of a domain that leaves the
// apex or its zone, like releaseRenamedDomainRecordTx does for the CNAME, and
// drops them from the domain.
func releaseApexRecordsTx(tx *sql.Tx, domainID int64, oldFQDN, zoneID, providerID, zoneExternalID string) error {
	rows, err := tx.Query(`SELECT record_id, managed FROM domain_apex_records WHERE domain_id = ?`, domainID)
	if err != nil {
		return fmt.Errorf("reading apex records of domain %d: %w", domainID, err)
	}
	var queue []DomainDNSCleanup
	for rows.Next() {
		var recordID string
		var managed int
		if err := rows.Scan(&recordID, &managed); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scanning apex record: %w", err)
		}
		queue = append(queue, DomainDNSCleanup{
			DomainID: domainID, FQDN: oldFQDN, RecordID: recordID, Owned: managed != 0,
			ZoneID: zoneID, ProviderID: providerID, ZoneExternalID: zoneExternalID,
		})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading apex records of domain %d: %w", domainID, err)
	}
	for _, c := range queue {
		if err := queueDomainRecordTx(tx, c); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM domain_apex_records WHERE domain_id = ?`, domainID); err != nil {
		return fmt.Errorf("releasing apex records of domain %d: %w", domainID, err)
	}
	return nil
}
