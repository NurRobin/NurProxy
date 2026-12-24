package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/NurRobin/NurProxy/internal/provider/rrset"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Every DNS record NurProxy remembers (an agent's anchors, a domain's CNAME,
// apex records and the two cleanup queues) is stored as id, ownership and the
// content last written or adopted, always in one write. On providers with
// record sets the id contains the content, so an id stored before an update no
// longer names the record; the content does.

// CanonicalRecordContent is the form record contents are stored and compared
// in: addresses in their canonical text form, host names in lower case without
// a trailing dot.
func CanonicalRecordContent(content string) string {
	content = strings.TrimSpace(content)
	if addr, err := netip.ParseAddr(content); err == nil {
		return addr.String()
	}
	return rrset.CanonicalName(content)
}

// IsRecordSetID reports whether a record id contains the record's content.
func IsRecordSetID(id string) bool {
	_, err := rrset.Parse(id)
	return err == nil
}

// queueMatch is the condition, and its arguments, under which a cleanup row
// with the id recordID stands for the record holding content. With a record
// set id, a row of another content only has that id because it went stale.
func queueMatch(recordID, content string) (string, []any) {
	if !IsRecordSetID(recordID) {
		return `record_id = ?`, []any{recordID}
	}
	return `record_id = ? AND content IN ('', ?)`, []any{recordID, CanonicalRecordContent(content)}
}

// queuedOwnership is the ownership a record taken out of a cleanup queue
// keeps. A record set row without content does not prove any.
func queuedOwnership(recordID string, owned int, rowContent string) bool {
	return owned != 0 && (rowContent != "" || !IsRecordSetID(recordID))
}

// queuedRecord is a row of either cleanup queue that may stand for a record.
type queuedRecord struct {
	id                                        int64
	owned                                     int
	content, zoneID, providerID, zoneExternal string
}

// scanQueuedRecords reads and closes rows of id, owned, content, zone_id,
// provider_id and zone_external_id.
func scanQueuedRecords(rows *sql.Rows) ([]queuedRecord, error) {
	defer rows.Close()
	var out []queuedRecord
	for rows.Next() {
		var c queuedRecord
		if err := rows.Scan(&c.id, &c.owned, &c.content, &c.zoneID, &c.providerID, &c.zoneExternal); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// firstInZone returns the first of rows whose record recordID is the one in
// zoneID, or nil. An id that is not a record set id is unique by itself, so
// the caller's query decides.
func (d *DB) firstInZone(q queryRower, rows []queuedRecord, recordID, zoneID string) (*queuedRecord, error) {
	for i := range rows {
		c := &rows[i]
		if !IsRecordSetID(recordID) {
			return c, nil
		}
		same, err := d.sameProviderZone(q, zoneID, c.zoneID, c.providerID, c.zoneExternal)
		if err != nil {
			return nil, err
		}
		if same {
			return c, nil
		}
	}
	return nil, nil
}

// disownQueuedTx marks cleanup rows for the record at fqdn holding content as
// not created by NurProxy, because that record is being stored as adopted. A
// record set holds a value only once, so a row that still claims the value
// (under an id that went stale) would delete the adopted record later.
func disownQueuedTx(tx *sql.Tx, zoneID, fqdn, recordID, content string) error {
	content = CanonicalRecordContent(content)
	if content == "" || !IsRecordSetID(recordID) {
		return nil
	}
	var externalID string
	err := tx.QueryRow(`SELECT external_id FROM zones WHERE id = ?`, zoneID).Scan(&externalID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("reading zone %s: %w", zoneID, err)
	}
	for _, table := range []string{"agent_anchor_cleanups", "domain_dns_cleanups"} {
		if _, err := tx.Exec(`UPDATE `+table+` SET owned = 0
			WHERE owned = 1 AND lower(fqdn) = ? AND content = ?
			  AND (zone_id = ? OR (zone_external_id != '' AND zone_external_id = ?))`,
			rrset.CanonicalName(fqdn), content, zoneID, externalID); err != nil {
			return fmt.Errorf("disowning queued records at %s: %w", fqdn, err)
		}
	}
	return nil
}

// domainFQDNTx returns the name of a domain with subdomain in zoneID.
func domainFQDNTx(tx *sql.Tx, zoneID, subdomain string) (string, error) {
	var zone string
	if err := tx.QueryRow(`SELECT name FROM zones WHERE id = ?`, zoneID).Scan(&zone); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("reading zone %s: %w", zoneID, err)
	}
	return models.Domain{Subdomain: subdomain}.FQDN(zone), nil
}

// RecordHolder says who else holds the record recordID, or the record at fqdn
// with content, in the provider zone of zoneID or zoneExternalID: an agent, a
// domain or an apex domain that uses it, or a cleanup row that knows it as not
// created by NurProxy. "" means nobody. The cleanups ask before they delete a
// record of a record set.
func (d *DB) RecordHolder(recordID, fqdn, content, zoneID, zoneExternalID string) (string, error) {
	var holder string
	err := d.read.QueryRow(`
		WITH held(who, record_id, zone_id, fqdn, content) AS (
			SELECT 'it is the anchor record of agent ' || name, dns_record_id, dns_record_zone_id, fqdn, dns_record_content
			FROM agents WHERE dns_record_id != ''
			UNION ALL
			SELECT 'it is the anchor record of agent ' || name, dns_record_id6, dns_record_zone_id6, fqdn, dns_record_content6
			FROM agents WHERE dns_record_id6 != ''
			UNION ALL
			SELECT 'domain ' || d.id || ' uses it', d.dns_record_id, d.zone_id,
				CASE d.subdomain WHEN '@' THEN z.name ELSE d.subdomain || '.' || z.name END, d.dns_record_content
			FROM domains d JOIN zones z ON z.id = d.zone_id WHERE d.dns_record_id != ''
			UNION ALL
			SELECT 'an apex domain uses it as its address record', r.record_id, d.zone_id, z.name, r.content
			FROM domain_apex_records r JOIN domains d ON d.id = r.domain_id JOIN zones z ON z.id = d.zone_id
			UNION ALL
			SELECT 'NurProxy did not create it', record_id, zone_id, fqdn, content
			FROM agent_anchor_cleanups WHERE owned = 0
			UNION ALL
			SELECT 'NurProxy did not create it', record_id, zone_id, fqdn, content
			FROM domain_dns_cleanups WHERE owned = 0 AND deleted = 0
		)
		SELECT h.who FROM held h LEFT JOIN zones z ON z.id = h.zone_id
		WHERE (h.record_id = ? OR (h.content != '' AND h.content = ? AND lower(h.fqdn) = ?))
		  AND (h.zone_id = '' OR ? = '' OR h.zone_id = ? OR (? != '' AND z.external_id = ?))
		LIMIT 1`,
		recordID, CanonicalRecordContent(content), rrset.CanonicalName(fqdn),
		zoneID, zoneID, zoneExternalID, zoneExternalID).Scan(&holder)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("checking who holds record %s: %w", recordID, err)
	}
	return holder, nil
}
