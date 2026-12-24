package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Providers that keep record sets (RFC 2136, Hetzner, deSEC, PowerDNS) use
// rrset ids, which contain the record's value: changing the value gives the
// record another id. Every path that changes a record's content therefore
// stores the new content first, with the id it has, and then reads the new id
// back (rereadRecordID) and stores that. When the second step did not happen,
// the stored id is stale, and the record is found again by name, type and the
// stored content (ownRecord). Providers with ids of their own (Cloudflare)
// never get here: an id they do not know any more means the record is gone.

// ownRef is a DNS record as NurProxy stored it.
type ownRef struct {
	id         string
	fqdn       string
	recordType string
	content    string // last written or adopted, "" when unknown
}

// errContentUnknown is returned by deleteOwnRecord for a record set value whose
// content was never stored: nothing proves that the value is NurProxy's.
var errContentUnknown = errors.New("the content NurProxy wrote is not known")

// recordHeldError is returned by deleteOwnRecord when something else holds the
// record.
type recordHeldError struct{ id, why string }

func (e *recordHeldError) Error() string { return "record " + e.id + " is held: " + e.why }

// ownRecord returns the record ref stands for among recs, the records at its
// name, or nil. With an rrset id the stored content decides: a record that has
// the id but another content is one somebody else put there after the id went
// stale, and the record with the content is the one looked for.
func ownRecord(recs []provider.Record, ref ownRef) *provider.Record {
	i := slices.IndexFunc(recs, func(rec provider.Record) bool { return rec.ID == ref.id })
	if !db.IsRecordSetID(ref.id) || ref.content == "" {
		if i < 0 {
			return nil
		}
		return &recs[i]
	}
	if i >= 0 && sameRecordContent(recs[i].Content, ref.content) {
		return &recs[i]
	}
	id, err := rrset.Parse(ref.id)
	if err != nil || !strings.EqualFold(id.Type, ref.recordType) || !sameRecordContent(id.Name, ref.fqdn) {
		return nil
	}
	return matchingRecord(recs, ref.recordType, ref.content)
}

// readOwnRecord reads the record ref stands for, under its current id when the
// stored one went stale. The error is provider.ErrRecordNotFound when there is
// none; whatever else is at the name is not NurProxy's.
func readOwnRecord(ctx context.Context, p provider.Provider, cfg json.RawMessage, ref ownRef) (*provider.Record, error) {
	rec, err := p.GetRecord(ctx, cfg, ref.id)
	if !db.IsRecordSetID(ref.id) || ref.content == "" || (err != nil && !errors.Is(err, provider.ErrRecordNotFound)) {
		return rec, err
	}
	if err == nil && sameRecordContent(rec.Content, ref.content) {
		return rec, nil
	}
	recs, err := lookupRecordsByName(ctx, p, cfg, ref.fqdn)
	if err != nil {
		return nil, fmt.Errorf("looking for the record by name: %w", err)
	}
	found := ownRecord(recs, ref)
	if found == nil {
		return nil, provider.ErrRecordNotFound
	}
	log.Printf("reconciler: %s record %s at %s is now %s, found by the content last written", ref.recordType, ref.id, ref.fqdn, found.ID)
	return found, nil
}

// rereadRecordID returns the id of the recordType record at fqdn that holds
// content, or "" when there is none. oldID is the id before the update; an id
// that does not depend on the content is returned without asking the provider.
func rereadRecordID(ctx context.Context, p provider.Provider, cfg json.RawMessage, oldID, fqdn, recordType, content string) (string, error) {
	if !db.IsRecordSetID(oldID) {
		return oldID, nil
	}
	recs, err := lookupRecordsByName(ctx, p, cfg, fqdn)
	if err != nil {
		return "", err
	}
	if m := matchingRecord(recs, recordType, content); m != nil {
		return m.ID, nil
	}
	return "", nil
}

// deleteOwnRecord deletes the record ref, which NurProxy created, and returns
// the id it used. A record set value is only deleted when its content is
// stored (errContentUnknown otherwise) and present at the name; it is read
// first, since DeleteRecord may report success for a value that is not there
// (RFC 2136 does). holder, when not nil, says who else holds that value; then
// it stays and a *recordHeldError is returned.
func deleteOwnRecord(ctx context.Context, p provider.Provider, cfg json.RawMessage, ref ownRef, holder func(id string) (string, error)) (string, error) {
	id := ref.id
	if db.IsRecordSetID(id) {
		if ref.content == "" {
			return id, errContentUnknown
		}
		rec, err := readOwnRecord(ctx, p, cfg, ref)
		if errors.Is(err, provider.ErrRecordNotFound) {
			return id, err
		}
		if err != nil {
			return id, fmt.Errorf("reading the record before deleting it: %w", err)
		}
		id = rec.ID
		if holder != nil {
			why, err := holder(id)
			if err != nil {
				return id, err
			}
			if why != "" {
				return id, &recordHeldError{id, why}
			}
		}
	}
	return id, p.DeleteRecord(ctx, cfg, id)
}

// leftUnknownDetail is the audit text for a record errContentUnknown kept.
func leftUnknownDetail(recordType, id, fqdn string) string {
	return fmt.Sprintf("kept %s record %s at %s: NurProxy has not stored what it wrote there, so it cannot tell whether the record is still its own; delete it at the provider if it is no longer needed", recordType, id, fqdn)
}

// refreshQueuedAnchors brings the ids of a's own anchor records waiting for
// cleanup at its current name up to date, given the records there, so an agent
// that is back at an old name takes its record back although the queued id went
// stale before the rename.
func (r *Reconciler) refreshQueuedAnchors(a *models.Agent, zoneID, recordType string, recs []provider.Record) error {
	cleanups, err := r.db.ListAgentAnchorCleanups()
	if err != nil {
		return err
	}
	for i := range cleanups {
		c := &cleanups[i]
		if !c.Owned || c.AgentID != a.ID || c.ZoneID != zoneID || c.RecordType != recordType || !sameRecordContent(c.FQDN, a.FQDN) {
			continue
		}
		if rec := ownRecord(recs, ownRef{c.RecordID, c.FQDN, c.RecordType, c.Content}); rec != nil && rec.ID != c.RecordID {
			if err := r.db.SetAgentAnchorCleanupRecordID(c.ID, rec.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// refreshQueuedDomainRecords is refreshQueuedAnchors for the records dom
// released by a rename or zone move. Rows of another provider zone, where the
// same name is another record, are left alone.
func (r *Reconciler) refreshQueuedDomainRecords(dom *models.Domain, fqdn, recordType string, recs []provider.Record) error {
	cleanups, err := r.db.ListDomainDNSCleanups()
	if err != nil || len(cleanups) == 0 {
		return err
	}
	zone, err := r.db.GetZone(dom.ZoneID)
	if err != nil {
		return err
	}
	for i := range cleanups {
		c := &cleanups[i]
		sameZone := c.ZoneID == zone.ID || (c.ZoneExternalID != "" && c.ZoneExternalID == zone.ExternalID)
		if !sameZone || !c.Owned || c.Deleted || c.DomainID != dom.ID || !sameRecordContent(c.FQDN, fqdn) {
			continue
		}
		if rec := ownRecord(recs, ownRef{c.RecordID, c.FQDN, recordType, c.Content}); rec != nil && rec.ID != c.RecordID {
			if err := r.db.SetDomainDNSCleanupRecordID(c.ID, rec.ID); err != nil {
				return err
			}
		}
	}
	return nil
}
