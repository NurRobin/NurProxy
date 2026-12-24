package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// defaultDomainDNSCleanupMaxWait bounds how long an old domain record waits for
// the record at the new name. After a rename the old name has no route on the
// agent any more, so a new name that cannot be created (a DNS conflict the
// operator has to resolve) must not keep the old record alive forever.
const defaultDomainDNSCleanupMaxWait = time.Hour

// runDomainDNSPhases reads what renamed domains need from their old records,
// converges every domain's record, then deletes records released by renames
// and zone moves (#151). The cleanup runs last, so the record at the new name
// has had its chance to be created and a record taken back has left the queue.
//
// It holds no lock across domains: the failover timer and API-triggered passes
// run in between, and the locks per domain and per name (domainDNSLock,
// dnsNameLock) keep them apart where they meet.
func (r *Reconciler) runDomainDNSPhases(ctx context.Context) {
	r.snapshotDomainDNSCleanups(ctx, 0)
	if err := r.reconcileDNS(ctx); err != nil {
		log.Printf("reconciler: DNS phase failed: %v", err)
	}
	if err := r.cleanupDomainDNS(ctx, 0); err != nil {
		log.Printf("reconciler: domain DNS cleanup phase failed: %v", err)
	}
}

// immediateDNSPassTimeout bounds an API-triggered DNS pass. It starts once the
// pass holds the domain's DNS lock, so time spent waiting never expires it.
const immediateDNSPassTimeout = 2 * time.Minute

// immediateDNSPassRetries and immediateDNSPassRetry bound how long an
// API-triggered pass keeps trying for the domain's DNS lock before it leaves the
// domain to the next cycle. Variables so tests can shorten them.
var (
	immediateDNSPassRetries = 10
	immediateDNSPassRetry   = time.Second
)

// ReconcileDomainDNSNow runs the domain DNS phases for one domain at once. The
// API calls it after a rename or zone move, so the new name gets its record
// without waiting up to a full cycle while the old vhost is already gone.
// It reads the records at the provider even when a drift check is not due yet
// (idleChecks): someone asked for it.
// While another pass holds the domain's DNS lock it tries again every
// immediateDNSPassRetry: that pass may work from what the domain was before
// the change. After immediateDNSPassRetries it leaves the domain to the next cycle.
// It blocks while it waits; the API runs it in a goroutine.
func (r *Reconciler) ReconcileDomainDNSNow(domainID int64) {
	r.idle.forget(domainCheckKey(domainID))
	if cleanups, err := r.db.ListDomainDNSCleanups(); err != nil {
		log.Printf("reconciler: cannot list domain DNS cleanups: %v", err)
	} else {
		for i := range cleanups {
			if cleanups[i].DomainID == domainID {
				r.idle.forget(domainCleanupCheckKey(cleanups[i].ID))
			}
		}
	}
	for range immediateDNSPassRetries {
		if r.reconcileDomainDNSNow(domainID) {
			return
		}
		time.Sleep(immediateDNSPassRetry)
	}
	if !r.reconcileDomainDNSNow(domainID) {
		log.Printf("reconciler: immediate DNS pass for domain %d skipped: another pass holds its DNS lock; the next cycle covers it", domainID)
	}
}

// reconcileDomainDNSNow is ReconcileDomainDNSNow that reports whether the pass
// ran (false: the domain's DNS lock was held), for callers that retry instead of
// leaving the domain to the next cycle (the failover timer).
func (r *Reconciler) reconcileDomainDNSNow(domainID int64) bool {
	lk := r.domainDNSLock(domainID)
	if !lk.TryLock() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), immediateDNSPassTimeout)
	defer cancel()
	func() {
		defer lk.Unlock()
		r.snapshotDomainDNSCleanups(ctx, domainID)
		r.reconcileDomainDNSLocked(ctx, domainID)
	}()
	if err := r.cleanupDomainDNS(ctx, domainID); err != nil {
		log.Printf("reconciler: immediate DNS cleanup for domain %d failed: %v", domainID, err)
	}
	return true
}

// snapshotDomainDNSCleanups reads, once per queued record, the proxy state the
// record at the new name inherits. Only providers that can proxy are asked; a
// record that is gone, or whose provider is gone, counts as not proxied. A
// read error leaves the snapshot empty for the next cycle and is recorded on
// the row, so it shows in health. domainID limits it to one domain's rows (0:
// all).
func (r *Reconciler) snapshotDomainDNSCleanups(ctx context.Context, domainID int64) {
	cleanups, err := r.db.ListDomainDNSCleanups()
	if err != nil {
		log.Printf("reconciler: cannot list domain DNS cleanups: %v", err)
		return
	}
	for i := range cleanups {
		c := &cleanups[i]
		if c.Proxied != nil || (domainID != 0 && c.DomainID != domainID) {
			continue
		}
		proxied, rErr := r.readReleasedProxied(ctx, c)
		if rErr != nil {
			log.Printf("reconciler: cannot read the proxy state of old record %s at %s, retrying next cycle: %v", c.RecordID, c.FQDN, rErr)
			if fErr := r.db.RecordDomainDNSCleanupFailure(c.ID, "reading proxy state: "+rErr.Error()); fErr != nil {
				log.Printf("reconciler: %v", fErr)
			}
			continue
		}
		if sErr := r.db.SetDomainDNSCleanupProxied(c.ID, proxied); sErr != nil {
			log.Printf("reconciler: %v", sErr)
		}
	}
}

func (r *Reconciler) readReleasedProxied(ctx context.Context, c *db.DomainDNSCleanup) (bool, error) {
	oldProvider, oldConfig, err := r.resolveDomainCleanupProvider(c)
	if err != nil {
		log.Printf("reconciler: provider of old record %s at %s unresolvable, not inheriting its proxy state: %v", c.RecordID, c.FQDN, err)
		return false, nil
	}
	if !oldProvider.Info().SupportsProxied {
		return false, nil
	}
	rec, err := oldProvider.GetRecord(ctx, oldConfig, c.RecordID)
	switch {
	case err == nil:
		return rec.Proxied, nil
	case errors.Is(err, provider.ErrRecordNotFound):
		return false, nil
	default:
		return false, err
	}
}

// newRecordProxied is the proxy state for a record the reconciler is about to
// create for dom: the operator's explicit setting if there is one, else the
// snapshot of the record the domain released by its last rename or zone move
// (when the new zone can proxy at all), else DNS-only. A non-empty wait means
// the snapshot is not read yet and the create should wait for it, at most for
// the cleanup wait bound.
func (r *Reconciler) newRecordProxied(dom *models.Domain, newProvider provider.Provider) (proxied bool, wait string) {
	if dom.Proxied != nil {
		return *dom.Proxied, ""
	}
	if !newProvider.Info().SupportsProxied {
		return false, ""
	}
	c, err := r.db.LatestDomainDNSCleanup(dom.ID)
	if err != nil {
		return false, fmt.Sprintf("cannot read the DNS cleanup queue: %v", err)
	}
	if c == nil {
		return false, ""
	}
	if c.Proxied != nil {
		return *c.Proxied, ""
	}
	if time.Now().UTC().After(c.CreatedAt.Add(r.domainDNSCleanupMaxWait)) {
		log.Printf("reconciler: proxy state of old record %s at %s still unknown after %s, creating the new record DNS-only", c.RecordID, c.FQDN, r.domainDNSCleanupMaxWait)
		return false, ""
	}
	return false, fmt.Sprintf("the proxy state of the old record %s at %s has not been read yet", c.RecordID, c.FQDN)
}

// cleanupAction is what the cleanup phase does with one queued record.
type cleanupAction int

const (
	cleanupWait   cleanupAction = iota // keep the row, look again next cycle
	cleanupDrop                        // leave the record at the provider, drop the row
	cleanupDelete                      // delete the record at the provider
	cleanupForget                      // record already deleted; drop the row quietly
)

// ownStillWaiting reports whether the row's domain still exists and has no
// record at its new name, so the row's proxied snapshot is still needed.
func (s *cleanupScope) ownStillWaiting(c *db.DomainDNSCleanup) bool {
	own, ok := s.byID[c.DomainID]
	return ok && own.Status != models.DomainStatusDeleting && !s.hasRecord(own) && !own.CertOnly
}

// hasRecord reports whether the domain has a record at its name: its CNAME,
// or the address records of an apex domain (REQ-778).
func (s *cleanupScope) hasRecord(d *models.Domain) bool {
	return d.DNSRecordID != "" || len(s.apex[d.ID]) > 0
}

// holds reports whether the domain holds the record with this id.
func (s *cleanupScope) holds(d *models.Domain, recordID string) bool {
	if d.DNSRecordID == recordID {
		return true
	}
	for _, rec := range s.apex[d.ID] {
		if rec.RecordID == recordID {
			return true
		}
	}
	return false
}

// recordIDs names the records the domain holds, for messages.
func (s *cleanupScope) recordIDs(d *models.Domain) string {
	if d.DNSRecordID != "" {
		return d.DNSRecordID
	}
	ids := make([]string, 0, len(s.apex[d.ID]))
	for _, rec := range s.apex[d.ID] {
		ids = append(ids, rec.RecordID)
	}
	return strings.Join(ids, ", ")
}

// cleanupScope is the domain state one cleanup pass decides against.
type cleanupScope struct {
	domains []models.Domain
	byID    map[int64]*models.Domain
	zones   map[string]models.Zone
	// apex are the address records of apex domains, by domain.
	apex map[int64][]models.DomainApexRecord
	// agents are read for their anchors (anchorUses).
	agents []models.Agent
	now    time.Time
}

func (r *Reconciler) loadCleanupScope() (*cleanupScope, error) {
	domains, err := r.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, fmt.Errorf("listing domains: %w", err)
	}
	zones, err := r.db.ListZones()
	if err != nil {
		return nil, fmt.Errorf("listing zones: %w", err)
	}
	apex, err := r.db.AllDomainApexRecords()
	if err != nil {
		return nil, fmt.Errorf("listing apex records: %w", err)
	}
	agents, err := r.db.ListAgentsBrief()
	if err != nil {
		return nil, fmt.Errorf("listing agents: %w", err)
	}
	s := &cleanupScope{domains: domains, byID: make(map[int64]*models.Domain, len(domains)),
		zones: make(map[string]models.Zone, len(zones)), apex: apex, agents: agents, now: time.Now().UTC()}
	for i := range domains {
		s.byID[domains[i].ID] = &domains[i]
	}
	for _, z := range zones {
		s.zones[z.ID] = z
	}
	return s, nil
}

// sameProviderZone reports whether a domain's zone row stands for the provider
// zone the record lives in: the same row, or another row (possibly of another
// provider row) for the same external zone. Record ids are only unique there.
func (s *cleanupScope) sameProviderZone(zoneID string, c *db.DomainDNSCleanup) bool {
	if zoneID == c.ZoneID {
		return true
	}
	z, ok := s.zones[zoneID]
	return ok && c.ZoneExternalID != "" && z.ExternalID == c.ZoneExternalID
}

// anchorUses returns why the released record belongs to an agent's anchor
// and must stay: it is an agent's stored anchor record in the same provider
// zone, or it sits at a name an agent uses as its FQDN (an apex domain that
// left a zone named like an agent). "" means no anchor uses it. Only an
// adopted agent (offline or failing included) holds its name: a pending one
// has no anchor records yet, and anyone can register one, so its FQDN must
// not keep a record standing.
func (s *cleanupScope) anchorUses(c *db.DomainDNSCleanup) string {
	for i := range s.agents {
		a := &s.agents[i]
		if a.Status != models.AgentStatusPending && sameRecordContent(a.FQDN, c.FQDN) {
			return fmt.Sprintf("record %s at %s left in place: agent %s uses that name for its anchor records", c.RecordID, c.FQDN, a.Name)
		}
		for _, anchor := range []struct{ id, zone string }{{a.DNSRecordID, a.DNSRecordZoneID}, {a.DNSRecordID6, a.DNSRecordZoneID6}} {
			if anchor.id == c.RecordID && (anchor.zone == "" || s.sameProviderZone(anchor.zone, c)) {
				return fmt.Sprintf("record %s at %s left in place: it is the anchor record of agent %s", c.RecordID, c.FQDN, a.Name)
			}
		}
	}
	return ""
}

// decide returns what to do with c and why. Nothing is ever deleted that a
// live domain may still use: a record any domain holds (in the same provider
// zone), or a record at a name any domain serves, whatever its zone or
// provider. Owned records otherwise wait for the domain's record at its new
// name (bounded); adopted ones wait too, so their proxy snapshot stays
// available, and are then dropped without touching the provider.
func (s *cleanupScope) decide(c *db.DomainDNSCleanup, maxWait time.Duration) (cleanupAction, string) {
	if c.Deleted {
		if s.ownStillWaiting(c) {
			return cleanupWait, ""
		}
		return cleanupForget, ""
	}
	if why := s.anchorUses(c); why != "" {
		return cleanupDrop, why
	}
	for i := range s.domains {
		d := &s.domains[i]
		if d.Status == models.DomainStatusDeleting {
			continue
		}
		if s.holds(d, c.RecordID) && s.sameProviderZone(d.ZoneID, c) {
			return cleanupDrop, fmt.Sprintf("record %s at %s is in use by domain %d; left in place", c.RecordID, c.FQDN, d.ID)
		}
	}
	for i := range s.domains {
		d := &s.domains[i]
		z, ok := s.zones[d.ZoneID]
		if d.Status == models.DomainStatusDeleting || !ok || !sameRecordContent(d.FQDN(z.Name), c.FQDN) {
			continue
		}
		if d.CertOnly {
			// NurProxy manages no public record for it, so it will never take
			// the record back; the operator owns DNS at this name.
			return cleanupDrop, fmt.Sprintf("cert-only domain %d serves %s; old record %s left in place for the operator", d.ID, c.FQDN, c.RecordID)
		}
		if !s.hasRecord(d) {
			if s.now.Before(c.CreatedAt.Add(maxWait)) {
				return cleanupWait, fmt.Sprintf("domain %d uses %s again and may take the record back", d.ID, c.FQDN)
			}
			return cleanupDrop, fmt.Sprintf("domain %d serves %s but has had no DNS record for %s; old record %s left in place, delete it at the provider if it is no longer needed", d.ID, c.FQDN, maxWait, c.RecordID)
		}
		return cleanupDrop, fmt.Sprintf("domain %d serves %s again (record %s); old record %s left in place, delete it at the provider if it is no longer needed", d.ID, c.FQDN, s.recordIDs(d), c.RecordID)
	}
	if s.ownStillWaiting(c) && s.now.Before(c.CreatedAt.Add(maxWait)) {
		return cleanupWait, "no record at the new name yet"
	}
	if !c.Owned {
		return cleanupDrop, fmt.Sprintf("kept operator-owned record %s at %s (domain renamed)", c.RecordID, c.FQDN)
	}
	return cleanupDelete, ""
}

// reconcileDomainDNSCleanups works through the domain records released by a
// rename or zone move (#151), following the anchor cleanup rules: adopted
// records are never touched at the provider, and owned ones are deleted
// through the provider and zone they were created in. A queue row is removed
// only once the delete succeeded or the record is already gone, so every other
// failure is retried next cycle. Right before deleting, the record is read
// back and left alone if its name or target is no longer what was released.
func (r *Reconciler) reconcileDomainDNSCleanups(ctx context.Context) error {
	return r.cleanupDomainDNS(ctx, 0)
}

// cleanupDomainDNS is reconcileDomainDNSCleanups limited to one domain's rows
// (domainID 0: all rows).
func (r *Reconciler) cleanupDomainDNS(ctx context.Context, domainID int64) error {
	cleanups, err := r.db.ListDomainDNSCleanups()
	if err != nil {
		return fmt.Errorf("listing domain DNS cleanups: %w", err)
	}
	if domainID == 0 {
		known := make(map[string]bool, len(cleanups))
		for i := range cleanups {
			known[domainCleanupCheckKey(cleanups[i].ID)] = true
		}
		r.idle.retain(domainCleanupCheckPrefix, known)
	}
	if len(cleanups) == 0 {
		return nil
	}
	scope, err := r.loadCleanupScope()
	if err != nil {
		return err
	}
	failing := 0
	for i := range cleanups {
		c := &cleanups[i]
		if domainID != 0 && c.DomainID != domainID {
			continue
		}
		// Most rows only wait; that needs no lock and no fresh read.
		if action, why := scope.decide(c, r.domainDNSCleanupMaxWait); action == cleanupWait {
			if why != "" {
				log.Printf("reconciler: keeping old DNS record %s at %s for domain %d: %s", c.RecordID, c.FQDN, c.DomainID, why)
			}
			continue
		}
		ok, cErr := r.cleanupDomainRecord(ctx, c.ID, c.FQDN)
		if cErr != nil {
			return cErr
		}
		if !ok {
			failing++
		}
	}
	if failing > 0 {
		log.Printf("reconciler: %d old domain DNS record deletion(s) failing, retrying next cycle", failing)
	}
	return nil
}

// cleanupDomainRecord carries out the cleanup of the queue row id, a record at
// fqdn, under the lock of that name and from a fresh read: a domain may have
// taken the name or the record meanwhile, or another pass finished the row. ok
// is false when the record could not be deleted; a delete the provider rejected
// before and that is not due again yet (idleChecks) is left for a later cycle.
func (r *Reconciler) cleanupDomainRecord(ctx context.Context, id int64, fqdn string) (ok bool, err error) {
	name := r.dnsNameLock(fqdn)
	name.Lock()
	defer name.Unlock()
	rows, err := r.db.ListDomainDNSCleanups()
	if err != nil {
		return false, fmt.Errorf("listing domain DNS cleanups: %w", err)
	}
	at := slices.IndexFunc(rows, func(row db.DomainDNSCleanup) bool { return row.ID == id })
	if at < 0 {
		return true, nil
	}
	c := &rows[at]
	scope, err := r.loadCleanupScope()
	if err != nil {
		return false, err
	}
	entityID := fmt.Sprintf("%d", c.DomainID)
	action, why := scope.decide(c, r.domainDNSCleanupMaxWait)
	switch action {
	case cleanupWait:
		return true, nil
	case cleanupForget:
		r.removeDomainDNSCleanup(c)
		return true, nil
	case cleanupDrop:
		auditAction := "dns_left_in_use"
		if !c.Owned {
			auditAction = "dns_left_adopted"
		}
		r.auditDNS("domain", entityID, auditAction, why)
		r.finishDomainDNSCleanup(c, scope)
		return true, nil
	}

	dnsProvider, provConfig, rErr := r.resolveDomainCleanupProvider(c)
	if rErr != nil {
		r.failDomainDNSCleanup(c, rErr.Error())
		return false, nil
	}
	ctx, due := r.deleteDue(ctx, domainCleanupCheckKey(c.ID), dnsProvider, provConfig, c.RecordID, c.FQDN, c.Content, c.ZoneID)
	if !due {
		return true, nil
	}
	dErr := r.deleteReleasedRecord(ctx, c, dnsProvider, provConfig)
	var changed *recordChangedError
	var held *recordHeldError
	switch {
	case errors.As(dErr, &changed):
		r.auditDNS("domain", entityID, "dns_left_changed", changed.Error())
	case errors.As(dErr, &held):
		r.auditDNS("domain", entityID, "dns_left_in_use", fmt.Sprintf("kept record %s at old name %s: %s", c.RecordID, c.FQDN, held.why))
	case errors.Is(dErr, errContentUnknown):
		r.auditDNS("domain", entityID, "dns_left_unknown", leftUnknownDetail(releasedType(c), c.RecordID, c.FQDN))
	case dErr == nil:
		r.auditDNS("domain", entityID, "dns_deleted",
			fmt.Sprintf("deleted record %s at old name %s (domain renamed)", c.RecordID, c.FQDN))
	case errors.Is(dErr, provider.ErrRecordNotFound):
		r.auditDNS("domain", entityID, "dns_delete_skipped",
			fmt.Sprintf("record %s at old name %s already absent", c.RecordID, c.FQDN))
	default:
		r.failDomainDNSCleanup(c, dErr.Error())
		return false, nil
	}
	r.finishDomainDNSCleanup(c, scope)
	return true, nil
}

// recordChangedError reports a released record that no longer has the name or
// content it was released with.
type recordChangedError struct {
	rec *provider.Record
	c   *db.DomainDNSCleanup
}

func (e *recordChangedError) Error() string {
	return fmt.Sprintf("record %s is now %s -> %s, not the released %s -> %s; left in place", e.c.RecordID, e.rec.Name, e.rec.Content, e.c.FQDN, e.c.Content)
}

// releasedType is the type of the record c stands for. An apex domain's
// address records are queued like CNAMEs, so it comes from the id.
func releasedType(c *db.DomainDNSCleanup) string {
	if id, err := rrset.Parse(c.RecordID); err == nil {
		return id.Type
	}
	return "CNAME"
}

// deleteReleasedRecord deletes the record c stands for if it still is what was
// released. c gets the record's current id when the queued one was stale.
func (r *Reconciler) deleteReleasedRecord(ctx context.Context, c *db.DomainDNSCleanup, p provider.Provider, cfg json.RawMessage) error {
	if db.IsRecordSetID(c.RecordID) {
		id, err := deleteOwnRecord(ctx, p, cfg, ownRef{c.RecordID, c.FQDN, releasedType(c), c.Content}, func(id string) (string, error) {
			return r.db.RecordHolder(id, c.FQDN, c.Content, c.ZoneID, c.ZoneExternalID)
		})
		c.RecordID = id
		return err
	}
	rec, err := p.GetRecord(ctx, cfg, c.RecordID)
	switch {
	case errors.Is(err, provider.ErrRecordNotFound):
		return err
	case err != nil:
		return fmt.Errorf("reading record before delete: %w", err)
	case !sameRecordContent(rec.Name, c.FQDN) || (c.Content != "" && !sameRecordContent(rec.Content, c.Content)):
		return &recordChangedError{rec, c}
	}
	return p.DeleteRecord(ctx, cfg, c.RecordID)
}

// resolveDomainCleanupProvider returns the DNS provider and zone config the
// record was created through, from the snapshot taken when it was released.
func (r *Reconciler) resolveDomainCleanupProvider(c *db.DomainDNSCleanup) (provider.Provider, json.RawMessage, error) {
	return r.resolveAnchorCleanupProvider(&db.AgentAnchorCleanup{
		RecordType: "CNAME", RecordID: c.RecordID, ZoneID: c.ZoneID,
		ProviderID: c.ProviderID, ZoneExternalID: c.ZoneExternalID,
	})
}

// failDomainDNSCleanup keeps the queue row for the next cycle. The audit entry
// is written only when the error changes, so a provider that stays down does
// not add one audit row per cycle.
func (r *Reconciler) failDomainDNSCleanup(c *db.DomainDNSCleanup, msg string) {
	log.Printf("reconciler: failed to delete old DNS record %s at %s for domain %d, retrying next cycle: %s", c.RecordID, c.FQDN, c.DomainID, msg)
	if msg != c.LastError {
		r.auditDNS("domain", fmt.Sprintf("%d", c.DomainID), "dns_delete_failed",
			fmt.Sprintf("old record %s at %s: %s", c.RecordID, c.FQDN, msg))
	}
	if err := r.db.RecordDomainDNSCleanupFailure(c.ID, msg); err != nil {
		log.Printf("reconciler: %v", err)
	}
}

func (r *Reconciler) removeDomainDNSCleanup(c *db.DomainDNSCleanup) {
	if err := r.db.RemoveDomainDNSCleanup(c.ID); err != nil {
		log.Printf("reconciler: %v", err)
	}
}

// finishDomainDNSCleanup ends the provider work for c. While the domain still
// has no record at its new name, the row stays (marked deleted) so the record
// created later can still inherit its proxied snapshot.
func (r *Reconciler) finishDomainDNSCleanup(c *db.DomainDNSCleanup, scope *cleanupScope) {
	if !scope.ownStillWaiting(c) {
		r.removeDomainDNSCleanup(c)
		return
	}
	if err := r.db.MarkDomainDNSCleanupDeleted(c.ID); err != nil {
		log.Printf("reconciler: %v", err)
	}
}
