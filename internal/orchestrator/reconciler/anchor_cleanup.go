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
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// storedAnchor is an agent's stored anchor record of one family.
type storedAnchor struct {
	id      string // "" when there is none
	owned   bool
	zoneID  string // "" when not known
	content string // "" when not known
}

func anchorOf(a *models.Agent, recordType string) storedAnchor {
	if recordType == "AAAA" {
		return storedAnchor{a.DNSRecordID6, a.DNSRecordOwned6, a.DNSRecordZoneID6, a.DNSRecordContent6}
	}
	return storedAnchor{a.DNSRecordID, a.DNSRecordOwned, a.DNSRecordZoneID, a.DNSRecordContent}
}

func putAnchor(a *models.Agent, recordType string, s storedAnchor) {
	if recordType == "AAAA" {
		a.DNSRecordID6, a.DNSRecordOwned6, a.DNSRecordZoneID6, a.DNSRecordContent6 = s.id, s.owned, s.zoneID, s.content
		return
	}
	a.DNSRecordID, a.DNSRecordOwned, a.DNSRecordZoneID, a.DNSRecordContent = s.id, s.owned, s.zoneID, s.content
}

// persistAgentAnchor stores a created/adopted anchor record on the agent row.
// content is the address it holds. a gets the ownership actually stored:
// adopting a record that was still queued for cleanup keeps its original one.
// It reports whether the agent row was updated: when the agent was renamed or
// deleted meanwhile, the DB layer queues an owned record for cleanup instead.
func (r *Reconciler) persistAgentAnchor(a *models.Agent, recordType, recordID, zoneID string, owned bool, content string) bool {
	stored, err := r.db.SetAgentAnchorRecord(a.ID, a.FQDN, recordType, recordID, zoneID, owned, content)
	if err == nil {
		putAnchor(a, recordType, storedAnchor{recordID, stored, zoneID, content})
		return true
	}
	r.anchorNotStored(a, recordType, recordID, stored, err)
	return false
}

// updateAgentAnchor stores a new id or content of the agent's stored anchor
// record, keeping its ownership, and reports whether the agent still has it.
func (r *Reconciler) updateAgentAnchor(a *models.Agent, recordType, recordID, zoneID, content string) bool {
	cur := anchorOf(a, recordType)
	next := storedAnchor{recordID, cur.owned, zoneID, content}
	err := r.db.UpdateAgentAnchorRecord(a.ID, a.FQDN, cur.id, db.AnchorRecord{
		RecordType: recordType, RecordID: recordID, Owned: cur.owned, ZoneID: zoneID, Content: content,
	})
	if err == nil {
		putAnchor(a, recordType, next)
		return true
	}
	r.anchorNotStored(a, recordType, recordID, cur.owned, err)
	return false
}

func (r *Reconciler) anchorNotStored(a *models.Agent, recordType, recordID string, owned bool, err error) {
	switch {
	case errors.Is(err, db.ErrAnchorStale):
		log.Printf("reconciler: agent %s changed FQDN or was deleted while resolving its %s record %s; not storing it", a.ID, recordType, recordID)
		if owned {
			r.auditDNS("agent", a.ID, anchorAction(recordType, "cleanup_queued"),
				fmt.Sprintf("%s record %s at %s queued for deletion: agent anchor moved", recordType, recordID, a.FQDN))
		}
	default:
		log.Printf("reconciler: failed to persist %s record id for agent %s: %v", recordType, a.ID, err)
	}
}

// defaultAnchorRenameGrace keeps an anchor released by a rename for an hour, so
// CNAMEs NurProxy does not manage (operator records pointing at the old agent
// name) have time to be moved before the old address disappears.
const defaultAnchorRenameGrace = time.Hour

// anchorCleanupWarnEvery rate-limits the log warning about failing cleanups.
const anchorCleanupWarnEvery = time.Hour

// reconcileAgentAnchorCleanups works through the anchor records released by
// agent renames and deletions. Adopted records are never touched at the
// provider: they are audited and dropped from the queue. Owned records are
// deleted through the provider and zone they were created in; the queue row is
// removed only once the delete succeeded or the record is already gone, so any
// other failure is retried next cycle (same rule as domain teardown).
//
// Records released because the agent stopped publishing their family, or
// because another record took their place, keep the agent's name and are
// deleted at once.
//
// A record released by a rename (or created for a name the agent already left)
// is only deleted once nothing NurProxy can see still depends on it: the grace
// period has passed, the agent has its new anchor of that type, and no domain
// record of the agent still points at the old name. Until then the row simply
// waits; that is not a failure.
func (r *Reconciler) reconcileAgentAnchorCleanups(ctx context.Context) error {
	cleanups, err := r.db.ListAgentAnchorCleanups()
	if err != nil {
		return fmt.Errorf("listing anchor cleanups: %w", err)
	}
	known := make(map[string]bool, len(cleanups))
	for i := range cleanups {
		known[anchorCleanupCheckKey(cleanups[i].ID)] = true
	}
	r.idle.retain(anchorCleanupCheckPrefix, known)
	if len(cleanups) == 0 {
		return nil
	}
	agents, err := r.db.ListAgentsBrief()
	if err != nil {
		return fmt.Errorf("listing agents for anchor cleanup: %w", err)
	}
	agentsByID := make(map[string]*models.Agent, len(agents))
	for i := range agents {
		agentsByID[agents[i].ID] = &agents[i]
	}
	// Per agent + old name: whether the old name is still in use. Checked at
	// most once per cycle, since A and AAAA share the answer.
	stillTargeted := map[string]anchorUse{}

	now := time.Now().UTC()
	var failing []db.AgentAnchorCleanup
	for i := range cleanups {
		c := &cleanups[i]
		if !c.Owned {
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "left_adopted"),
				fmt.Sprintf("kept operator-owned %s record %s at %s (agent %s)", c.RecordType, c.RecordID, c.FQDN, c.Reason))
			r.removeAnchorCleanup(c)
			continue
		}
		if c.Reason == db.AnchorReleaseZone {
			gone, gErr := r.cleanupProviderGone(c)
			if gErr != nil {
				r.failAnchorCleanup(c, gErr.Error())
				failing = append(failing, *c)
				continue
			}
			if gone {
				r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "left_unknown"),
					fmt.Sprintf("kept %s record %s at %s: its zone or DNS provider was removed from NurProxy; delete it at the provider if it is no longer needed", c.RecordType, c.RecordID, c.FQDN))
				r.removeAnchorCleanup(c)
				continue
			}
		}
		keep := func(why string) {
			log.Printf("reconciler: keeping old %s record %s at %s for agent %s: %s", c.RecordType, c.RecordID, c.FQDN, c.AgentID, why)
		}
		var domains []models.Domain // whose records may still point at the old name
		switch c.Reason {
		case "delete", db.AnchorReleaseFamily, db.AnchorReleaseAddressGone, db.AnchorReleaseReplaced:
		default:
			wait, checkDomains := r.renamedAnchorStillNeeded(c, agentsByID[c.AgentID], now)
			if wait == "" && checkDomains {
				var lErr error
				if domains, lErr = r.anchorDomains(c.AgentID, c.FQDN); lErr != nil {
					wait = fmt.Sprintf("cannot list domains: %v", lErr)
				}
			}
			if wait != "" {
				keep(wait)
				continue
			}
		}

		// An apex domain may hold the record as one of its address records
		// (the agent was named like the zone): it is the domain's then.
		held, hErr := r.db.ApexRecordInZone(c.RecordID, c.ZoneID, c.ZoneExternalID)
		if hErr != nil {
			r.failAnchorCleanup(c, hErr.Error())
			failing = append(failing, *c)
			continue
		}
		if held {
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "left_in_use"),
				fmt.Sprintf("kept %s record %s at %s: an apex domain uses it as its address record", c.RecordType, c.RecordID, c.FQDN))
			r.removeAnchorCleanup(c)
			continue
		}

		dnsProvider, provConfig, rErr := r.resolveAnchorCleanupProvider(c)
		rowCtx, due := r.anchorCleanupDue(ctx, c, domains, dnsProvider, provConfig)
		if !due {
			if c.LastError != "" {
				failing = append(failing, *c)
			}
			continue
		}
		if len(domains) > 0 {
			name := c.AgentID + "|" + c.FQDN
			use, checked := stillTargeted[name]
			if !checked {
				use = r.domainRecordsTargeting(rowCtx, domains, c.FQDN)
				stillTargeted[name] = use
			}
			if use.why != "" {
				keep(use.why)
				if use.pointing {
					// Nothing to do until the domain's record changes.
					r.idle.settled(anchorCleanupCheckKey(c.ID), r.clock())
				}
				continue
			}
		}
		if rErr != nil {
			r.failAnchorCleanup(c, rErr.Error())
			failing = append(failing, *c)
			continue
		}
		// The queue may know the record only by a stale id, and the same value
		// at the same name may belong to someone else by now.
		usedID, dErr := deleteOwnRecord(rowCtx, dnsProvider, provConfig, ownRef{c.RecordID, c.FQDN, c.RecordType, c.Content}, func(id string) (string, error) {
			return r.db.RecordHolder(id, c.FQDN, c.Content, c.ZoneID, c.ZoneExternalID)
		})
		c.RecordID = usedID
		var heldBy *recordHeldError
		switch {
		case errors.As(dErr, &heldBy):
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "left_in_use"),
				fmt.Sprintf("kept %s record %s at %s: %s", c.RecordType, c.RecordID, c.FQDN, heldBy.why))
		case errors.Is(dErr, errContentUnknown):
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "left_unknown"), leftUnknownDetail(c.RecordType, c.RecordID, c.FQDN))
		case dErr == nil:
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "deleted"),
				fmt.Sprintf("deleted %s record %s at %s (agent %s)", c.RecordType, c.RecordID, c.FQDN, c.Reason))
		case errors.Is(dErr, provider.ErrRecordNotFound):
			r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "delete_skipped"),
				fmt.Sprintf("%s record %s at %s already absent", c.RecordType, c.RecordID, c.FQDN))
		default:
			r.failAnchorCleanup(c, dErr.Error())
			failing = append(failing, *c)
			continue
		}
		r.removeAnchorCleanup(c)
	}
	r.warnFailingAnchorCleanups(failing, now)
	return nil
}

// renamedAnchorStillNeeded returns why an owned anchor released by a rename
// or a move to another zone must stay for now, or "" when it may be deleted.
// checkDomains: it may only once no domain's record points at the old name any
// more (domainRecordsTargeting). agent is nil when the agent row is gone; its
// domains went with it, so only the grace period applies.
func (r *Reconciler) renamedAnchorStillNeeded(c *db.AgentAnchorCleanup, agent *models.Agent, now time.Time) (wait string, checkDomains bool) {
	if now.Before(c.CreatedAt.Add(r.anchorRenameGrace)) {
		return "grace period after rename", false
	}
	if agent == nil {
		return "", false
	}

	// The agent must have its own anchor of this family at its current name
	// first, or names that CNAME to it would stop resolving. A family the agent
	// no longer reports an address for will never get one; don't wait for it.
	// A tunnel edge never gets an anchor again.
	ip, current := agent.PublicIP, anchorOf(agent, c.RecordType)
	if c.RecordType == "AAAA" {
		ip = agent.PublicIP6
	}
	// Record set ids do not name the zone: the same id in another zone is
	// another record.
	inOtherZone := db.IsRecordSetID(current.id) && current.zoneID != "" && current.zoneID != c.ZoneID
	missing := current.id == "" || (current.id == c.RecordID && !inOtherZone)
	if agent.DNSMode != models.DNSModeTunnel && ip != "" && agent.AnchorFamilies.Publishes(c.RecordType) && missing {
		return "agent has no " + c.RecordType + " record at " + agent.FQDN + " yet", false
	}

	if sameRecordContent(agent.FQDN, c.FQDN) {
		// The agent has the name, still or again, so its domains keep
		// pointing at it and would hold the row for good. A record in another
		// zone, or another value of the record set, answers for the name; or
		// the operator deselected the family.
		answered := agent.DNSMode != models.DNSModeTunnel &&
			(current.id != "" || !agent.AnchorFamilies.Publishes(c.RecordType))
		if c.Reason == db.AnchorReleaseZone || db.IsRecordSetID(c.RecordID) && answered {
			return "", false
		}
	}

	return "", true
}

// anchorDomains returns the domains whose live record may still point at
// oldFQDN, a name or tunnel target the agent left: the agent's own, and those
// that moved to another agent while NurProxy last wrote oldFQDN to their record.
func (r *Reconciler) anchorDomains(agentID, oldFQDN string) ([]models.Domain, error) {
	domains, err := r.db.ListDomains(db.DomainFilter{AgentID: agentID})
	if err != nil {
		return nil, err
	}
	all, err := r.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, err
	}
	for _, dom := range all {
		if sameRecordContent(dom.DNSRecordContent, oldFQDN) && !slices.ContainsFunc(domains, func(d models.Domain) bool { return d.ID == dom.ID }) {
			domains = append(domains, dom)
		}
	}
	return slices.DeleteFunc(domains, func(d models.Domain) bool {
		return d.Status == models.DomainStatusDeleting || d.DNSRecordID == ""
	}), nil
}

// anchorCleanupDue is idleChecks.due for the check whether domains still need
// the released anchor c and for its delete. c changes at the provider p. It
// returns the context for both.
func (r *Reconciler) anchorCleanupDue(ctx context.Context, c *db.AgentAnchorCleanup, domains []models.Domain, p provider.Provider, cfg json.RawMessage) (context.Context, bool) {
	var loads []readLoad
	add := func(p provider.Provider, cfg json.RawMessage) {
		l := newReadLoad(p, cfg, 1)
		if !slices.ContainsFunc(loads, func(o readLoad) bool { return o.account == l.account }) {
			loads = append(loads, l)
		}
	}
	if p != nil {
		add(p, cfg)
	}
	wanted := []any{c.RecordID, c.FQDN, c.Content, c.ZoneID}
	zones := map[string]bool{}
	for i := range domains {
		dom := &domains[i]
		wanted = append(wanted, dom.ID, dom.ZoneID, dom.DNSRecordID, dom.DNSRecordContent)
		if zones[dom.ZoneID] {
			continue
		}
		zones[dom.ZoneID] = true
		if _, prov, dp, ok := r.resolveDNS(dom.ZoneID); ok {
			add(dp, json.RawMessage(prov.Config))
		}
	}
	key := anchorCleanupCheckKey(c.ID)
	if !r.idle.due(key, fmt.Sprintf("%#v", wanted), "", loads, r.clock()) {
		return ctx, false
	}
	return countRequests(ctx, key), true
}

// anchorUse says why an old anchor name is still in use, "" when it is not.
// pointing: a record was read that points at it, as opposed to one that could
// not be read.
type anchorUse struct {
	why      string
	pointing bool
}

// domainRecordsTargeting checks the live records of domains (anchorDomains) at
// the provider and returns whether oldFQDN is, or may still be, in use.
func (r *Reconciler) domainRecordsTargeting(ctx context.Context, domains []models.Domain, oldFQDN string) anchorUse {
	for i := range domains {
		dom := &domains[i]
		zone, prov, dnsProvider, ok := r.resolveDNS(dom.ZoneID)
		if !ok {
			return anchorUse{why: fmt.Sprintf("cannot resolve DNS provider for domain %d", dom.ID)}
		}
		cfg := mergeZoneIDIntoConfig(prov.Config, zone.ExternalID)
		rec, gErr := dnsProvider.GetRecord(ctx, cfg, dom.DNSRecordID)
		if gErr != nil {
			if !errors.Is(gErr, provider.ErrRecordNotFound) {
				return anchorUse{why: fmt.Sprintf("cannot read DNS record of domain %d: %v", dom.ID, gErr)}
			}
			// The stored id may be stale after an update: look
			// for a CNAME at the domain's name that still has the old one.
			recs, lErr := lookupRecordsByName(ctx, dnsProvider, cfg, dom.FQDN(zone.Name))
			if lErr != nil {
				return anchorUse{why: fmt.Sprintf("cannot read DNS records of domain %d: %v", dom.ID, lErr)}
			}
			if matchingRecord(recs, "CNAME", oldFQDN) == nil {
				continue
			}
			rec = &provider.Record{Content: oldFQDN}
		}
		if sameRecordContent(rec.Content, oldFQDN) {
			return anchorUse{why: fmt.Sprintf("domain %d (%s) still points at %s", dom.ID, dom.FQDN(zone.Name), oldFQDN), pointing: true}
		}
	}
	return anchorUse{}
}

// warnFailingAnchorCleanups logs a summary of anchor deletions that keep
// failing (provider or zone gone, provider errors), at most once per
// anchorCleanupWarnEvery, so a row that can never resolve is not silent.
func (r *Reconciler) warnFailingAnchorCleanups(failing []db.AgentAnchorCleanup, now time.Time) {
	if len(failing) == 0 || now.Before(r.anchorWarnAt.Add(anchorCleanupWarnEvery)) {
		return
	}
	r.anchorWarnAt = now
	oldest := failing[0] // rows are listed oldest first
	log.Printf("reconciler: WARN %d agent anchor record deletion(s) failing; oldest: %s record %s at %s (agent %s, queued %s, %d attempt(s)): %s",
		len(failing), oldest.RecordType, oldest.RecordID, oldest.FQDN, oldest.AgentID,
		oldest.CreatedAt.Format(time.RFC3339), oldest.Attempts, oldest.LastError)
}

// cleanupProviderGone reports whether the provider zone of c can never be
// reached again: its provider row, or a zone row whose provider was not stored
// with c, is deleted.
func (r *Reconciler) cleanupProviderGone(c *db.AgentAnchorCleanup) (bool, error) {
	if c.ProviderID != "" {
		_, err := r.db.GetProvider(c.ProviderID)
		if errors.Is(err, db.ErrProviderNotFound) {
			return true, nil
		}
		return false, err
	}
	_, err := r.db.GetZone(c.ZoneID)
	if errors.Is(err, db.ErrZoneNotFound) {
		return true, nil
	}
	return false, err
}

// resolveAnchorCleanupProvider returns the DNS provider and zone config the
// record was created through: the provider/zone snapshot taken when the record
// was released, or, when that is missing, the zone row as it is now.
func (r *Reconciler) resolveAnchorCleanupProvider(c *db.AgentAnchorCleanup) (provider.Provider, json.RawMessage, error) {
	if c.ProviderID == "" {
		if c.ZoneID == "" {
			return nil, nil, fmt.Errorf("no zone recorded for %s record %s", c.RecordType, c.RecordID)
		}
		zone, prov, dnsProvider, ok := r.resolveDNS(c.ZoneID)
		if !ok {
			return nil, nil, fmt.Errorf("zone/provider for zone %s unresolvable", c.ZoneID)
		}
		return dnsProvider, mergeZoneIDIntoConfig(prov.Config, zone.ExternalID), nil
	}
	prov, err := r.db.GetProvider(c.ProviderID)
	if err != nil {
		return nil, nil, fmt.Errorf("provider %s unresolvable: %v", c.ProviderID, err)
	}
	dnsProvider, err := provider.Get(prov.Type)
	if err != nil {
		return nil, nil, fmt.Errorf("DNS provider %s not registered: %v", prov.Type, err)
	}
	return r.wrapDNS(dnsProvider), mergeZoneIDIntoConfig(prov.Config, c.ZoneExternalID), nil
}

// failAnchorCleanup keeps the queue row for the next cycle. The audit entry is
// written only when the error changes, so a provider that stays down does not
// add one audit row per cycle.
func (r *Reconciler) failAnchorCleanup(c *db.AgentAnchorCleanup, msg string) {
	log.Printf("reconciler: failed to delete %s record %s at %s for agent %s, retrying next cycle: %s", c.RecordType, c.RecordID, c.FQDN, c.AgentID, msg)
	if msg != c.LastError {
		r.auditDNS("agent", c.AgentID, anchorAction(c.RecordType, "delete_failed"),
			fmt.Sprintf("%s record %s at %s: %s", c.RecordType, c.RecordID, c.FQDN, msg))
	}
	if err := r.db.RecordAgentAnchorCleanupFailure(c.ID, msg); err != nil {
		log.Printf("reconciler: %v", err)
	}
	c.Attempts++
	c.LastError = msg
}

func (r *Reconciler) removeAnchorCleanup(c *db.AgentAnchorCleanup) {
	if err := r.db.RemoveAgentAnchorCleanup(c.ID); err != nil {
		log.Printf("reconciler: %v", err)
	}
}

// releaseAnchorFamily queues the agent's stored record of recordType for
// cleanup because the agent no longer publishes it: its anchor families
// exclude the family, or the address is gone. A gone address only releases
// the record in DDNS mode; a static anchor is never changed by itself.
// Callers hold the agent's DNS lock.
func (r *Reconciler) releaseAnchorFamily(a *models.Agent, recordType string) {
	recordID, ip := anchorOf(a, recordType).id, a.PublicIP
	if recordType == "AAAA" {
		ip = a.PublicIP6
	}
	if recordID == "" {
		return
	}
	reason, why := db.AnchorReleaseFamily, "anchor families are "+string(a.AnchorFamilies)
	if a.AnchorFamilies.Publishes(recordType) {
		if ip != "" || a.DNSMode != models.DNSModeDDNS {
			return
		}
		reason, why = db.AnchorReleaseAddressGone, "the agent reports no "+familyWord(recordType)+" address any more"
	}
	r.releaseAnchor(a, recordType, reason, why)
}

// releaseAnchor queues the agent's stored record of recordType for cleanup and
// clears it on the agent. why says so in the audit log. It reports false when
// the record could not be released or the agent no longer has it.
func (r *Reconciler) releaseAnchor(a *models.Agent, recordType, reason, why string) bool {
	recordID := anchorOf(a, recordType).id
	ok, err := r.db.ReleaseAgentAnchorRecord(a.ID, a.FQDN, recordType, recordID, reason)
	if err != nil {
		log.Printf("reconciler: releasing %s record %s of agent %s: %v", recordType, recordID, a.ID, err)
		return false
	}
	if !ok {
		return false
	}
	putAnchor(a, recordType, storedAnchor{})
	r.auditDNS("agent", a.ID, anchorAction(recordType, "released"),
		fmt.Sprintf("%s record %s at %s released: %s", recordType, recordID, a.FQDN, why))
	return true
}

// anchorZoneMoved reports whether the zone storedID, which holds the agent's
// record, is another provider zone than zoneID (db.SameProviderZone). A zone
// row that is gone proves nothing and counts as another zone.
func (r *Reconciler) anchorZoneMoved(storedID, zoneID string) (bool, error) {
	if storedID == "" {
		return false, nil
	}
	same, err := r.db.SameProviderZone(zoneID, storedID, "", "")
	return !same && err == nil, err
}

// familyWord names the address family of an anchor record type.
func familyWord(recordType string) string {
	if recordType == "AAAA" {
		return "IPv6"
	}
	return "IPv4"
}

// anchorAction builds the audit action for an anchor record, matching the
// "a_record_created" / "aaaa_record_adopted" names used when it was made.
func anchorAction(recordType, suffix string) string {
	return strings.ToLower(recordType) + "_record_" + suffix
}
