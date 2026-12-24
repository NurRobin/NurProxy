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
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// apexAddress is one address record an apex domain gets on a provider
// without CNAME flattening.
type apexAddress struct {
	recordType string // "A" or "AAAA"
	ip         string
}

// reportedAddress returns the address of recordType's family the agent last
// reported, "" when it has none.
func reportedAddress(a *models.Agent, recordType string) string {
	if recordType == "AAAA" {
		return a.PublicIP6
	}
	return a.PublicIP
}

// apexAddresses returns the records an apex domain pointing at agent should
// have, one per family the agent's anchor publishes: the reported address in
// DDNS mode, otherwise the one of its anchor (staticApexAddress), as a CNAME
// to the agent would resolve. stored are the domain's apex records.
//
// The families are independent: one whose address cannot be worked out comes
// back as unknown and must not be written, the other one still counts. unknown
// is the first such family, so next to an address it is the only one.
func (r *Reconciler) apexAddresses(ctx context.Context, a *models.Agent, stored []models.DomainApexRecord) (want []apexAddress, unknown *unknownAddress) {
	for _, recordType := range []string{"A", "AAAA"} {
		if !a.AnchorFamilies.Publishes(recordType) {
			continue
		}
		ip := reportedAddress(a, recordType)
		if a.DNSMode != models.DNSModeDDNS {
			var err error
			if ip, err = r.staticApexAddress(ctx, a, recordType, stored); err != nil {
				if unknown == nil {
					unknown = &unknownAddress{recordType, err}
				}
				continue
			}
		}
		if ip != "" {
			want = append(want, apexAddress{recordType, ip})
		}
	}
	return want, unknown
}

// unknownAddress is a family the agent publishes whose address could not be
// worked out, and why.
type unknownAddress struct {
	recordType string
	err        error
}

// lasting reports whether the DNS was read and does not tell the address, so
// only the operator can change that. Otherwise a read failed and the next pass
// may know the address.
func (u *unknownAddress) lasting() bool {
	var e anchorAddressError
	return errors.As(u.err, &e)
}

// anchorAddressError says why what the DNS holds at a static agent's name does
// not tell its address.
type anchorAddressError string

func (e anchorAddressError) Error() string { return string(e) }

// errNoAnchorZone: the agent's name lies in none of its DNS zones, so there is
// no anchor NurProxy could read.
var errNoAnchorZone = errors.New("none of the agent's DNS zones covers the name")

// staticApexAddress returns the address of an agent outside DDNS mode for one
// family: what the DNS holds at the agent's name, so a change the operator made
// there counts and one the agent merely reports does not, whichever agent the
// domain pointed at before. That includes a record at the name NurProxy did
// not take as the anchor. When the name cannot be read, or the anchor is gone,
// the last known address stays: the one last read there, then the one the
// domain's record holds for this agent, then the one stored with the anchor.
// Of several records at the name a known address is taken. With nothing known
// it is an error (an anchorAddressError unless a read failed), not a reason to
// trust the report.
//
// "" means that the agent has no address of the family: it reports none, has no
// anchor and nothing is at its name.
//
// Only while the agent has no anchor and nothing is at its name, or its name
// is outside its zones, does the reported address count, and then only for a
// record that does not hold an address of this agent yet.
func (r *Reconciler) staticApexAddress(ctx context.Context, a *models.Agent, recordType string, stored []models.DomainApexRecord) (string, error) {
	row := ""
	for i := range stored {
		if stored[i].Type == recordType && stored[i].AgentID == a.ID {
			row = stored[i].Content
		}
	}
	mine, reported := anchorOf(a, recordType), reportedAddress(a, recordType)
	seen, err := r.db.AgentAnchorSeen(a.ID, recordType)
	if err != nil {
		return "", err
	}
	known := []string{seen, row, mine.content}

	all, err := r.anchorRecords(ctx, a, mine.zoneID)
	if err != nil && (mine.id != "" || !errors.Is(err, errNoAnchorZone)) {
		for i, ip := range known {
			if ip == "" {
				continue
			}
			if i == len(known)-1 {
				log.Printf("reconciler: cannot read the %s record of agent %s at %s, using %s, the address NurProxy last wrote there: %v", recordType, a.Name, a.FQDN, ip, err)
			}
			return ip, nil
		}
		return "", fmt.Errorf("cannot read the %s record of agent %s at %s, whose address is not known: %w", recordType, a.Name, a.FQDN, err)
	}

	var recs []provider.Record
	for _, rec := range all {
		if strings.EqualFold(rec.Type, recordType) {
			recs = append(recs, rec)
		}
	}
	// A provider's own id names the anchor among several records. A record set
	// id is only the content NurProxy wrote, which the operator may have
	// replaced since; then a single record is the anchor.
	var anchor *provider.Record
	if mine.id != "" && !db.IsRecordSetID(mine.id) {
		anchor = ownRecord(recs, ownRef{mine.id, a.FQDN, recordType, mine.content})
	}
	if anchor == nil && len(recs) == 1 {
		anchor = &recs[0]
	}
	if anchor != nil {
		if !sameRecordContent(anchor.Content, seen) && (seen != "" || !sameRecordContent(anchor.Content, mine.content)) {
			if err := r.db.SetAgentAnchorSeen(a.ID, a.FQDN, recordType, mine.id, mine.content, anchor.Content); err != nil {
				log.Printf("reconciler: %v", err)
			}
		}
		return anchor.Content, nil
	}
	if len(recs) > 1 {
		for _, ip := range append(known, reported) {
			if ip != "" && matchingRecord(recs, recordType, ip) != nil {
				return ip, nil
			}
		}
		return "", anchorAddressError(fmt.Sprintf("agent %s has several %s records at %s and none holds a known address of it (%s); leave one there", a.Name, recordType, a.FQDN, describeRecords(recs)))
	}

	if mine.id == "" && reported == "" {
		return "", nil // the agent has no address of this family
	}
	cname := firstRecordOfType(all, "CNAME")
	if mine.id != "" || cname != nil {
		for _, ip := range known {
			if ip != "" {
				return ip, nil
			}
		}
		if cname != nil {
			return "", anchorAddressError(fmt.Sprintf("agent %s has a CNAME instead of an %s record at %s, so its address is not known; put an %s record there or switch the agent to DDNS mode", a.Name, recordType, a.FQDN, recordType))
		}
		return "", anchorAddressError(fmt.Sprintf("the %s record of agent %s at %s is gone and its address is not known; create the record at the DNS provider or switch the agent to DDNS mode", recordType, a.Name, a.FQDN))
	}
	if row != "" {
		return row, nil
	}
	log.Printf("reconciler: static agent %s has no %s record at %s to copy the address from; using %s, which it reports", a.Name, recordType, a.FQDN, reported)
	return reported, nil
}

// anchorRecords returns the provider's records at the agent's name, read from
// zoneID, or from the agent's zone that covers the name when zoneID is ""
// (errNoAnchorZone when there is none).
func (r *Reconciler) anchorRecords(ctx context.Context, a *models.Agent, zoneID string) ([]provider.Record, error) {
	if zoneID == "" {
		zones, err := r.db.ListAgentZones(a.ID)
		if err != nil {
			return nil, err
		}
		zone := matchZoneForFQDN(a.FQDN, zones)
		if zone == nil {
			return nil, errNoAnchorZone
		}
		zoneID = zone.ID
	}
	zone, prov, p, ok := r.resolveDNS(zoneID)
	if !ok {
		return nil, fmt.Errorf("DNS zone %s or its provider is not available", zoneID)
	}
	return lookupRecordsByName(ctx, p, mergeZoneIDIntoConfig(prov.Config, zone.ExternalID), a.FQDN)
}

// apexAddressList renders the addresses for messages and the takeover plan.
func apexAddressList(want []apexAddress) string {
	parts := make([]string, len(want))
	for i, w := range want {
		parts[i] = w.ip
	}
	return strings.Join(parts, ", ")
}

// apexTTL is the TTL of an apex domain's address records: short when they
// have to follow quickly, like the agent's anchor in DDNS mode or a domain
// with failover backups, otherwise the provider default.
func apexTTL(a *models.Agent, failover bool) int {
	return max(anchorTTL(a), domainTTL(failover))
}

// isAddressType reports whether a record is an A or AAAA record.
func isAddressType(t string) bool {
	return strings.EqualFold(t, "A") || strings.EqualFold(t, "AAAA")
}

// noApexAddressMessage explains why an apex domain has no address records.
func noApexAddressMessage(fqdn string, a *models.Agent) string {
	return fmt.Sprintf("DNS records for %s not created: %s is the zone apex, where this DNS provider cannot put a CNAME, so NurProxy writes the addresses of the domain's agent there, and agent %s has no known public address for the address families its anchor publishes yet", fqdn, fqdn, a.Name)
}

// reconcileApexAddresses converges the A/AAAA records of an apex domain on a
// provider without CNAME flattening (REQ-778): one record per family the
// target agent publishes, with the agent's address (apexAddresses). A family the
// agent no longer publishes loses its record (deleted at the provider only
// when NurProxy created it). Like the CNAME, a foreign record is never
// replaced: a different address of the same family, or a CNAME, is a
// conflict that only a takeover resolves.
//
// When the agent's address of only one family is unknown, the other one is
// still written, so a failover is not held up. The unknown family gets no new
// record and stays the domain's DNS error; a record that holds another agent's
// address is released, unless the address is unknown only because a read
// failed. Callers hold the domain's DNS lock.
func (r *Reconciler) reconcileApexAddresses(ctx context.Context, dom *models.Domain, fqdn string, target *dnsTarget, p provider.Provider, cfg json.RawMessage) {
	agent := target.agent
	stored, err := r.db.ListDomainApexRecords(dom.ID)
	if err != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS records for %s not checked: cannot read the stored apex records, retrying next cycle: %v", fqdn, err), "")
		return
	}
	if !r.apexClear(dom, fqdn, apexRecordIDs(stored, nil)) {
		return
	}
	ttl := p.Info().ClampTTL(apexTTL(agent, target.failover))
	check := domainCheckKey(dom.ID)
	loads := []readLoad{newReadLoad(p, cfg, 1)}
	if l, ok := r.anchorReadLoad(agent); ok {
		loads = append(loads, l)
	}
	if !r.idle.due(check, apexState(fqdn, agent, ttl, stored), dom.DNSError, loads, r.clock()) {
		return
	}
	ctx = countRequests(ctx, check)
	want, unknown := r.apexAddresses(ctx, agent, stored)
	if len(want) == 0 && unknown != nil {
		r.apexReadFailed(dom, fmt.Sprintf("DNS records for %s not checked, retrying next cycle: %v", fqdn, unknown.err))
		if unknown.lasting() {
			r.domainSettled(dom)
		}
		return
	}
	if len(want) == 0 {
		// An address is only cleared once the agent reported it gone several
		// times; a failed lookup or a restart never clears it. Then, as with
		// the anchor (releaseAnchorFamily), a DDNS agent's records are
		// released rather than left pointing at an address that may be
		// someone else's by now. A static agent keeps a record that only
		// lacks a reported address, but not one of a family the operator
		// deselected or one holding another agent's address
		// (apexReleaseReason).
		for i := range stored {
			why, release := apexReleaseReason(agent, &stored[i])
			if release && !r.releaseApexRecord(ctx, dom, fqdn, stored[i], why, p, cfg) {
				return
			}
		}
		r.failDomainDNS(dom, noApexAddressMessage(fqdn, agent), "")
		r.domainSettled(dom)
		return
	}
	existing, err := lookupRecordsByName(ctx, p, cfg, fqdn)
	if err != nil {
		r.apexReadFailed(dom, fmt.Sprintf("cannot read the DNS records at %s, retrying next cycle: %v", fqdn, err))
		return
	}
	retry := unknown != nil && !unknown.lasting()
	if !retry {
		r.dnsReadFailures.Delete(dom.ID)
	}
	if !r.apexClear(dom, fqdn, apexRecordIDs(nil, existing)) {
		r.domainSettled(dom)
		return
	}

	failures := 0
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w.recordType] = true
	}
	for i := range stored {
		if wanted[stored[i].Type] || retry && stored[i].Type == unknown.recordType {
			continue
		}
		why, release := apexReleaseReason(agent, &stored[i])
		if release && !r.releaseApexRecord(ctx, dom, fqdn, stored[i], why, p, cfg) {
			failures++
		}
	}
	for _, w := range want {
		var mine *models.DomainApexRecord
		for i := range stored {
			if stored[i].Type == w.recordType {
				mine = &stored[i]
			}
		}
		if !r.ensureApexAddress(ctx, dom, fqdn, agent, w, ttl, mine, existing, p, cfg) {
			failures++
		}
	}
	if failures > 0 { // already reported
		if !retry {
			r.idle.settledByConflicts(check, failures, r.clock())
		}
		return
	}
	if unknown == nil {
		r.dnsConverged(dom)
		return
	}
	msg := fmt.Sprintf("%s record for %s not written, retrying next cycle: %v", unknown.recordType, fqdn, unknown.err)
	if retry {
		r.apexReadFailed(dom, msg)
	} else {
		r.failDomainDNS(dom, msg, "")
		r.domainSettled(dom)
	}
}

// apexReadFailed reports msg, a failed read at a provider, as the domain's DNS
// error once it happened dnsReadFailureLimit times in a row.
func (r *Reconciler) apexReadFailed(dom *models.Domain, msg string) {
	if n := r.noteDNSReadFailure(dom.ID); n < dnsReadFailureLimit {
		log.Printf("reconciler: domain %d: %s (attempt %d of %d before it is reported)", dom.ID, msg, n, dnsReadFailureLimit)
		return
	}
	r.failDomainDNS(dom, msg, "")
}

// apexReleaseReason decides whether the domain's stored record of a family
// agent has no wanted address for may be released, and says why. It may when
// the operator took the family out of the agent's anchor, when the agent is
// in DDNS mode (its address of that family was reported gone), or when the
// record holds another agent's address. A static agent that merely stopped
// reporting an address of the family keeps the record and its stored
// address, like its static anchor: releasing it would let the agent leave
// the address out once and then report any new one, which staticApexAddress
// otherwise holds back.
func apexReleaseReason(agent *models.Agent, rec *models.DomainApexRecord) (string, bool) {
	switch {
	case !agent.AnchorFamilies.Publishes(rec.Type):
		return "the agent no longer publishes this address family", true
	case agent.DNSMode == models.DNSModeDDNS:
		return "agent " + agent.Name + " reports no address of this family any more", true
	case rec.AgentID != "" && rec.AgentID != agent.ID:
		return "the domain moved to agent " + agent.Name + ", which has no known address of this family", true
	}
	return "", false
}

// releaseApexRecord drops the domain's record of a family its agent has no
// address for any more (why says so): deleted at the provider when NurProxy
// created it, otherwise left there. It reports whether the record is gone
// from the domain.
func (r *Reconciler) releaseApexRecord(ctx context.Context, dom *models.Domain, fqdn string, rec models.DomainApexRecord, why string, p provider.Provider, cfg json.RawMessage) bool {
	ref := fmt.Sprintf("%d", dom.ID)
	if rec.Managed {
		id, dErr := deleteOwnRecord(ctx, p, cfg, ownRef{rec.RecordID, fqdn, rec.Type, rec.Content}, nil)
		rec.RecordID = id
		switch {
		case errors.Is(dErr, errContentUnknown):
			r.auditDNS("domain", ref, "dns_left_unknown", leftUnknownDetail(rec.Type, rec.RecordID, fqdn))
		case dErr == nil:
			r.auditDNS("domain", ref, "dns_deleted", fmt.Sprintf("deleted %s record %s at %s: %s", rec.Type, rec.RecordID, fqdn, why))
		case errors.Is(dErr, provider.ErrRecordNotFound):
		default:
			r.failDomainDNS(dom, fmt.Sprintf("cannot delete the %s record at %s, retrying next cycle: %v", rec.Type, fqdn, dErr), "dns_delete_failed")
			return false
		}
	} else {
		r.auditDNS("domain", ref, "dns_left_adopted", fmt.Sprintf("kept operator-owned %s record %s at %s: %s", rec.Type, rec.RecordID, fqdn, why))
	}
	if err := r.db.DeleteDomainApexRecord(dom.ID, rec.Type); err != nil {
		log.Printf("reconciler: %v", err)
		return false
	}
	r.apexHeld.Delete(apexKey{dom.ID, rec.Type})
	return true
}

// ensureApexAddress converges one family's record at the apex to agent's
// address w and reports whether it is in place. mine is the stored record of
// the family, or nil; existing are the records at the apex.
func (r *Reconciler) ensureApexAddress(ctx context.Context, dom *models.Domain, fqdn string, agent *models.Agent, w apexAddress, ttl int, mine *models.DomainApexRecord, existing []provider.Record, p provider.Provider, cfg json.RawMessage) bool {
	ref := fmt.Sprintf("%d", dom.ID)
	var ofType []provider.Record
	for _, rec := range existing {
		if strings.EqualFold(rec.Type, w.recordType) {
			ofType = append(ofType, rec)
		}
	}

	if mine != nil {
		if rec := ownRecord(ofType, ownRef{mine.RecordID, fqdn, w.recordType, mine.Content}); rec != nil {
			if rec.ID != mine.RecordID {
				// The id was not read back after the last update.
				if !r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, mine.Content}, rec.ID, mine.Managed, false, mine.AgentID) {
					return false
				}
				healed := *mine
				healed.RecordID = rec.ID
				mine = &healed
			}
			if len(ofType) > 1 {
				r.apexConflict(dom, fqdn, w, slices.DeleteFunc(ofType, func(o provider.Record) bool { return o.ID == mine.RecordID }))
				return false
			}
			return r.updateApexAddress(ctx, dom, fqdn, agent, w, ttl, mine, rec, p, cfg)
		}
		// The stored record is gone. Resolve by name below; a record someone
		// else put there is adopted at most.
		log.Printf("reconciler: %s record %s of domain %d not found at %s, resolving by name", w.recordType, mine.RecordID, dom.ID, fqdn)
	}

	// A record NurProxy created for this domain and released when it left the
	// apex is taken back whatever its address; the next pass corrects it
	// (stored without an agent, so it follows the current one).
	if qErr := r.refreshQueuedDomainRecords(dom, fqdn, w.recordType, existing); qErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("%s record for %s not created: cannot check the DNS cleanup queue, retrying next cycle: %v", w.recordType, fqdn, qErr), "")
		return false
	}
	for i := range ofType {
		owned, queued, qErr := r.db.QueuedDomainDNSRecord(ofType[i].ID, dom.ZoneID, ofType[i].Content)
		if qErr != nil {
			r.failDomainDNS(dom, fmt.Sprintf("%s record for %s not created: cannot check the DNS cleanup queue, retrying next cycle: %v", w.recordType, fqdn, qErr), "")
			return false
		}
		if !queued || !owned {
			continue
		}
		if !r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, ofType[i].Content}, ofType[i].ID, true, true, "") {
			return false
		}
		r.auditDNS("domain", ref, "dns_reclaimed", fmt.Sprintf("took back queued %s %s -> %s (created by NurProxy)", w.recordType, fqdn, ofType[i].Content))
		return true
	}

	if cname := firstRecordOfType(existing, "CNAME"); cname != nil {
		r.apexConflict(dom, fqdn, w, []provider.Record{*cname})
		return false
	}
	var match *provider.Record
	var others []provider.Record
	for i := range ofType {
		if match == nil && sameRecordContent(ofType[i].Content, w.ip) {
			match = &ofType[i]
			continue
		}
		others = append(others, ofType[i])
	}
	if len(others) > 0 {
		r.apexConflict(dom, fqdn, w, others)
		return false
	}
	if match != nil {
		if !r.storeApexAddress(dom, fqdn, w, match.ID, false, true, agent.ID) {
			return false
		}
		r.auditDNS("domain", ref, "dns_adopted", fmt.Sprintf("adopted existing %s %s -> %s", w.recordType, fqdn, w.ip))
		return true
	}

	id, cErr := p.CreateRecord(ctx, cfg, provider.Record{Type: w.recordType, Name: fqdn, Content: w.ip, TTL: ttl})
	if cErr != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS create failed for %s %s -> %s: %v", w.recordType, fqdn, w.ip, cErr), "dns_create_failed")
		return false
	}
	r.auditDNS("domain", ref, "dns_created", fmt.Sprintf("created %s %s -> %s", w.recordType, fqdn, w.ip))
	return r.storeApexAddress(dom, fqdn, w, id, true, false, agent.ID)
}

// storeApexAddress stores the family's record on the domain, holding w.ip,
// the address of agentID ("" when unknown). A record found at the apex (found)
// goes through the cleanup queue check, so one released earlier leaves the
// queue; a record created for an apex the domain left meanwhile is queued for
// cleanup.
func (r *Reconciler) storeApexAddress(dom *models.Domain, fqdn string, w apexAddress, recordID string, managed, found bool, agentID string) bool {
	var err error
	if found {
		_, err = r.db.AdoptDomainApexRecord(dom.ID, dom.Subdomain, dom.ZoneID, w.recordType, recordID, managed, agentID, w.ip)
	} else {
		err = r.db.SetDomainApexRecordIfNamed(dom.ID, dom.Subdomain, dom.ZoneID, w.recordType, recordID, managed, agentID, w.ip)
	}
	switch {
	case errors.Is(err, db.ErrDomainRenamed):
		// Only a record NurProxy created is queued, and the queue deletes
		// what it holds: an adopted record whose id was re-read after an
		// update stays the operator's and is left at the provider.
		if !found && managed {
			r.queueStaleCreatedRecord(dom, fqdn, w.ip, recordID, false)
		}
		log.Printf("reconciler: domain %d left %s while its %s record was resolved", dom.ID, fqdn, w.recordType)
		return false
	case err != nil:
		r.failDomainDNS(dom, fmt.Sprintf("could not store the %s record %s for %s, retrying next cycle: %v", w.recordType, recordID, fqdn, err), "")
		return false
	}
	return true
}

// updateApexAddress moves the domain's record to w, agent's address as
// apexAddresses worked it out, and its TTL. An agent outside DDNS mode that
// reports another address does not move it; that is audited once per reported
// address. A record that no longer holds the address it should have was
// changed at the provider and is set back. The record's id is read again after
// an address change, since providers that keep record sets derive it from the
// value.
func (r *Reconciler) updateApexAddress(ctx context.Context, dom *models.Domain, fqdn string, agent *models.Agent, w apexAddress, ttl int, mine *models.DomainApexRecord, rec *provider.Record, p provider.Provider, cfg json.RawMessage) bool {
	key := apexKey{dom.ID, w.recordType}
	ref := fmt.Sprintf("%d", dom.ID)
	target, reported := w.ip, reportedAddress(agent, w.recordType)
	if reported != "" && !sameRecordContent(reported, target) {
		if prev, seen := r.apexHeld.Swap(key, reported); !seen || prev.(string) != reported {
			r.auditDNS("domain", ref, "dns_address_held", fmt.Sprintf("agent %s reports %s, %s %s keeps %s: only an agent in DDNS mode moves the record to a new address", agent.Name, reported, w.recordType, fqdn, target))
		}
	} else {
		r.apexHeld.Delete(key)
	}
	patch := recordTTLPatch(rec, ttl)
	full := provider.Record{Type: w.recordType, Name: fqdn, Content: target, TTL: ttl}
	contentDrift := !sameRecordContent(rec.Content, target)
	if contentDrift {
		patch.Content = &target
	}
	if !patch.Empty() {
		// The caller checked that rec is the only record of its type here.
		if err := updateRecord(ctx, p, cfg, rec.ID, patch, full); err != nil {
			r.failDomainDNS(dom, fmt.Sprintf("DNS update failed for %s %s: %v", w.recordType, fqdn, err), "dns_update_failed")
			return false
		}
		if contentDrift {
			r.auditDNS("domain", ref, "dns_updated", fmt.Sprintf("updated %s %s: %s -> %s", w.recordType, fqdn, rec.Content, target))
		}
		if patch.TTL != nil {
			r.auditDNS("domain", ref, "dns_ttl_updated", fmt.Sprintf("%s %s: TTL %s -> %d s", w.recordType, fqdn, ttlWord(rec.TTL), ttl))
		}
	}
	// The record holds target, the agent's address, now. Stored before the id
	// is read back, so the record is found by it if that fails (ownRecord).
	if mine.AgentID != agent.ID || !sameRecordContent(mine.Content, target) {
		if !r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, target}, mine.RecordID, mine.Managed, false, agent.ID) {
			return false
		}
	}
	if !contentDrift {
		return true
	}
	id, err := rereadRecordID(ctx, p, cfg, mine.RecordID, fqdn, w.recordType, target)
	if err != nil {
		log.Printf("reconciler: cannot read back the %s record at %s after the update, resolving it next cycle: %v", w.recordType, fqdn, err)
		return false
	}
	if id != "" && id != mine.RecordID {
		return r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, target}, id, mine.Managed, false, agent.ID)
	}
	return true
}

// apexKey names one family's record of one domain.
type apexKey struct {
	domainID   int64
	recordType string
}

// apexConflict reports records at the apex that stand in the way of the
// domain's address record. NurProxy never replaces them by itself.
func (r *Reconciler) apexConflict(dom *models.Domain, fqdn string, w apexAddress, recs []provider.Record) {
	msg := fmt.Sprintf("a DNS record at %s stands in the way of the %s record → %s. Current: %s. Take the DNS over from the domain's page, or change it at your DNS provider; NurProxy won't overwrite a record it didn't create.", fqdn, w.recordType, w.ip, describeRecords(recs))
	r.failDomainDNS(dom, msg, "dns_conflict")
	r.idle.conflict(domainCheckKey(dom.ID))
}

// deleteApexRecords deletes the domain's apex address records at teardown:
// the ones NurProxy created at the provider, the adopted ones only from the
// domain. It reports whether teardown may go on.
func (r *Reconciler) deleteApexRecords(ctx context.Context, dom *models.Domain) bool {
	recs, err := r.db.ListDomainApexRecords(dom.ID)
	if err != nil {
		log.Printf("reconciler: cannot read apex records of domain %d, retrying next cycle: %v", dom.ID, err)
		return false
	}
	if len(recs) == 0 {
		return true
	}
	ref := fmt.Sprintf("%d", dom.ID)
	var p provider.Provider
	var cfg json.RawMessage
	var fqdn string
	for _, rec := range recs {
		clash := ""
		if rec.Managed {
			// Only a record no agent anchor uses is deleted; the zone is
			// needed for its name.
			zone, err := r.db.GetZone(dom.ZoneID)
			name := ""
			if err == nil {
				name = dom.FQDN(zone.Name)
			}
			if clash, err = r.anchorClash(dom, name, []string{rec.RecordID}); err != nil {
				log.Printf("reconciler: cannot check the agent anchors before deleting the %s record of domain %d, retrying next cycle: %v", rec.Type, dom.ID, err)
				return false
			}
		}
		switch {
		case clash != "":
			r.auditDNS("domain", ref, "dns_left_in_use", fmt.Sprintf("kept %s record %s: %s", rec.Type, rec.RecordID, clash))
		case !rec.Managed:
			r.auditDNS("domain", ref, "dns_left_adopted", fmt.Sprintf("kept operator-owned %s record %s", rec.Type, rec.RecordID))
		default:
			if p == nil {
				zone, prov, dnsProvider, ok := r.resolveDNS(dom.ZoneID)
				if !ok {
					log.Printf("reconciler: cannot resolve DNS provider for zone %s, deferring teardown of domain %d (managed %s record %s)", dom.ZoneID, dom.ID, rec.Type, rec.RecordID)
					r.auditDNS("domain", ref, "dns_delete_failed", fmt.Sprintf("zone/provider unresolvable for managed %s record %s; teardown deferred", rec.Type, rec.RecordID))
					return false
				}
				p, cfg = dnsProvider, mergeZoneIDIntoConfig(prov.Config, zone.ExternalID)
				fqdn = dom.FQDN(zone.Name)
				var due bool
				if ctx, due = r.deleteDue(ctx, domainCheckKey(dom.ID), p, cfg, fqdn, recs); !due {
					return false // the provider keeps rejecting the delete
				}
			}
			id, dErr := deleteOwnRecord(ctx, p, cfg, ownRef{rec.RecordID, fqdn, rec.Type, rec.Content}, nil)
			rec.RecordID = id
			switch {
			case errors.Is(dErr, errContentUnknown):
				r.auditDNS("domain", ref, "dns_left_unknown", leftUnknownDetail(rec.Type, rec.RecordID, fqdn))
			case dErr == nil:
				r.auditDNS("domain", ref, "dns_deleted", fmt.Sprintf("deleted %s record %s", rec.Type, rec.RecordID))
			case errors.Is(dErr, provider.ErrRecordNotFound):
				r.auditDNS("domain", ref, "dns_delete_skipped", fmt.Sprintf("%s record %s already absent", rec.Type, rec.RecordID))
			default:
				log.Printf("reconciler: failed to delete %s record %s for domain %d: %v", rec.Type, rec.RecordID, dom.ID, dErr)
				r.auditDNS("domain", ref, "dns_delete_failed", dErr.Error())
				return false
			}
		}
		if err := r.db.DeleteDomainApexRecord(dom.ID, rec.Type); err != nil {
			log.Printf("reconciler: %v", err)
			return false
		}
	}
	return true
}

// reconcileAgentApexDomains runs the DNS pass of every apex domain that may
// point at the agent, so the address records copied from its anchor follow
// an address change as quickly as the anchor itself.
func (r *Reconciler) reconcileAgentApexDomains(ctx context.Context, agentID string) {
	domains, err := r.db.ListDomains(db.DomainFilter{})
	if err != nil {
		log.Printf("reconciler: listing domains for agent %s: %v", agentID, err)
		return
	}
	var apex []models.Domain
	for i := range domains {
		dom := &domains[i]
		if !dom.IsApex() || dom.CertOnly || dom.Status == models.DomainStatusDeleting {
			continue
		}
		cands, cErr := r.db.DomainCandidates(dom)
		if cErr != nil {
			log.Printf("reconciler: candidates of domain %d: %v", dom.ID, cErr)
			continue
		}
		for j := range cands {
			if cands[j].Agent.ID == agentID {
				apex = append(apex, *dom)
				break
			}
		}
	}
	r.reconcileDomainsDNS(ctx, apex)
}

// apexTakeoverPlan works out a takeover of the apex for address records:
// only the A, AAAA and CNAME records that differ from the wanted addresses
// are deleted, except those in keep (apexTakeoverKeep).
// Everything else at the apex (SOA, NS, MX, TXT and so on) can stand next to
// address records and stays.
func apexTakeoverPlan(domainID int64, fqdn string, want []apexAddress, keep []string, existing []provider.Record) *models.DNSTakeoverPlan {
	plan := &models.DNSTakeoverPlan{DomainID: domainID, FQDN: fqdn, Target: apexAddressList(want), Address: true, Delete: []models.DNSRecordInfo{}}
	matched := 0
	for _, rec := range apexTakeoverDeletes(want, keep, existing) {
		plan.Delete = append(plan.Delete, recordInfo(rec))
	}
	for _, w := range want {
		if matchingRecord(existing, w.recordType, w.ip) != nil {
			matched++
		}
	}
	switch {
	case len(plan.Delete) > 0:
		plan.Action = models.DNSTakeoverReplace
	case matched == len(want):
		plan.Action = models.DNSTakeoverAdopt
	default:
		plan.Action = models.DNSTakeoverCreate
	}
	return plan
}

// apexTakeoverDeletes returns the records at the apex a takeover deletes:
// every CNAME, and every A/AAAA record that is not the one wanted for its
// family (a second record with the wanted address included), leaving out the
// records whose ids are in keep.
func apexTakeoverDeletes(want []apexAddress, keep []string, existing []provider.Record) []provider.Record {
	var out []provider.Record
	kept := map[string]bool{}
	for _, rec := range existing {
		switch {
		case slices.Contains(keep, rec.ID):
		case strings.EqualFold(rec.Type, "CNAME"):
			out = append(out, rec)
		case isAddressType(rec.Type):
			keep := false
			for _, w := range want {
				if strings.EqualFold(rec.Type, w.recordType) && sameRecordContent(rec.Content, w.ip) && !kept[w.recordType] {
					keep, kept[w.recordType] = true, true
				}
			}
			if !keep {
				out = append(out, rec)
			}
		}
	}
	return out
}

// takeoverApexAddresses carries out an address takeover of the apex: it
// deletes the differing records, creates the missing ones and stores every
// wanted record as managed. Records of families the agent does not publish
// that the domain still holds are left to the next DNS pass.
func (r *Reconciler) takeoverApexAddresses(ctx context.Context, t *takeoverTarget) error {
	dom, plan := t.dom, t.plan
	ref := fmt.Sprintf("%d", dom.ID)
	deletes := apexTakeoverDeletes(t.addresses, t.keep, t.existing)
	for i := range deletes {
		if dErr := t.provider.DeleteRecord(ctx, t.config, deletes[i].ID); dErr != nil && !errors.Is(dErr, provider.ErrRecordNotFound) {
			if i == 0 {
				return fmt.Errorf("deleting conflicting record %s (%s); nothing was changed: %w", deletes[i].ID, deletes[i].Type, dErr)
			}
			return r.takeoverIncomplete(dom, &DNSTakeoverIncompleteError{
				FQDN: plan.FQDN, Target: plan.Target, Address: true, Deleted: deletes[:i], Left: deletes[i:], Err: dErr,
			})
		}
	}
	created := 0
	for _, w := range t.addresses {
		id := ""
		if m := matchingRecord(t.existing, w.recordType, w.ip); m != nil {
			id = m.ID
		} else {
			newID, cErr := t.provider.CreateRecord(ctx, t.config, provider.Record{Type: w.recordType, Name: plan.FQDN, Content: w.ip, TTL: t.ttl})
			if cErr != nil {
				if len(deletes) == 0 && created == 0 {
					return fmt.Errorf("creating %s record for %s: %w", w.recordType, plan.FQDN, cErr)
				}
				return r.takeoverIncomplete(dom, &DNSTakeoverIncompleteError{
					FQDN: plan.FQDN, Target: plan.Target, Address: true, Deleted: deletes, Err: cErr,
				})
			}
			id = newID
			created++
		}
		if _, sErr := r.db.AdoptDomainApexRecord(dom.ID, dom.Subdomain, dom.ZoneID, w.recordType, id, true, t.addressAgentID, w.ip); sErr != nil {
			if errors.Is(sErr, db.ErrDomainRenamed) {
				r.queueStaleCreatedRecord(dom, plan.FQDN, w.ip, id, false)
				return fmt.Errorf("domain %d was renamed or deleted during the takeover; the %s record at %s is queued for cleanup", dom.ID, w.recordType, plan.FQDN)
			}
			return fmt.Errorf("storing the %s record %s for %s: %w", w.recordType, id, plan.FQDN, sErr)
		}
	}
	if len(deletes) == 0 {
		r.auditDNS("domain", ref, "dns_takeover", fmt.Sprintf("took ownership of the address records %s -> %s", plan.FQDN, plan.Target))
	} else {
		r.auditDNS("domain", ref, "dns_takeover", fmt.Sprintf("took over DNS for %s: replaced %s with address records -> %s", plan.FQDN, describeRecords(deletes), plan.Target))
	}
	return nil
}

// apexTakeoverKeep returns the ids of the records a takeover leaves alone.
//
// That is every record of the family unknown names, since the takeover has
// nothing to put in its place; the next DNS pass sees to the domain's own one.
// And it is the domain's stored records of a family agent has no wanted address
// for that the DNS pass keeps too (apexReleaseReason), such as a static agent's
// record whose address is merely not reported at the moment. Deleting it would
// leave the row behind and let the record come back with whatever address the
// agent reports next.
func apexTakeoverKeep(agent *models.Agent, want []apexAddress, unknown *unknownAddress, stored []models.DomainApexRecord, existing []provider.Record) []string {
	var keep []string
	if unknown != nil {
		for _, rec := range existing {
			if strings.EqualFold(rec.Type, unknown.recordType) {
				keep = append(keep, rec.ID)
			}
		}
	}
	for i := range stored {
		if slices.ContainsFunc(want, func(w apexAddress) bool { return w.recordType == stored[i].Type }) {
			continue
		}
		if _, release := apexReleaseReason(agent, &stored[i]); !release {
			keep = append(keep, stored[i].RecordID)
		}
	}
	return keep
}

// anchorClash returns why records of dom at fqdn must be left alone because
// an agent's anchor uses them: an agent whose FQDN is fqdn keeps its own A/AAAA
// records at that name, and an agent's stored anchor record may be one of ids
// (in the domain's zone). "" means no anchor is in the way. fqdn may be ""
// when only the ids are to be checked. A pending agent's name does not count:
// it has no anchor records, and anyone can register one; adopting it is
// refused while an apex domain has the name (handleAdoptAgent).
func (r *Reconciler) anchorClash(dom *models.Domain, fqdn string, ids []string) (string, error) {
	agents, err := r.db.ListAgentsBrief()
	if err != nil {
		return "", fmt.Errorf("listing agents: %w", err)
	}
	for i := range agents {
		a := &agents[i]
		if fqdn != "" && a.Status != models.AgentStatusPending && sameRecordContent(a.FQDN, fqdn) {
			return fmt.Sprintf("agent %s uses %s as its own name and keeps its anchor records there", a.Name, fqdn), nil
		}
		for _, anchor := range []struct{ id, zone string }{{a.DNSRecordID, a.DNSRecordZoneID}, {a.DNSRecordID6, a.DNSRecordZoneID6}} {
			if anchor.id != "" && (anchor.zone == "" || anchor.zone == dom.ZoneID) && slices.Contains(ids, anchor.id) {
				return fmt.Sprintf("record %s is the anchor record of agent %s", anchor.id, a.Name), nil
			}
		}
	}
	return "", nil
}

// apexClear reports whether the apex records of dom may be changed: no agent
// anchor uses the name or one of ids (anchorClash). Otherwise the domain
// gets the reason as its DNS error and nothing at the apex is touched.
func (r *Reconciler) apexClear(dom *models.Domain, fqdn string, ids []string) bool {
	clash, err := r.anchorClash(dom, fqdn, ids)
	if err != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS records for %s not checked: cannot read the agent anchors, retrying next cycle: %v", fqdn, err), "")
		return false
	}
	if clash != "" {
		r.failDomainDNS(dom, anchorClashMessage(fqdn, clash), "dns_conflict")
		return false
	}
	return true
}

// anchorClashMessage explains why NurProxy leaves the apex records alone.
func anchorClashMessage(fqdn, clash string) string {
	return fmt.Sprintf("DNS records for %s left alone: %s. NurProxy never changes, deletes or takes over records an agent's anchor uses; give that agent another name, or use a subdomain for this domain", fqdn, clash)
}

// apexRecordIDs collects the ids of the stored apex records and of the
// address and CNAME records at the apex, for anchorClash.
func apexRecordIDs(stored []models.DomainApexRecord, existing []provider.Record) []string {
	ids := make([]string, 0, len(stored)+len(existing))
	for _, rec := range stored {
		ids = append(ids, rec.RecordID)
	}
	for _, rec := range existing {
		if isAddressType(rec.Type) || strings.EqualFold(rec.Type, "CNAME") {
			ids = append(ids, rec.ID)
		}
	}
	return ids
}
