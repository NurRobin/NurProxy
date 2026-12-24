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

// apexAddresses returns the records an apex domain pointing at agent should
// have: one per family the agent's anchor publishes, with the address the
// agent reported. Empty when the agent has no known address.
func apexAddresses(a *models.Agent) []apexAddress {
	var out []apexAddress
	if a.PublicIP != "" && a.AnchorFamilies.Publishes("A") {
		out = append(out, apexAddress{"A", a.PublicIP})
	}
	if a.PublicIP6 != "" && a.AnchorFamilies.Publishes("AAAA") {
		out = append(out, apexAddress{"AAAA", a.PublicIP6})
	}
	return out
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
// target agent publishes, with the agent's current address. A family the
// agent no longer publishes loses its record (deleted at the provider only
// when NurProxy created it). Like the CNAME, a foreign record is never
// replaced: a different address of the same family, or a CNAME, is a
// conflict that only a takeover resolves. Callers hold the domain's DNS lock.
func (r *Reconciler) reconcileApexAddresses(ctx context.Context, dom *models.Domain, fqdn string, target *dnsTarget, p provider.Provider, cfg json.RawMessage) {
	agent := target.agent
	want := apexAddresses(agent)
	stored, err := r.db.ListDomainApexRecords(dom.ID)
	if err != nil {
		r.failDomainDNS(dom, fmt.Sprintf("DNS records for %s not checked: cannot read the stored apex records, retrying next cycle: %v", fqdn, err), "")
		return
	}
	if !r.apexClear(dom, fqdn, apexRecordIDs(stored, nil)) {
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
		return
	}
	existing, err := lookupRecordsByName(ctx, p, cfg, fqdn)
	if err != nil {
		msg := fmt.Sprintf("cannot read the DNS records at %s, retrying next cycle: %v", fqdn, err)
		if n := r.noteDNSReadFailure(dom.ID); n < dnsReadFailureLimit {
			log.Printf("reconciler: domain %d: %s (attempt %d of %d before it is reported)", dom.ID, msg, n, dnsReadFailureLimit)
			return
		}
		r.failDomainDNS(dom, msg, "")
		return
	}
	r.dnsReadFailures.Delete(dom.ID)
	if !r.apexClear(dom, fqdn, apexRecordIDs(nil, existing)) {
		return
	}

	ok := true
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w.recordType] = true
	}
	for i := range stored {
		if wanted[stored[i].Type] {
			continue
		}
		why, release := apexReleaseReason(agent, &stored[i])
		if release && !r.releaseApexRecord(ctx, dom, fqdn, stored[i], why, p, cfg) {
			ok = false
		}
	}
	ttl := p.Info().ClampTTL(apexTTL(agent, target.failover))
	for _, w := range want {
		var mine *models.DomainApexRecord
		for i := range stored {
			if stored[i].Type == w.recordType {
				mine = &stored[i]
			}
		}
		if !r.ensureApexAddress(ctx, dom, fqdn, agent, w, ttl, mine, existing, p, cfg) {
			ok = false
		}
	}
	if ok {
		r.dnsConverged(dom)
	}
}

// apexReleaseReason decides whether the domain's stored record of a family
// agent has no wanted address for may be released, and says why. It may when
// the operator took the family out of the agent's anchor, when the agent is
// in DDNS mode (its address of that family was reported gone), or when the
// record holds another agent's address. A static agent that merely stopped
// reporting an address of the family keeps the record and its stored
// address, like its static anchor: releasing it would let the agent leave
// the address out once and then report any new one, which updateApexAddress
// otherwise holds back.
func apexReleaseReason(agent *models.Agent, rec *models.DomainApexRecord) (string, bool) {
	switch {
	case !agent.AnchorFamilies.Publishes(rec.Type):
		return "the agent no longer publishes this address family", true
	case agent.DNSMode == models.DNSModeDDNS:
		return "agent " + agent.Name + " reports no address of this family any more", true
	case rec.AgentID != "" && rec.AgentID != agent.ID:
		return "the domain moved to agent " + agent.Name + ", which has no address of this family", true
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
		dErr := p.DeleteRecord(ctx, cfg, rec.RecordID)
		if errors.Is(dErr, provider.ErrRecordNotFound) {
			id, lErr := r.unreadApexRecordID(ctx, dom, fqdn, rec.Type, p, cfg)
			if lErr != nil {
				r.failDomainDNS(dom, fmt.Sprintf("cannot read the DNS records at %s to delete the %s record, retrying next cycle: %v", fqdn, rec.Type, lErr), "")
				return false
			}
			if id != "" {
				rec.RecordID = id
				dErr = p.DeleteRecord(ctx, cfg, id)
			}
		}
		switch {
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
	r.apexUnread.Delete(apexKey{dom.ID, rec.Type})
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
		i := slices.IndexFunc(ofType, func(rec provider.Record) bool { return rec.ID == mine.RecordID })
		if i < 0 {
			var ok bool
			if i, mine, ok = r.unreadApexRecord(dom, fqdn, w, mine, ofType); !ok {
				return false
			}
		}
		if i >= 0 {
			if others := without(ofType, i); len(others) > 0 {
				r.apexConflict(dom, fqdn, w, others)
				return false
			}
			return r.updateApexAddress(ctx, dom, fqdn, agent, w, ttl, mine, &ofType[i], p, cfg)
		}
		// The stored record is gone, or its id changed: providers that keep
		// record sets put the value into the id. Resolve by name below; a
		// record with the address takes the stored ownership over. A static
		// agent's record is looked for, or created again, with the address it
		// holds, not a newly reported one (updateApexAddress).
		if ip, held := heldApexAddress(agent, w, mine); held {
			w.ip = ip
		}
		log.Printf("reconciler: %s record %s of domain %d not found at %s, resolving by name", w.recordType, mine.RecordID, dom.ID, fqdn)
	}

	// A record NurProxy created for this domain and released when it left the
	// apex is taken back whatever its address; the next pass corrects it
	// (stored without an agent, so it follows the current one).
	for i := range ofType {
		owned, queued, qErr := r.db.QueuedDomainDNSRecord(ofType[i].ID, dom.ZoneID)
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
		managed := mine != nil && mine.Managed
		if !r.storeApexAddress(dom, fqdn, w, match.ID, managed, true, agent.ID) {
			return false
		}
		r.apexUnread.Delete(apexKey{dom.ID, w.recordType})
		if mine == nil {
			r.auditDNS("domain", ref, "dns_adopted", fmt.Sprintf("adopted existing %s %s -> %s", w.recordType, fqdn, w.ip))
		}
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

// updateApexAddress moves the domain's record to agent's current address w
// and TTL. Like the agent's own anchor, a record written for an agent outside
// DDNS mode keeps the address stored with it when that agent reports a new
// one: only DDNS follows an address, while a move to another agent
// (failover, another server) always takes the record along. A record that no
// longer holds the address it should have was changed at the provider and is
// set back. The record's id is read again after an address change, since
// providers that keep record sets derive it from the value.
func (r *Reconciler) updateApexAddress(ctx context.Context, dom *models.Domain, fqdn string, agent *models.Agent, w apexAddress, ttl int, mine *models.DomainApexRecord, rec *provider.Record, p provider.Provider, cfg json.RawMessage) bool {
	key := apexKey{dom.ID, w.recordType}
	ref := fmt.Sprintf("%d", dom.ID)
	target, held := heldApexAddress(agent, w, mine)
	if held {
		if prev, seen := r.apexHeld.Swap(key, w.ip); !seen || prev.(string) != w.ip {
			r.auditDNS("domain", ref, "dns_address_held", fmt.Sprintf("agent %s reports %s, %s %s keeps %s: only an agent in DDNS mode moves the record to a new address", agent.Name, w.ip, w.recordType, fqdn, target))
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
		if err := provider.PatchOrUpdate(ctx, p, cfg, rec.ID, patch, full); err != nil {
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
	// The record holds target, the agent's address, now.
	if mine.AgentID != agent.ID || mine.Content != target {
		if err := r.db.SetDomainApexRecordAddress(dom.ID, w.recordType, agent.ID, target); err != nil {
			r.failDomainDNS(dom, fmt.Sprintf("could not store the address of the %s record at %s, retrying next cycle: %v", w.recordType, fqdn, err), "")
			return false
		}
	}
	if !contentDrift {
		return true
	}
	after, err := lookupRecordsByName(ctx, p, cfg, fqdn)
	if err != nil {
		// The stored id may be stale now. Remember the address written, so
		// the next pass or the teardown can still tell the record is the
		// domain's, even if the agent's address moved on meanwhile.
		r.apexUnread.Store(key, target)
		log.Printf("reconciler: cannot read back the %s record at %s after the update, resolving it next cycle: %v", w.recordType, fqdn, err)
		return false
	}
	r.apexUnread.Delete(key)
	if m := matchingRecord(after, w.recordType, target); m != nil && m.ID != mine.RecordID {
		return r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, target}, m.ID, mine.Managed, false, agent.ID)
	}
	return true
}

// heldApexAddress returns the address the family's record should hold for
// agent: the one stored with it when the record was written for this agent
// and the agent is not in DDNS mode (held true, when it differs from the
// reported w.ip), otherwise w.ip.
func heldApexAddress(agent *models.Agent, w apexAddress, mine *models.DomainApexRecord) (string, bool) {
	if mine != nil && agent.DNSMode != models.DNSModeDDNS && mine.AgentID == agent.ID && mine.Content != "" && !sameRecordContent(mine.Content, w.ip) {
		return mine.Content, true
	}
	return w.ip, false
}

// apexKey names one family's record of one domain.
type apexKey struct {
	domainID   int64
	recordType string
}

// unreadApexRecord resolves the domain's record of a family whose stored id
// is not at the apex, after an update whose id could not be read back
// (apexUnread): the record holding the address written then is the
// domain's, with the stored ownership, and its id is stored. It returns the
// record's index in ofType (-1 when there is none) and the stored record,
// and false when storing failed.
func (r *Reconciler) unreadApexRecord(dom *models.Domain, fqdn string, w apexAddress, mine *models.DomainApexRecord, ofType []provider.Record) (int, *models.DomainApexRecord, bool) {
	key := apexKey{dom.ID, w.recordType}
	v, ok := r.apexUnread.Load(key)
	if !ok {
		return -1, mine, true
	}
	written, _ := v.(string)
	i := slices.IndexFunc(ofType, func(rec provider.Record) bool { return sameRecordContent(rec.Content, written) })
	if i < 0 {
		return -1, mine, true
	}
	if !r.storeApexAddress(dom, fqdn, apexAddress{w.recordType, written}, ofType[i].ID, mine.Managed, true, mine.AgentID) {
		return -1, mine, false
	}
	r.apexUnread.Delete(key)
	log.Printf("reconciler: %s record of domain %d at %s resolved to %s by the address last written", w.recordType, dom.ID, fqdn, ofType[i].ID)
	resolved := *mine
	resolved.RecordID = ofType[i].ID
	resolved.Content = written
	return i, &resolved, true
}

// unreadApexRecordID returns the id of the managed record whose stored id
// went stale after an unread update (apexUnread), looked up at the apex by
// the address written. It returns "" when there is none.
func (r *Reconciler) unreadApexRecordID(ctx context.Context, dom *models.Domain, fqdn, recordType string, p provider.Provider, cfg json.RawMessage) (string, error) {
	v, ok := r.apexUnread.Load(apexKey{dom.ID, recordType})
	if !ok {
		return "", nil
	}
	recs, err := lookupRecordsByName(ctx, p, cfg, fqdn)
	if err != nil {
		return "", err
	}
	written, _ := v.(string)
	if m := matchingRecord(recs, recordType, written); m != nil {
		return m.ID, nil
	}
	return "", nil
}

// apexConflict reports records at the apex that stand in the way of the
// domain's address record. NurProxy never replaces them by itself.
func (r *Reconciler) apexConflict(dom *models.Domain, fqdn string, w apexAddress, recs []provider.Record) {
	msg := fmt.Sprintf("a DNS record at %s stands in the way of the %s record → %s. Current: %s. Take the DNS over from the domain's page, or change it at your DNS provider; NurProxy won't overwrite a record it didn't create.", fqdn, w.recordType, w.ip, describeRecords(recs))
	r.failDomainDNS(dom, msg, "dns_conflict")
}

// without returns recs without the element at i.
func without(recs []provider.Record, i int) []provider.Record {
	out := make([]provider.Record, 0, len(recs)-1)
	out = append(out, recs[:i]...)
	return append(out, recs[i+1:]...)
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
			}
			dErr := p.DeleteRecord(ctx, cfg, rec.RecordID)
			if errors.Is(dErr, provider.ErrRecordNotFound) {
				// An update whose new id was never read back left a stale
				// id; the record is found by the address written.
				id, lErr := r.unreadApexRecordID(ctx, dom, fqdn, rec.Type, p, cfg)
				if lErr != nil {
					log.Printf("reconciler: cannot read the records at %s to find the %s record of domain %d, retrying next cycle: %v", fqdn, rec.Type, dom.ID, lErr)
					return false
				}
				if id != "" {
					rec.RecordID = id
					dErr = p.DeleteRecord(ctx, cfg, id)
				}
			}
			switch {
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
		r.apexUnread.Delete(apexKey{dom.ID, rec.Type})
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
	for i := range domains {
		dom := &domains[i]
		if ctx.Err() != nil {
			return
		}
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
				r.reconcileDomainDNSByID(ctx, dom.ID)
				break
			}
		}
	}
}

// apexTakeoverPlan works out a takeover of the apex for address records:
// only the A, AAAA and CNAME records that differ from the wanted addresses
// are deleted, except the domain's own records in keep (apexTakeoverKeep).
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

// apexTakeoverKeep returns the ids of the domain's stored records a takeover
// leaves alone: those of a family agent has no wanted address for that the
// DNS pass keeps too (apexReleaseReason), such as a static agent's record
// whose address is merely not reported at the moment. Deleting it would
// leave the row behind and let the record come back with whatever address
// the agent reports next.
func apexTakeoverKeep(agent *models.Agent, want []apexAddress, stored []models.DomainApexRecord) []string {
	var keep []string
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
