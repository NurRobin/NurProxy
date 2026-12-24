package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// idleChecks spreads the reads that only look for drift over the day, for
// providers whose account has a small request limit
// (provider.ProviderInfo.IdleReadsPerDay). A pass whose wanted and stored state
// is the same as at the last settled pass leaves the provider alone until the
// check interval has passed. The interval grows with the number of records on
// the account, so together they stay within its limit. Any change of the
// wanted state is a different state and is acted on at once.
//
// A pass that keeps failing with the same wanted state because the provider
// rejects it, such as a create or a delete its token may not make, is repeated
// after a growing wait, up to the check interval. One that failed because the
// provider was out of order or its request limit reached does not wait for
// that: it runs again as soon as another request shows that the provider works
// (outageOver), or as one of the few that find out (providerOutage).
//
// It lives in memory: after a restart every record is read once.
type idleChecks struct {
	mu      sync.Mutex
	entries map[string]*idleCheck
}

// idleCheck is one domain's or agent's DNS pass.
type idleCheck struct {
	loads []readLoad
	// counted are the requests the last pass made, per account: one that found
	// a conflict or tried to write makes more than loads says.
	counted map[string]int
	// state is what the last settled pass worked with ("" for none) and at when
	// it ran; next is the state of the pass running now.
	state, next string
	at          time.Time
	// conflicts counts the conflicts the running pass reported.
	conflicts int
	// tried is what the last pass wanted and triedAt when it started; open
	// says that it has not settled. failures counts the passes that asked a
	// provider for the same thing and did not settle.
	tried    string
	triedAt  time.Time
	open     bool
	failures int
	// down: the last pass met an outage or a reached limit, so it says nothing
	// about whether the provider accepts the change. heldUntil is when the pause
	// of the zone's writes it met ends; reading the records before is no use.
	down      bool
	heldUntil time.Time
	// outage is the account or zone (providerPauses.outages) whose outage the
	// last pass met, "" for none, and denied says that it was only held back
	// by it and did not fail itself.
	outage string
	denied bool
	// insist: the running pass was forced, so an outage does not hold it back.
	insist bool
	// forced: the next pass goes to the provider whatever the last one found
	// (forget).
	forced bool
}

const (
	// idleFreeRetries is how many failed passes in a row are repeated on the
	// next cycle before the wait between them grows.
	idleFreeRetries = 2
	// idleRetryBase is the unit of that wait, which doubles with each failure.
	idleRetryBase = time.Minute
)

// retryWait is how long to wait after the last of failures failed passes.
func retryWait(failures int, longest time.Duration) time.Duration {
	if failures <= idleFreeRetries {
		return 0
	}
	return min(idleRetryBase<<min(failures-idleFreeRetries, 20), longest)
}

// readLoad is what one pass normally reads from one DNS account.
type readLoad struct {
	account string
	perDay  int // provider.ProviderInfo.IdleReadsPerDay
	reads   int
}

func newReadLoad(p provider.Provider, cfg json.RawMessage, reads int) readLoad {
	info := p.Info()
	return readLoad{account: providerAccount(info.ID, cfg), perDay: info.IdleReadsPerDay, reads: reads}
}

// due reports whether the pass key should go to the provider now. Without a
// limited account among loads it always should. wanted is everything the pass
// works with, except dnsError, the error an earlier pass stored: a new error
// text is no reason to try the same thing again sooner.
func (c *idleChecks) due(key, wanted, dnsError string, loads []readLoad, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	limited := false
	for _, l := range loads {
		limited = limited || l.perDay > 0 && l.reads > 0
	}
	if !limited {
		delete(c.entries, key)
		return true
	}
	e := c.entries[key]
	if e == nil {
		if c.entries == nil {
			c.entries = map[string]*idleCheck{}
		}
		e = &idleCheck{}
		c.entries[key] = e
	}
	for _, l := range loads {
		wanted += "|" + l.account
	}
	state := wanted + "|" + dnsError
	e.loads, e.next = loads, state
	insist := e.forced
	if e.forced {
		e.forced, e.state, e.tried, e.open, e.failures = false, "", "", false, 0
	}
	if e.state == state && !now.Before(e.at) && now.Sub(e.at) < c.interval(loads) {
		return false
	}
	if e.tried != wanted {
		e.failures = 0
	} else if !now.Before(e.triedAt) {
		if now.Before(e.heldUntil) {
			return false
		}
		if !e.open || !e.down && len(e.counted) > 0 {
			if e.open { // count the failure once
				e.failures++
				e.open = false
			}
			if e.failures > 0 && now.Sub(e.triedAt) < retryWait(e.failures, c.interval(loads)) {
				return false
			}
		}
	}
	// Until this pass settles nothing is known to be in place: it may write
	// half of what it wants, and the state before it must not count then.
	e.state, e.tried, e.triedAt, e.open = "", wanted, now, true
	e.counted, e.conflicts = map[string]int{}, 0
	e.down, e.heldUntil = false, time.Time{}
	e.outage, e.denied, e.insist = "", false, insist
	return true
}

// unavailable notes that the pass ctx belongs to met an outage or a reached
// request limit. until is when the zone takes writes again, zero when that is
// not what stopped the pass.
func (c *idleChecks) unavailable(ctx context.Context, until time.Time) {
	key, ok := ctx.Value(idleCheckKey{}).(string)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		e.down = true
		if until.After(e.heldUntil) {
			e.heldUntil = until
		}
	}
}

// outagePass returns the pass ctx belongs to. The same domain or agent with
// another wanted state is another pass.
func (c *idleChecks) outagePass(ctx context.Context) outagePass {
	key, ok := ctx.Value(idleCheckKey{}).(string)
	if !ok {
		return outagePass{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil {
		return outagePass{}
	}
	return outagePass{id: e.passID(key), insist: e.insist}
}

// passID is the outagePass.id of the last pass of e, the entry of key.
func (e *idleCheck) passID(key string) string { return key + "|" + e.tried }

// heldByOutage is unavailable for a pass that was not let through to outage.
func (c *idleChecks) heldByOutage(ctx context.Context, outage string, until time.Time) {
	c.unavailable(ctx, until)
	c.metOutage(ctx, outage, true)
}

// failedByOutage is unavailable for a pass whose own request met outage. When
// that put off the next probe (renewed), the other passes the outage stopped
// wait as well instead of reading their records for nothing. One that has not
// failed in this outage yet (failed are the ones that did, by outagePass.id)
// does not: it may find that the provider works for it.
func (c *idleChecks) failedByOutage(ctx context.Context, outage string, until time.Time, renewed bool, failed map[string]bool) {
	c.unavailable(ctx, until)
	c.metOutage(ctx, outage, false)
	if !renewed || until.IsZero() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	spared := ""
	for key, e := range c.entries {
		if e.outage == outage && e.denied && !failed[e.passID(key)] && (spared == "" || key < spared) {
			spared = key
		}
	}
	for key, e := range c.entries {
		if e.outage == outage && key != spared {
			e.heldUntil = until
		}
	}
}

func (c *idleChecks) metOutage(ctx context.Context, outage string, denied bool) {
	key, _ := ctx.Value(idleCheckKey{}).(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil || denied && e.outage == outage {
		return // the pass's own failure outweighs that its next call was held back
	}
	e.outage, e.denied = outage, denied
}

// outageOver lets the passes outage stopped run again, after the pass ctx
// belongs to got an answer. One that failed itself counts as a failure of its
// own from here on: when only its record cannot be read or written, the wait
// between its attempts has to grow.
func (c *idleChecks) outageOver(ctx context.Context, outage string) {
	key, _ := ctx.Value(idleCheckKey{}).(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if k == key || e.outage != outage {
			continue
		}
		if !e.denied {
			e.down = false
		}
		e.outage, e.denied, e.heldUntil = "", false, time.Time{}
	}
}

// idleCheckKey is the context key of the pass a provider call belongs to.
type idleCheckKey struct{}

// countRequests returns a context whose requests count for the pass key.
func countRequests(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, idleCheckKey{}, key)
}

// request counts one request at account for the pass ctx belongs to.
func (c *idleChecks) request(ctx context.Context, account string) {
	key, ok := ctx.Value(idleCheckKey{}).(string)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		if e.counted == nil { // made by forget while the pass runs
			e.counted = map[string]int{}
		}
		e.counted[account]++
	}
}

// interval is how often each record of the accounts in loads may be read.
// Callers hold c.mu.
func (c *idleChecks) interval(loads []readLoad) time.Duration {
	var longest time.Duration
	for _, l := range loads {
		if l.perDay <= 0 {
			continue
		}
		reads := 0
		for _, e := range c.entries {
			usual := 0
			for _, o := range e.loads {
				if o.account == l.account {
					usual += o.reads
				}
			}
			reads += max(usual, e.counted[l.account])
		}
		longest = max(longest, 24*time.Hour*time.Duration(reads)/time.Duration(l.perDay))
	}
	return longest
}

// settled records that the running pass of key left nothing to do for the next
// one: the records are in place, or something stands in the way that only the
// operator can remove.
func (c *idleChecks) settled(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		e.settle(now)
	}
}

// conflict notes that the running pass of key met a record in the way.
func (c *idleChecks) conflict(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		e.conflicts++
	}
}

// settledByConflicts is settled when all failures of the running pass were
// conflicts.
func (c *idleChecks) settledByConflicts(key string, failures int, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil && e.conflicts >= failures {
		e.settle(now)
	}
}

func (e *idleCheck) settle(now time.Time) {
	e.state, e.at, e.open, e.failures = e.next, now, false, 0
	e.outage, e.denied, e.heldUntil = "", false, time.Time{}
}

// forget makes the next pass of key go to the provider. A pass that is running
// now cannot undo that by settling: it may have read before whatever the caller
// knows about happened.
func (c *idleChecks) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil { // a new domain or agent, whose first pass must not wait either
		if c.entries == nil {
			c.entries = map[string]*idleCheck{}
		}
		e = &idleCheck{}
		c.entries[key] = e
	}
	e.forced = true
}

// retain drops the entries whose key starts with prefix and is not in known,
// so deleted domains and agents no longer count.
func (c *idleChecks) retain(prefix string, known map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.entries {
		if strings.HasPrefix(key, prefix) && !known[key] {
			delete(c.entries, key)
		}
	}
}

const (
	domainCheckPrefix = "domain:" // also a domain's teardown
	agentCheckPrefix  = "agent:"
	// A queued delete has no settled state: it is done or tried again.
	domainCleanupCheckPrefix = "domain-cleanup:"
	anchorCleanupCheckPrefix = "anchor-cleanup:"
)

func domainCheckKey(id int64) string { return fmt.Sprintf("%s%d", domainCheckPrefix, id) }
func agentCheckKey(id string) string { return agentCheckPrefix + id }

func domainCleanupCheckKey(id int64) string { return fmt.Sprintf("%s%d", domainCleanupCheckPrefix, id) }
func anchorCleanupCheckKey(id int64) string { return fmt.Sprintf("%s%d", anchorCleanupCheckPrefix, id) }

// deleteDue is idleChecks.due for deleting records, described by what, through
// p. It returns the context to delete them with.
func (r *Reconciler) deleteDue(ctx context.Context, key string, p provider.Provider, cfg json.RawMessage, what ...any) (context.Context, bool) {
	if !r.idle.due(key, "delete "+fmt.Sprintf("%#v", what), "", []readLoad{newReadLoad(p, cfg, 1)}, r.clock()) {
		return ctx, false
	}
	return countRequests(ctx, key), true
}

// domainSettled is idleChecks.settled for a domain's pass.
func (r *Reconciler) domainSettled(dom *models.Domain) {
	r.idle.settled(domainCheckKey(dom.ID), r.clock())
}

// anchorState is everything about an agent its anchor records and the apex
// records copied from them depend on.
func anchorState(a *models.Agent) string {
	return fmt.Sprintf("%#v", []any{a.ID, a.FQDN, a.DNSMode, a.AnchorFamilies, a.PublicIP, a.PublicIP6, anchorOf(a, "A"), anchorOf(a, "AAAA")})
}

// cnameState is everything a domain's CNAME depends on, wanted and stored,
// except its DNS error.
func cnameState(dom *models.Domain, fqdn, target string, ttl int) string {
	proxied := "unset"
	if dom.Proxied != nil {
		proxied = fmt.Sprint(*dom.Proxied)
	}
	return fmt.Sprintf("%#v", []any{fqdn, target, ttl, proxied, dom.DNSRecordID, dom.DNSRecordContent, dom.DNSManaged})
}

// apexState is cnameState for an apex domain's address records.
func apexState(fqdn string, a *models.Agent, ttl int, stored []models.DomainApexRecord) string {
	return fmt.Sprintf("%#v", []any{fqdn, ttl, anchorState(a), stored})
}

// anchorReadLoad is what staticApexAddress reads at the agent's name: one
// listing per published family. It reports false for an agent in DDNS mode,
// whose addresses are not read, and when the name lies in no zone.
func (r *Reconciler) anchorReadLoad(a *models.Agent) (readLoad, bool) {
	if a.DNSMode == models.DNSModeDDNS {
		return readLoad{}, false
	}
	zoneID := a.DNSRecordZoneID
	if zoneID == "" {
		zoneID = a.DNSRecordZoneID6
	}
	if zoneID == "" {
		zones, err := r.db.ListAgentZones(a.ID)
		if err != nil {
			return readLoad{}, false
		}
		zone := matchZoneForFQDN(a.FQDN, zones)
		if zone == nil {
			return readLoad{}, false
		}
		zoneID = zone.ID
	}
	_, prov, p, ok := r.resolveDNS(zoneID)
	if !ok {
		return readLoad{}, false
	}
	reads := 0
	for _, recordType := range []string{"A", "AAAA"} {
		if a.AnchorFamilies.Publishes(recordType) {
			reads++
		}
	}
	return newReadLoad(p, json.RawMessage(prov.Config), reads), true
}
