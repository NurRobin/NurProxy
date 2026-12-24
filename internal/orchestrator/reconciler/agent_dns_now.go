package reconciler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// fastDNSTTL is the TTL in seconds of records that have to move quickly: the
// anchor of an agent in DDNS mode and the CNAME of a domain with failover
// backups. Resolvers then hold the old address for at most a minute after a
// change. Every other record keeps the provider's default.
const fastDNSTTL = 60

// agentDNSTimeout bounds one on-demand anchor pass.
const agentDNSTimeout = 30 * time.Second

// anchorTTL is the TTL the agent's anchor records should have.
func anchorTTL(a *models.Agent) int {
	if a.DNSMode == models.DNSModeDDNS {
		return fastDNSTTL
	}
	return 0
}

// domainTTL is the TTL a domain's CNAME should have.
func domainTTL(failover bool) int {
	if failover {
		return fastDNSTTL
	}
	return 0
}

// recordTTLPatch returns a patch that sets rec's TTL to ttl, or an empty one
// when ttl is the provider default (0) or rec has it already. A record whose
// wanted TTL went back to the default keeps what it has.
func recordTTLPatch(rec *provider.Record, ttl int) provider.RecordPatch {
	if ttl <= 0 || rec.TTL == ttl {
		return provider.RecordPatch{}
	}
	return provider.RecordPatch{TTL: &ttl}
}

// ttlWord names a stored TTL for the audit log.
func ttlWord(ttl int) string {
	if ttl <= 1 {
		return "auto"
	}
	return fmt.Sprintf("%d s", ttl)
}

// agentDNSLock returns the lock that serializes anchor passes for one agent.
func (r *Reconciler) agentDNSLock(agentID string) *sync.Mutex {
	l, _ := r.agentDNSLocks.LoadOrStore(agentID, &sync.Mutex{})
	return l.(*sync.Mutex)
}

// ReconcileAgentDNSNow runs the anchor phase for one agent at once, so an
// address a heartbeat just changed reaches DNS within seconds instead of at
// the next cycle, and then the DNS pass of the apex domains that carry a copy
// of its addresses (REQ-778). Best-effort: the cycle runs the same passes as
// a backstop.
func (r *Reconciler) ReconcileAgentDNSNow(agentID string) {
	r.idle.forget(agentCheckKey(agentID))
	ctx, cancel := context.WithTimeout(context.Background(), agentDNSTimeout)
	r.reconcileAgentDNSByID(ctx, agentID)
	cancel()
	// Their own time: the anchor's provider may have used up all of it, and
	// the apex domains can be at another one.
	ctx, cancel = context.WithTimeout(context.Background(), agentDNSTimeout)
	defer cancel()
	r.reconcileAgentApexDomains(ctx, agentID)
}
