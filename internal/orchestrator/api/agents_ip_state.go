package api

import (
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ipGoneBeats is how many heartbeats in a row must report a family as "none"
// before the stored address of that family is forgotten. One lookup can fail
// for a moment; three in a row describe the host.
const ipGoneBeats = 3

// ipGoneCounter counts consecutive "none" reports per agent and family. It
// lives in memory: after a restart the count starts over, which only delays
// forgetting an address.
type ipGoneCounter struct {
	mu     sync.Mutex
	counts map[string][2]int // agent ID -> [v4, v6]
}

// observe records one heartbeat's ip_state and reports, per family, whether
// the stored address should now be forgotten. Any state other than "none"
// ("ok", "error", missing) resets the count; a nil state (an older agent)
// never forgets anything.
func (c *ipGoneCounter) observe(agentID string, st *models.PublicIPState) (clear4, clear6 bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st == nil {
		delete(c.counts, agentID)
		return false, false
	}
	if c.counts == nil {
		c.counts = map[string][2]int{}
	}
	n := c.counts[agentID]
	for i, v := range [2]string{st.V4, st.V6} {
		if v == models.IPStateNone {
			n[i] = min(n[i]+1, ipGoneBeats)
		} else {
			n[i] = 0
		}
	}
	if n == ([2]int{}) {
		delete(c.counts, agentID)
	} else {
		c.counts[agentID] = n
	}
	return n[0] >= ipGoneBeats, n[1] >= ipGoneBeats
}

// forget drops the counts of a deleted agent.
func (c *ipGoneCounter) forget(agentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.counts, agentID)
}

// errAnchorFamilies is the answer to an unknown anchor_families value.
const errAnchorFamilies = `anchor_families must be "both", "v4" or "v6"`
