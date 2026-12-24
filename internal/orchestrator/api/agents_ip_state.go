package api

import (
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	// ipGoneBeats is how many heartbeats in a row must report a family as
	// "none" before the stored address of that family is forgotten. One lookup
	// can fail for a moment; three in a row describe the host.
	ipGoneBeats = 3
	// ipGoneAfter is how long they must span: a starting agent sends several
	// heartbeats within seconds.
	ipGoneAfter = 45 * time.Second
	// ipGoneAfterUnchecked is ipGoneAfter for the IPv6 "none" of an agent that
	// does not say it was checked (models.PublicIPState.Checked). Such an agent
	// looks only every 30 minutes and repeats the answer in between, so three
	// checks take an hour.
	ipGoneAfterUnchecked = 65 * time.Minute
	// ipGoneGap ends a row: after a longer silence the count starts over.
	ipGoneGap = 5 * time.Minute
)

// ipGoneCounter counts consecutive "none" reports per agent and family. It
// lives in memory: after a restart the count starts over, which only delays
// forgetting an address.
type ipGoneCounter struct {
	mu   sync.Mutex
	runs map[string][2]ipGoneRun // agent ID -> [v4, v6]
	// now is replaced in tests; nil means time.Now.
	now func() time.Time
}

// ipGoneRun is a row of "none" reports for one family.
type ipGoneRun struct {
	beats       int
	first, last time.Time
}

// observe records one heartbeat's ip_state and reports, per family, whether
// the stored address should now be forgotten. Any state other than "none"
// ("ok", "error", missing) resets the count; a nil state (an older agent)
// never forgets anything.
func (c *ipGoneCounter) observe(agentID string, st *models.PublicIPState) (clear4, clear6 bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st == nil {
		delete(c.runs, agentID)
		return false, false
	}
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	after := [2]time.Duration{ipGoneAfter, ipGoneAfter}
	if !st.Checked {
		after[1] = ipGoneAfterUnchecked
	}
	runs := c.runs[agentID]
	var gone [2]bool
	for i, v := range [2]string{st.V4, st.V6} {
		n := &runs[i]
		if v != models.IPStateNone {
			*n = ipGoneRun{}
			continue
		}
		if n.beats == 0 || now.Sub(n.last) > ipGoneGap {
			*n = ipGoneRun{first: now}
		}
		n.beats, n.last = min(n.beats+1, ipGoneBeats), now
		gone[i] = n.beats >= ipGoneBeats && now.Sub(n.first) >= after[i]
	}
	if runs == ([2]ipGoneRun{}) {
		delete(c.runs, agentID)
	} else {
		if c.runs == nil {
			c.runs = map[string][2]ipGoneRun{}
		}
		c.runs[agentID] = runs
	}
	return gone[0], gone[1]
}

// forget drops the counts of a deleted agent.
func (c *ipGoneCounter) forget(agentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.runs, agentID)
}

// errAnchorFamilies is the answer to an unknown anchor_families value.
const errAnchorFamilies = `anchor_families must be "both", "v4" or "v6"`
