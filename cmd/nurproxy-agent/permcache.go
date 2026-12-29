package main

import (
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/proxy/permcheck"
)

// permissionOKEvery is how long a passing permission probe is reused. A
// failing one is redone on every beat, so a granted right clears quickly.
const permissionOKEvery = 5 * time.Minute

// permissionResult is one run of the §12 permission probe.
type permissionResult struct {
	res     permcheck.Result
	rem     *permcheck.Remediation
	dirs    []string
	checked bool
}

// permissionCache reuses a passing probe for the same backend. The probe
// writes a file into every config dir and runs the proxy's config test
// (nginx -t), which is too much for every heartbeat.
type permissionCache struct {
	every time.Duration
	now   func() time.Time

	mu    sync.Mutex
	valid bool
	key   string
	at    time.Time
	last  permissionResult
}

func newPermissionCache(every time.Duration) *permissionCache {
	return &permissionCache{every: every, now: time.Now}
}

// get returns the cached result for key while it passed and is fresh, and
// runs probe otherwise.
func (c *permissionCache) get(key string, probe func() permissionResult) permissionResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.valid && c.key == key && c.last.checked && c.last.res.OK() && now.Sub(c.at) < c.every {
		return c.last
	}
	c.last, c.key, c.at, c.valid = probe(), key, now, true
	return c.last
}

// invalidate makes the next get probe again.
func (c *permissionCache) invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.valid = false
}
