package stream

import (
	"context"
	"log"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// StateStore keeps the last cleanly applied desired state on disk for the
// offline start (offline.Store).
type StateStore interface {
	Save(set proxymodel.IntentSet, rev string) error
	Remove() error
}

// WithStateStore makes the client save every cleanly applied set to s. Nil
// keeps nothing on disk.
func (c *Client) WithStateStore(s StateStore) *Client {
	c.state = s
	return c
}

// persist saves set with revision rev unless the store already holds that
// revision of a set with fingerprint fp. Called with applyMu held.
func (c *Client) persist(set proxymodel.IntentSet, rev, fp string) {
	if c.state == nil {
		return
	}
	c.applyStateMu.Lock()
	same := c.savedFP == fp && c.savedRev == rev
	c.applyStateMu.Unlock()
	if same {
		return
	}
	if err := c.state.Save(set, rev); err != nil {
		log.Printf("WARNING: could not store the applied state for an offline start: %v", err)
		return
	}
	c.applyStateMu.Lock()
	c.savedFP, c.savedRev = fp, rev
	c.applyStateMu.Unlock()
}

// ApplyStored puts the desired state from the state file live at an offline
// start, before the orchestrator has been reached. It takes the same path as
// a pushed set, with these differences: the certificates come from the cert
// store (the stored set has no private keys), nothing is pruned, no
// recovery runs, file artifacts of a host proxy are left alone, and no ACK
// is sent. Applied cleanly, rev becomes the revision the agent reports and
// names when it opens its stream, so an unchanged state is not pushed again.
func (c *Client) ApplyStored(ctx context.Context, set proxymodel.IntentSet, rev string) {
	c.apply(ctx, set, rev, true)
}

// Revoke takes the stored state back after the orchestrator answered that
// this agent is no longer adopted: it deletes the state file and forgets the
// applied state, so neither a proxy restart nor a reconnect puts the routes
// back. With clearProxy (the built-in proxy) it also removes every route and
// provided certificate from the running Caddy. A host proxy's files
// (existing mode) are never touched.
func (c *Client) Revoke(ctx context.Context, clearProxy bool) {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if c.state != nil {
		if err := c.state.Remove(); err != nil {
			log.Printf("WARNING: could not delete the stored state: %v", err)
		}
	}
	c.applyStateMu.Lock()
	c.lastSet, c.lastRev, c.lastStored = nil, "", false
	c.lastApplyClean, c.lastApplyFP = false, ""
	c.savedFP, c.savedRev = "", ""
	c.applyStateMu.Unlock()
	c.setApplied("", nil, false)
	if !clearProxy {
		return
	}
	if err := c.caddy.ClearRoutes(ctx); err != nil {
		log.Printf("WARNING: could not clear the routes of the revoked state: %v", err)
	}
	if err := c.caddy.EnsureServerTLS(ctx, nil); err != nil {
		log.Printf("WARNING: could not unload the certificates of the revoked state: %v", err)
	}
	if cfg, ok := c.caddy.(proxy.ServerClientIPConfigurer); ok {
		if err := cfg.EnsureServerClientIP(ctx, nil); err != nil {
			log.Printf("WARNING: could not remove the client address settings of the revoked state: %v", err)
		}
	}
	c.setManaged(map[string]managedArtifact{})
}

func failedReports(reports []proxymodel.ArtifactReport) int {
	n := 0
	for _, r := range reports {
		if r.Error != "" {
			n++
		}
	}
	return n
}
