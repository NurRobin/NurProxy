package stream

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maxReasonItems bounds how many paths or hosts a resync reason names.
const maxReasonItems = 5

// SyncState is what the heartbeat reports about the desired state: the
// revision last applied cleanly (empty when none, or after a failed apply)
// and whether the agent saw local divergence and asks for a full push.
type SyncState struct {
	AppliedRevision string
	Resync          bool
	ResyncReason    string
}

// WithRevisions turns on the desired_revision feature (see
// models.AgentFeatureDesiredRevision). Off, the client ignores the revision of
// a push and reports none, as an agent that predates the feature.
func (c *Client) WithRevisions(on bool) *Client {
	c.revisions = on
	return c
}

// WithDropPushFile makes the client drop one desired-state push whenever the
// file at path exists, removing the file. Sandbox tests use it to lose a push.
func (c *Client) WithDropPushFile(path string) *Client {
	c.dropPushFile = path
	return c
}

// dropPush reports whether to drop this desired-state push (WithDropPushFile).
func (c *Client) dropPush() bool {
	if c.dropPushFile == "" {
		return false
	}
	if err := os.Remove(c.dropPushFile); err != nil {
		return false
	}
	log.Printf("Stream: dropping a desired-state push (%s)", c.dropPushFile)
	return true
}

// setApplied records the outcome of an apply of the set with revision rev.
// A clean apply clears a pending resync request; any other outcome forgets
// the applied revision, so the next heartbeat shows the agent is behind.
func (c *Client) setApplied(rev string, certHosts []string, clean bool) {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if !clean {
		c.appliedRev, c.certHosts = "", nil
		return
	}
	c.appliedRev, c.certHosts = rev, certHosts
	c.resync, c.resyncReason = false, ""
}

// reportsClean reports whether no artifact of an apply failed.
func reportsClean(reports []proxymodel.ArtifactReport) bool {
	for _, r := range reports {
		if r.Error != "" {
			return false
		}
	}
	return true
}

// stampCerts records the installed state of the pushed certs, so SyncState
// notices when one is removed or replaced on the host, and returns their
// hosts.
func (c *Client) stampCerts(certs []proxymodel.CertBundle) []string {
	if c.certStore == nil || len(certs) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(certs))
	for _, cb := range certs {
		hosts = append(hosts, cb.Host)
	}
	c.certStore.Stamp(hosts)
	return hosts
}

// SyncState checks what the last clean apply put on the host — the
// certificate files and the managed config files — and returns the state for
// the next heartbeat. A missing or replaced certificate, or a missing config
// file, sets a resync request that stays until a clean apply. It only stats
// files. A file the agent cannot see (the root helper's certificates) is
// left to the orchestrator's periodic full sync; a changed config file is
// drift, reported through ManagedChecksums.
func (c *Client) SyncState() SyncState {
	if !c.revisions {
		return SyncState{}
	}
	c.syncMu.Lock()
	st := SyncState{AppliedRevision: c.appliedRev, Resync: c.resync, ResyncReason: c.resyncReason}
	certHosts := c.certHosts
	c.syncMu.Unlock()
	if st.Resync || st.AppliedRevision == "" {
		return st
	}

	var reasons []string
	if c.certStore != nil && len(certHosts) > 0 {
		if bad := c.certStore.Verify(certHosts); len(bad) > 0 {
			reasons = append(reasons, "certificate files missing or replaced: "+listSome(bad))
		}
	}
	if missing := c.missingManagedFiles(); len(missing) > 0 {
		reasons = append(reasons, "managed config files missing: "+listSome(missing))
	}
	if len(reasons) == 0 {
		return st
	}
	reason := strings.Join(reasons, "; ")
	c.syncMu.Lock()
	// An apply that finished meanwhile already wrote what was missing.
	if c.appliedRev == st.AppliedRevision && !c.resync {
		c.resync, c.resyncReason = true, reason
	}
	st = SyncState{AppliedRevision: c.appliedRev, Resync: c.resync, ResyncReason: c.resyncReason}
	c.syncMu.Unlock()
	if st.Resync {
		// The next push must apply in full: what is on the host no longer
		// matches the last apply the suppression gate remembers.
		c.applyStateMu.Lock()
		c.lastApplyClean = false
		c.applyStateMu.Unlock()
	}
	return st
}

// resumeRevision is the revision the agent names when it opens a stream, so
// the orchestrator can skip the connect push: the last cleanly applied one,
// and none while the agent asks for a resync or revisions are off.
func (c *Client) resumeRevision() string {
	st := c.SyncState()
	if st.Resync {
		return ""
	}
	return st.AppliedRevision
}

// missingManagedFiles returns the managed config files that no longer exist.
func (c *Client) missingManagedFiles() []string {
	c.managedMu.RLock()
	paths := make([]string, 0, len(c.managed))
	for _, m := range c.managed {
		if m.targetKind == string(proxy.TargetKindFile) && m.targetPath != "" {
			paths = append(paths, m.targetPath)
		}
	}
	c.managedMu.RUnlock()
	var missing []string
	for _, p := range paths {
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	return missing
}

func listSome(items []string) string {
	if len(items) <= maxReasonItems {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:maxReasonItems], ", "), len(items)-maxReasonItems)
}
