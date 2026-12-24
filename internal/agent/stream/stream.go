// Package stream maintains the agent's long-lived outbound connection to the
// orchestrator. The agent dials out (so it works behind NAT) and holds a
// Server-Sent Events stream open; the orchestrator pushes the agent's desired
// route set down it. The agent applies the set to its local Caddy and reports
// back which routes it applied. This is the push half of the control plane; the
// heartbeat is the agent's periodic self-report.
package stream

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/logtail"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	apacheproxy "github.com/NurRobin/NurProxy/internal/agent/proxy/apache"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	nginxproxy "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"
	"github.com/NurRobin/NurProxy/internal/agent/recovery"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverypolicy"
)

const (
	maxBackoff = 30 * time.Second
	// maxLine bounds a single SSE data line; route snapshots can be large.
	maxLine = proxymodel.MaxStreamLineBytes
	// suppressionTTL bounds how long an unchanged push may skip the apply phase.
	// Suppression works off the agent's in-memory record of its last clean apply,
	// so out-of-band divergence it cannot see (a proxy restarted empty, a managed
	// file removed without the heartbeat catching it yet) must self-heal: at most
	// this much time passes before a full re-apply runs regardless.
	suppressionTTL = 10 * time.Minute
)

// caddyBackend is the subset of the bundled-Caddy proxy backend the stream
// drives. It is satisfied by *proxy/caddy.Backend (the admin-API Proxy
// implementation), so the agent reconciles routes through the proxy backend
// rather than the raw admin client.
//
// As of Phase 3 the orchestrator pushes *intent* (proxymodel.Route), so the
// agent renders each intent natively here (Render) before applying it — only the
// agent knows the host's proxy facts (§3/B1). The rendered artifact + checksum
// is then reported back atomically in the apply-ACK. EnsureServer is kept
// separate from a single Apply so the classic ports-80/443 bind-failure stays
// distinctly attributed (and clears health on success), exactly as before.
type caddyBackend interface {
	Info() proxy.Info
	EnsureServer(ctx context.Context) error
	ClearRoutes(ctx context.Context) error
	AddRoute(ctx context.Context, route json.RawMessage) error
	// Apply writes, validates, and activates file-backed artifacts atomically
	// (nginx/apache/external caddy, §10). The admin-API built-in Caddy uses
	// AddRoute instead; applyIntents dispatches by the rendered artifact's target
	// kind so a file backend actually writes + reloads rather than no-op'ing
	// through AddRoute.
	Apply(ctx context.Context, arts []proxy.Artifact) error
	// Prune removes NurProxy-generated artifacts not in the desired set, so a
	// deleted domain leaves no ghost vhost (§3). Called after Apply with the full
	// desired file-target set; a no-op for the admin-API Caddy.
	Prune(ctx context.Context, keep []proxy.Target) (int, error)
	Render(ctx context.Context, route proxymodel.Route) (proxy.Artifact, error)
	// InstallCerts writes the pushed cert bundles to disk before any referencing
	// config is applied (preflight ordering, §5). It is called first in
	// applyIntents so a generated config never validates against a missing file.
	InstallCerts(ctx context.Context, certs []proxy.CertBundle) error
	// EnsureServerTLS configures the bundled Caddy's TLS strategy from each host's
	// policy (§7): central provided certs (automatic_https disabled, bundle fed in)
	// vs Caddy self-ACME fallback. It runs after InstallCerts (cert files must
	// exist) and before route apply, so the server already serves the right certs.
	EnsureServerTLS(ctx context.Context, intents []proxy.TLSIntent) error
}

// managedArtifact records what the agent applied for one artifact so the
// heartbeat can report its CURRENT drift signal (§11). For a file backend the
// live state is the on-disk file, so the heartbeat re-reads targetPath and
// re-checksums it — a manual edit then surfaces as drift. For the admin-API
// built-in Caddy the rendered content IS the live state, so the apply-time
// checksum is authoritative and no file is read.
type managedArtifact struct {
	targetKind string
	targetPath string
	checksum   string
}

type ManagedApplier interface {
	Apply(context.Context, helperprotocol.ManagedIntentSetEnvelope) (helperprotocol.Signed[helperprotocol.HelperReceipt], error)
}

type managedArtifactReader interface {
	ReadManaged(context.Context) ([]proxy.Artifact, error)
}

// Client manages the agent's stream connection and applies pushed routes.
type Client struct {
	orchestratorURL string
	agentID         string
	token           string
	caddy           caddyBackend
	health          *health.State
	http            *http.Client
	// certStore scrubs cert-store entries for deleted hosts on a full push (§7).
	// Nil (e.g. dry-run) disables cert pruning. It is the same store the backends
	// install into, so install + prune act on one directory.
	certStore *certstore.Store

	// managedMu guards managed, the agent's snapshot of the artifacts it currently
	// has applied (artifactID -> applied state). It is refreshed on every successful
	// apply and read by the heartbeat so the orchestrator can detect drift (on-disk
	// != accepted, §11). For the built-in Caddy admin-API path the rendered route
	// content IS the live state, so the apply-time checksum is the drift signal; for
	// a file backend the live state is the on-disk file, so the heartbeat re-reads
	// targetPath (see ManagedChecksums).
	managedMu sync.RWMutex
	managed   map[string]managedArtifact

	// applyStateMu guards the change-suppression record of the last apply. A push
	// whose rendered set (artifacts + certs + keep + TLS policies) fingerprints
	// identically to the last CLEAN apply within suppressionTTL skips the apply
	// phase entirely — the periodic reconcile tick re-pushes the same set every
	// interval, and without this every tick costs a validate + reload on file
	// backends and a clear/re-add window on the admin-API path.
	applyStateMu   sync.Mutex
	lastApplyFP    string
	lastApplyClean bool
	lastFullApply  time.Time
	// lastSet is the most recent route set the orchestrator pushed, kept so it
	// can be applied again after the built-in proxy was restarted (Reapply).
	// lastRev is its revision.
	lastSet *proxymodel.IntentSet
	lastRev string
	// lastStored: lastSet came from the state file (ApplyStored), not from
	// the orchestrator, so Reapply must apply it the stored way too.
	lastStored bool
	// state persists each cleanly applied set for the offline start; nil
	// keeps nothing on disk. savedRev and savedFP name what it holds.
	state    StateStore
	savedRev string
	savedFP  string
	// applyMu serializes applies: one runs per pushed set on the stream's read
	// loop, and Reapply may ask for another from the proxy supervisor.
	applyMu sync.Mutex
	// proxyRestart is called for a "proxy_restart" event (operator asked to
	// restart the built-in proxy). Nil ignores the event.
	proxyRestart func()
	// recoveryWake is called for a "recovery_wake" event, detectNow for a
	// "detect_now" event and onConnect after each successful connect. Nil
	// ignores them.
	recoveryWake func()
	detectNow    func()
	// ipRefresh is called for an "ip_refresh" event: the orchestrator saw
	// this agent from another address. Nil ignores it.
	ipRefresh func()
	// reachProbe is called for a "reach_probe" event; afterRoutes after the
	// built-in Caddy's routes were cleared and added again. Nil ignores them.
	reachProbe  func(models.ReachProbeRequest)
	afterRoutes func(context.Context)
	// reachProbeRun is called for a "reach_probe_run" event: check another
	// agent for the orchestrator. Nil ignores it.
	reachProbeRun func(models.ReachProbeRun)
	// tunnel is called for a "tunnel" event: run, change or stop the
	// tunnel connector. Nil ignores the event.
	tunnel    func(models.TunnelAssignment)
	onConnect []func()

	// live is the current connection, for the heartbeat's stream report and
	// for DropStream.
	live liveness
	// idleTimeout overrides defaultIdleTimeout (tests). jitter and sleepFn
	// replace the random jitter and the reconnect wait (tests); nil uses the
	// real ones.
	idleTimeout time.Duration
	jitter      func() float64
	sleepFn     func(context.Context, time.Duration) bool

	// logPaths is the operator-configured proxy_log_paths allowlist (§9). An
	// on-demand tail (§15) is refused unless its path is within this set, so a
	// compromised orchestrator can never use the tail to read arbitrary host files.
	// Empty means no tail is permitted (fail closed).
	logPaths []string
	// tailsMu guards tails, the live on-demand tail sessions keyed by session ID.
	// Each session has a cancel func that the matching stop event (or Run's
	// shutdown) calls to end the tailer.
	tailsMu        sync.Mutex
	tails          map[string]context.CancelFunc
	recovery       *recovery.Coordinator
	managedApplyMu sync.RWMutex
	managedApply   ManagedApplier
	certLoader     CertLoader
	upgrades       UpgradeHandler

	// dropPushFile: see WithDropPushFile.
	dropPushFile string
	// revisions enables the desired_revision feature: the SSE "id:" line of a
	// push is its revision, echoed in the ACK and, once applied cleanly,
	// reported by SyncState.
	revisions bool
	// syncMu guards the revision state reported in each heartbeat.
	syncMu       sync.Mutex
	appliedRev   string
	resync       bool
	resyncReason string
	// certHosts are the cert hosts the last clean direct apply installed,
	// checked by SyncState.
	certHosts []string

	// fileSums caches ManagedChecksums' reads of managed files, so an
	// unchanged file is stat'ed, not read, on each beat.
	fileSumsMu sync.Mutex
	fileSums   map[string]fileSum
}

// fileSum is a managed file's checksum and content as read when the file
// looked like info.
type fileSum struct {
	info    os.FileInfo
	readAt  time.Time
	applied string // the applied checksum it was compared against
	sum     string
	content string
}

// fileSumMaxAge bounds how long a cached read is trusted: a same-size edit
// on a file system with coarse timestamps leaves stat unchanged.
const fileSumMaxAge = 10 * time.Minute

// WithProxyRestart wires the handler of the operator's "restart the proxy
// now" request. It must not block the stream.
func (c *Client) WithProxyRestart(fn func()) *Client {
	c.proxyRestart = fn
	return c
}

// WithRecoveryWake wires the handler of the "recovery_wake" event. It must
// not block the stream.
func (c *Client) WithRecoveryWake(fn func()) *Client {
	c.recoveryWake = fn
	return c
}

// WithDetectNow wires the handler of the "detect_now" event. It must not
// block the stream.
func (c *Client) WithDetectNow(fn func()) *Client {
	c.detectNow = fn
	return c
}

// WithIPRefresh wires the handler of the "ip_refresh" event. It must not
// block the stream.
func (c *Client) WithIPRefresh(fn func()) *Client {
	c.ipRefresh = fn
	return c
}

// WithReachProbe wires the handler of the "reach_probe" event and the hook
// that runs after each route apply on the built-in Caddy (which clears every
// route, the probe route included). fn must not block the stream.
func (c *Client) WithReachProbe(fn func(models.ReachProbeRequest), afterRoutes func(context.Context)) *Client {
	c.reachProbe = fn
	c.afterRoutes = afterRoutes
	return c
}

// WithReachProbeRun wires the handler of the "reach_probe_run" event. fn
// must not block the stream.
func (c *Client) WithReachProbeRun(fn func(models.ReachProbeRun)) *Client {
	c.reachProbeRun = fn
	return c
}

// WithTunnel wires the handler of the "tunnel" event (the tunnel this edge
// runs; an empty type withdraws it). fn must not block the stream.
func (c *Client) WithTunnel(fn func(models.TunnelAssignment)) *Client {
	c.tunnel = fn
	return c
}

// OnConnect adds fn to run after every successful (re)connect. Events may
// have been missed while the stream was down. It must not block.
func (c *Client) OnConnect(fn func()) *Client {
	c.onConnect = append(c.onConnect, fn)
	return c
}

// Reapply applies the last pushed route set again, whether or not it changed.
// A restarted built-in proxy starts without routes, and the change
// suppression would otherwise skip an identical set. It reports false when
// the orchestrator has not pushed a set yet (its next push fills the proxy).
func (c *Client) Reapply(ctx context.Context) bool {
	c.applyStateMu.Lock()
	set, rev, stored := c.lastSet, c.lastRev, c.lastStored
	c.lastApplyClean = false
	c.applyStateMu.Unlock()
	if set == nil {
		return false
	}
	c.apply(ctx, *set, rev, stored)
	return true
}

// UpgradeHandler acts on an operator-requested self-update pushed down the
// stream. Handle must not block the stream.
type UpgradeHandler interface {
	Handle(ctx context.Context, cmd models.UpgradeCommand)
}

// WithUpgrades wires the self-update handler. Without one, upgrade events are
// ignored and the orchestrator times the request out.
func (c *Client) WithUpgrades(h UpgradeHandler) *Client {
	c.upgrades = h
	return c
}

// CertLoader returns the on-disk certificate bundle with the given leaf
// fingerprint, chosen only among bundles the agent discovered itself.
type CertLoader func(fingerprint string) (*certdiscover.Bundle, error)

// WithCertLoader enables uploads of discovered certificates the operator
// adopts (#80). Without it every upload request is answered with an error.
func (c *Client) WithCertLoader(load CertLoader) *Client {
	c.certLoader = load
	return c
}

// uploadCert answers a cert_upload_request: it loads the requested bundle and
// POSTs it, or the reason it cannot, over the agent-authenticated control
// plane. The key material is never logged.
func (c *Client) uploadCert(ctx context.Context, req proxymodel.CertUploadRequest) {
	up := proxymodel.CertUpload{RequestID: req.RequestID, Fingerprint: req.Fingerprint}
	if c.certLoader == nil {
		up.Error = "certificate discovery is not enabled on this agent"
	} else if b, err := c.certLoader(req.Fingerprint); err != nil {
		up.Error = err.Error()
	} else {
		up.CertPEM, up.KeyPEM, up.SourcePath = string(b.CertPEM), string(b.KeyPEM), b.Pair.CertPath
	}
	if up.Error != "" {
		log.Printf("Stream: cannot upload certificate %s: %s", req.Fingerprint, up.Error)
	} else {
		log.Printf("Stream: uploading certificate %s from %s for adoption", req.Fingerprint, up.SourcePath)
	}
	body, err := json.Marshal(up)
	if err != nil {
		return
	}
	url := fmt.Sprintf("%s/api/v1/agents/%s/certificates/upload", c.orchestratorURL, c.agentID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(httpReq)
	if err != nil {
		log.Printf("Stream: certificate upload failed: %v", err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("Stream: certificate upload rejected with status %d", resp.StatusCode)
	}
}

func (c *Client) WithRecovery(coordinator *recovery.Coordinator) *Client {
	c.recovery = coordinator
	return c
}

func (c *Client) WithManagedApply(applier ManagedApplier) *Client {
	c.managedApplyMu.Lock()
	c.managedApply = applier
	c.managedApplyMu.Unlock()
	return c
}

// ManagedApplyActive reports whether a verified root helper is wired as the
// writer for managed desired state (see WithManagedApply).
func (c *Client) ManagedApplyActive() bool {
	c.managedApplyMu.RLock()
	defer c.managedApplyMu.RUnlock()
	return c.managedApply != nil
}

// New creates a stream Client. backend is the bundled-Caddy proxy backend the
// agent reconciles routes through.
func New(orchestratorURL, agentID, token string, backend caddyBackend, hs *health.State) *Client {
	return &Client{
		orchestratorURL: strings.TrimRight(orchestratorURL, "/"),
		agentID:         agentID,
		token:           token,
		caddy:           backend,
		health:          hs,
		managed:         make(map[string]managedArtifact),
		tails:           make(map[string]context.CancelFunc),
		// No client timeout: this connection is meant to stay open. Reconnects
		// are driven by the context and by read errors.
		http: &http.Client{},
	}
}

// WithCertStore wires the agent's cert store so a full push can prune certs for
// deleted hosts (§7). Returns the receiver for chaining; nil leaves cert pruning
// disabled (e.g. dry-run, where no cert store is configured).
func (c *Client) WithCertStore(s *certstore.Store) *Client {
	c.certStore = s
	return c
}

// WithLogPaths sets the proxy_log_paths allowlist that bounds on-demand log
// tailing (§15). A tail request for a path outside this set is refused. Returns
// the receiver for chaining.
func (c *Client) WithLogPaths(paths []string) *Client {
	c.logPaths = paths
	return c
}

// ManagedChecksums returns the agent's current per-artifact checksum snapshot for
// the heartbeat (§11). The orchestrator compares each against the accepted state
// to detect drift. The returned slice is a copy, safe to use after the call.
func (c *Client) ManagedChecksums() []proxymodel.ArtifactChecksum {
	c.managedMu.RLock()
	snapshot := make(map[string]managedArtifact, len(c.managed))
	for id, m := range c.managed {
		snapshot[id] = m
	}
	c.managedMu.RUnlock()

	out := make([]proxymodel.ArtifactChecksum, 0, len(snapshot))
	for id, m := range snapshot {
		sum := m.checksum
		var content string
		// File backends: the live state is on disk, so re-read and re-checksum the
		// file each beat. A manual edit since the last apply then diverges from the
		// accepted checksum and the orchestrator flags drift (§11) — the in-memory
		// apply-time checksum alone would never catch an on-disk change. A read
		// error (file removed, perms) falls back to the last-applied checksum. The
		// admin-API built-in Caddy keeps its in-memory checksum: the rendered route
		// content is itself the live state, with no file to read.
		if m.targetKind == string(proxy.TargetKindFile) && m.targetPath != "" {
			if fs, ok := c.readManagedFile(m); ok {
				sum, content = fs.sum, fs.content
			}
		}
		out = append(out, proxymodel.ArtifactChecksum{ArtifactID: id, Checksum: sum, Content: content})
	}
	c.pruneFileSums(snapshot)
	return out
}

// readManagedFile returns the checksum of m's file, and its bytes when they
// diverge from the applied state (so the orchestrator can capture the drifted
// content for the accepted-vs-on-disk diff, §11). The file is read again only
// when stat shows it changed since the last read.
func (c *Client) readManagedFile(m managedArtifact) (fileSum, bool) {
	info, err := os.Stat(m.targetPath)
	if err != nil {
		return fileSum{}, false
	}
	c.fileSumsMu.Lock()
	cached, ok := c.fileSums[m.targetPath]
	c.fileSumsMu.Unlock()
	if ok && cached.applied == m.checksum && sameStat(cached.info, info) && time.Since(cached.readAt) < fileSumMaxAge {
		return cached, true
	}
	data, err := os.ReadFile(m.targetPath)
	if err != nil {
		return fileSum{}, false
	}
	fs := fileSum{info: info, readAt: time.Now(), applied: m.checksum, sum: checksum(string(data))}
	if fs.sum != m.checksum {
		fs.content = string(data)
		// The host changed a file the last apply wrote: the next push must
		// apply in full instead of being suppressed as unchanged.
		c.applyStateMu.Lock()
		c.lastApplyClean = false
		c.applyStateMu.Unlock()
	}
	c.fileSumsMu.Lock()
	if c.fileSums == nil {
		c.fileSums = map[string]fileSum{}
	}
	c.fileSums[m.targetPath] = fs
	c.fileSumsMu.Unlock()
	return fs, true
}

// pruneFileSums drops cached reads of files no longer managed.
func (c *Client) pruneFileSums(managed map[string]managedArtifact) {
	paths := make(map[string]struct{}, len(managed))
	for _, m := range managed {
		paths[m.targetPath] = struct{}{}
	}
	c.fileSumsMu.Lock()
	for p := range c.fileSums {
		if _, ok := paths[p]; !ok {
			delete(c.fileSums, p)
		}
	}
	c.fileSumsMu.Unlock()
}

func sameStat(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// setManaged replaces the managed-artifact snapshot atomically after an apply, so
// the heartbeat always reports the agent's true current set (added and removed
// artifacts both reflected).
func (c *Client) setManaged(m map[string]managedArtifact) {
	c.managedMu.Lock()
	c.managed = m
	c.managedMu.Unlock()
}

// Run connects to the orchestrator and keeps the stream open, reconnecting
// until ctx is canceled. After a drop the first attempts follow quickly
// (firstRetries), later ones back off up to maxBackoff, each with jitter. It
// blocks, so callers typically run it in a goroutine.
func (c *Client) Run(ctx context.Context) {
	attempt := 0
	for ctx.Err() == nil {
		established, err := c.connect(ctx)
		if ctx.Err() != nil {
			return
		}
		if established {
			// The stream was up: start over with the quick retries.
			attempt = 0
		}
		delay := c.retryDelay(attempt)
		if err != nil {
			log.Printf("Stream: disconnected (%v); reconnecting in %s", err, delay.Round(time.Millisecond))
		}
		if !c.wait(ctx, delay) {
			return
		}
		attempt++
	}
}

// connect opens one stream and reads events until it ends or errors. It
// reports whether the stream was established. A stream that sends nothing,
// not even a keepalive, for the idle timeout is closed.
func (c *Client) connect(ctx context.Context) (bool, error) {
	connCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	url := fmt.Sprintf("%s/api/v1/agents/%s/stream", c.orchestratorURL, c.agentID)
	req, err := http.NewRequestWithContext(connCtx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")
	if rev := c.resumeRevision(); rev != "" {
		req.Header.Set(models.LastEventIDHeader, rev)
	}

	// The idle timer covers the wait for the response headers too: a
	// middlebox that accepts the connection and then stays silent must not
	// hold the agent forever.
	idle := time.AfterFunc(c.idleLimit(), func() { cancel(errStreamIdle) })
	defer idle.Stop()

	resp, err := c.http.Do(req)
	if err != nil {
		return false, streamErr(connCtx, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("stream returned status %d", resp.StatusCode)
	}
	idle.Reset(c.idleLimit())
	c.live.up(resp.Header.Get(models.StreamIDHeader), time.Now(), cancel)
	defer c.live.down()
	log.Printf("Stream: connected to orchestrator")
	for _, fn := range c.onConnect {
		fn()
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLine)

	var eventType, eventID string
	var data strings.Builder
	for scanner.Scan() {
		idle.Reset(c.idleLimit())
		line := scanner.Text()
		switch {
		case line == "":
			// Blank line dispatches the accumulated event. The id belongs to
			// this event only: a push without one has no revision. Applying
			// a set can take a while; that is not silence on the stream.
			if eventType != "" {
				idle.Stop()
				c.handleEventID(ctx, eventType, data.String(), eventID)
				idle.Reset(c.idleLimit())
			}
			eventType, eventID = "", ""
			data.Reset()
		case strings.HasPrefix(line, ":"):
			// Comment / keepalive: only resets the idle timer.
		case strings.HasPrefix(line, "event:"):
			eventType = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "id:"):
			eventID = strings.TrimSpace(line[len("id:"):])
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimSpace(line[len("data:"):]))
		}
	}
	return true, streamErr(connCtx, scanner.Err())
}

// streamErr names why a connection ended when this side closed it (idle
// timeout, DropStream) instead of the bare "context canceled".
func streamErr(connCtx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if cause := context.Cause(connCtx); cause != nil && (errors.Is(cause, errStreamIdle) || errors.Is(cause, errStreamDropped)) {
		return cause
	}
	return err
}

// handleEvent dispatches a single parsed SSE event without an id.
func (c *Client) handleEvent(ctx context.Context, eventType, data string) {
	c.handleEventID(ctx, eventType, data, "")
}

// handleEventID dispatches a single parsed SSE event. id is the event's "id:"
// line: for a desired-state push, the revision of that state.
func (c *Client) handleEventID(ctx context.Context, eventType, data, id string) {
	if !c.revisions {
		id = ""
	}
	if (eventType == "routes" || eventType == "managed_routes") && c.dropPush() {
		return
	}
	switch eventType {
	case "routes":
		var set proxymodel.IntentSet
		if err := json.Unmarshal([]byte(data), &set); err != nil {
			log.Printf("Stream: bad intent payload: %v", err)
			return
		}
		c.applyIntentsRev(ctx, set, id)
	case "managed_routes":
		envelope, err := helperprotocol.Decode[helperprotocol.ManagedIntentSetEnvelope]([]byte(data))
		if err != nil || envelope.Validate() != nil || envelope.Intent.Envelope.Payload.AgentID != c.agentID {
			log.Printf("Stream: bad managed intent payload")
			return
		}
		c.applyManagedIntentsRev(ctx, envelope, id)
	case "cert_upload_request":
		var req proxymodel.CertUploadRequest
		if err := json.Unmarshal([]byte(data), &req); err != nil || req.RequestID == "" {
			log.Printf("Stream: bad cert_upload_request payload")
			return
		}
		go c.uploadCert(ctx, req)
	case "ping":
		// Liveness only — nothing to do.
	case "log_tail":
		var req proxymodel.LogTailRequest
		if err := json.Unmarshal([]byte(data), &req); err != nil {
			log.Printf("Stream: bad log_tail payload: %v", err)
			return
		}
		c.startLogTail(ctx, req)
	case "log_tail_stop":
		var stop proxymodel.LogTailStop
		if err := json.Unmarshal([]byte(data), &stop); err != nil {
			log.Printf("Stream: bad log_tail_stop payload: %v", err)
			return
		}
		c.stopLogTail(stop.SessionID)
	case "recovery_policy":
		if c.recovery == nil {
			return
		}
		var envelope struct {
			Policy struct {
				SafeAutoRepair *bool `json:"safe_auto_repair"`
			} `json:"policy"`
		}
		if err := recoverymodel.DecodeStrict([]byte(data), &envelope); err != nil || envelope.Policy.SafeAutoRepair == nil {
			log.Printf("Stream: bad recovery_policy payload")
			return
		}
		c.recovery.SetPolicy(*envelope.Policy.SafeAutoRepair)
	case "repair_request":
		if c.recovery == nil {
			return
		}
		var envelope proxymodel.RepairRequestEnvelope
		if err := recoverymodel.DecodeStrict([]byte(data), &envelope); err != nil || envelope.Validate() != nil {
			log.Printf("Stream: bad repair_request payload")
			return
		}
		if _, err := c.recovery.HandleRequest(ctx, envelope.Request); err != nil {
			log.Printf("Stream: rejected repair request %q: %v", envelope.Request.OperationID, err)
		}
		c.syncRecoveryHealth()
	case "proxy_restart":
		if c.proxyRestart == nil {
			log.Printf("Stream: ignoring proxy_restart (no built-in proxy to restart)")
			return
		}
		c.proxyRestart()
	case "recovery_wake":
		if c.recoveryWake != nil {
			c.recoveryWake()
		}
	case "detect_now":
		if c.detectNow != nil {
			c.detectNow()
		}
	case "ip_refresh":
		if c.ipRefresh != nil {
			c.ipRefresh()
		}
	case "reach_probe":
		if c.reachProbe == nil {
			return
		}
		var req models.ReachProbeRequest
		if err := json.Unmarshal([]byte(data), &req); err != nil {
			log.Printf("Stream: bad reach_probe payload")
			return
		}
		c.reachProbe(req)
	case "reach_probe_run":
		if c.reachProbeRun == nil {
			return
		}
		var run models.ReachProbeRun
		if err := json.Unmarshal([]byte(data), &run); err != nil {
			log.Printf("Stream: bad reach_probe_run payload")
			return
		}
		c.reachProbeRun(run)
	case "tunnel":
		if c.tunnel == nil {
			log.Printf("Stream: ignoring tunnel assignment (no tunnel connector on this agent)")
			return
		}
		var a models.TunnelAssignment
		if err := json.Unmarshal([]byte(data), &a); err != nil {
			// The payload carries the connector token: never log it.
			log.Printf("Stream: bad tunnel payload")
			return
		}
		c.tunnel(a)
	case "upgrade":
		if c.upgrades == nil {
			log.Printf("Stream: ignoring upgrade request (self-update not wired)")
			return
		}
		var cmd models.UpgradeCommand
		if err := json.Unmarshal([]byte(data), &cmd); err != nil || cmd.Validate() != nil {
			log.Printf("Stream: bad upgrade payload")
			return
		}
		c.upgrades.Handle(ctx, cmd)
	default:
		log.Printf("Stream: ignoring unknown event %q", eventType)
	}
}

func (c *Client) applyManagedIntents(ctx context.Context, envelope helperprotocol.ManagedIntentSetEnvelope) {
	c.applyManagedIntentsRev(ctx, envelope, "")
}

// applyManagedIntentsRev applies a signed managed desired state through the
// root helper; rev is its revision (empty without one).
func (c *Client) applyManagedIntentsRev(ctx context.Context, envelope helperprotocol.ManagedIntentSetEnvelope, rev string) {
	c.managedApplyMu.RLock()
	applier := c.managedApply
	c.managedApplyMu.RUnlock()
	c.setApplied("", nil, false)
	if applier == nil {
		log.Printf("Stream: managed desired state pending verified root helper")
		if c.health != nil {
			c.health.SetError("managed desired state pending verified root helper")
		}
		return
	}
	receipt, err := applier.Apply(ctx, envelope)
	if err != nil {
		if errors.Is(err, recoverycontrol.ErrManagedStagingAccess) && c.recovery != nil {
			info := c.caddy.Info()
			c.recovery.Observe(ctx, &proxy.Failure{
				Backend: info.Kind, Phase: proxy.FailurePhaseValidate, Permission: true,
				Output: recoverypolicy.ExclusiveManagedDirectoryEvidence, Err: recoverycontrol.ErrManagedStagingAccess,
			})
			c.syncRecoveryHealth()
		}
		log.Printf("Stream: privileged managed apply failed: %v", err)
		message := managedApplyFailureMessage(err)
		if c.health != nil {
			c.health.SetError(message)
		}
		c.sendManagedAck(ctx, envelope.IntentSet, message, nil, rev)
		return
	}
	if receipt.Envelope.Payload.State != helperprotocol.JournalSucceeded {
		log.Printf("Stream: privileged managed apply %s ended as %s: %s", receipt.Envelope.Payload.OperationID,
			receipt.Envelope.Payload.State, receipt.Envelope.Payload.SanitizedResult)
		const message = "privileged managed proxy reconciliation did not succeed"
		if c.health != nil {
			c.health.SetError(message)
		}
		reports, _ := c.managedAckReports(ctx, envelope.IntentSet, message)
		attributeManagedFailure(reports, envelope.IntentSet, c.caddy.Info().Kind, message, receipt.Envelope.Payload.SanitizedResult)
		c.sendAckRev(ctx, reports, rev)
		return
	}
	if c.health != nil {
		c.health.SetError("")
	}
	if c.recovery != nil {
		// No inspection here: the helper's certificate directory is root-only
		// and the coordinator holds no desired state for managed files, so an
		// inspection would fail or take every managed vhost for an orphan.
		c.recovery.ApplySucceeded()
		c.syncRecoveryHealth()
	}
	c.sendManagedAckResult(ctx, envelope.IntentSet, "", receipt.Envelope.Payload.ManagedArtifacts, receipt.Envelope.Payload.SanitizedResult, rev)
}

// maxManagedRefusalBytes bounds the helper's refusal reason in an artifact
// report.
const maxManagedRefusalBytes = 400

// managedApplyFailureMessage is the artifact error for a failed privileged
// apply. When the root helper's local policy refused the desired state with
// a reason (a refused raw config directive, an unsafe error log target), the
// reason is appended so it reaches the domain's error message.
func managedApplyFailureMessage(err error) string {
	const message = "privileged managed proxy reconciliation failed"
	var refusal interface{ RefusalReason() string }
	if !errors.As(err, &refusal) {
		return message
	}
	return withRefusalReason(message, refusal.RefusalReason())
}

// managedWithheldMessage is the artifact error of a raw config the root
// helper held back while it applied the agent's other routes. known is false
// when the receipt had no room for the route's details.
func managedWithheldMessage(route helperprotocol.WithheldRoute, known bool) string {
	switch {
	case !known:
		return "this config was not applied"
	case route.NoFile:
		return withRefusalReason("this config was not applied, and the host has no config file for this domain, so it does not serve it", route.Reason)
	default:
		return withRefusalReason("this config was not applied, the host keeps its previous one", route.Reason)
	}
}

// withRefusalReason appends the helper's bounded refusal reason to message.
func withRefusalReason(message, reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(reason, ""))
	if len(reason) > maxManagedRefusalBytes {
		reason = strings.ToValidUTF8(reason[:maxManagedRefusalBytes], "")
	}
	if reason = strings.TrimSpace(reason); reason == "" {
		return message
	}
	return message + ": " + reason
}

func (c *Client) sendManagedAck(ctx context.Context, set proxymodel.IntentSet, applyError string, attested []helperprotocol.ManagedArtifactReceipt, rev string) {
	c.sendManagedAckResult(ctx, set, applyError, attested, "", rev)
}

// sendManagedAckResult is sendManagedAck with the receipt's result message,
// which names the raw routes the helper held back.
func (c *Client) sendManagedAckResult(ctx context.Context, set proxymodel.IntentSet, applyError string, attested []helperprotocol.ManagedArtifactReceipt, result, rev string) {
	var reports []proxymodel.ArtifactReport
	var managed map[string]managedArtifact
	if applyError == "" {
		reports, managed = c.managedAckReportsFromReceipt(set, attested, result)
	} else {
		reports, managed = c.managedAckReports(ctx, set, applyError)
	}
	if applyError == "" {
		c.carryKeepManaged(set.Keep, managed)
		c.setManaged(managed)
		c.applyStateMu.Lock()
		c.lastApplyClean = false
		c.applyStateMu.Unlock()
		// The helper's certificate directory is root-only: its files are
		// checked by the orchestrator's periodic full sync, not here.
		c.setApplied(rev, nil, reportsClean(reports))
		if reportsClean(reports) {
			c.persist(set, rev, setFingerprint(reports, set))
		}
	}
	c.sendAckRev(ctx, reports, rev)
}

// managedAckReportsFromReceipt builds one report per intent from the helper's
// attested artifacts. A route the helper held back is reported with its
// refusal; the others stand.
func (c *Client) managedAckReportsFromReceipt(set proxymodel.IntentSet, attested []helperprotocol.ManagedArtifactReceipt, result string) ([]proxymodel.ArtifactReport, map[string]managedArtifact) {
	reports := make([]proxymodel.ArtifactReport, 0, len(set.Intents))
	managed := make(map[string]managedArtifact, len(set.Intents))
	byID := make(map[string]helperprotocol.ManagedArtifactReceipt, len(attested))
	withheld, anyWithheld := helperprotocol.ParseManagedWithheldRoutes(result)
	invalidSet := len(attested) > len(set.Intents) || (!anyWithheld && len(attested) != len(set.Intents))
	for _, artifact := range attested {
		if artifact.Validate() != nil {
			invalidSet = true
		}
		if _, duplicate := byID[artifact.ArtifactID]; duplicate {
			invalidSet = true
		}
		byID[artifact.ArtifactID] = artifact
	}
	info := c.caddy.Info()
	for _, intent := range set.Intents {
		report := proxymodel.ArtifactReport{ArtifactID: intent.ArtifactID, Host: intent.Route.Host, Backend: intent.Backend}
		artifact, found := byID[intent.ArtifactID]
		if !invalidSet && !found && anyWithheld && intent.Route.IsRaw() {
			route, known := withheld[intent.ArtifactID]
			report.Error = managedWithheldMessage(route, known)
			reports = append(reports, report)
			continue
		}
		target, targetErr := managedFileTarget(info, intent)
		if invalidSet || !found || targetErr != nil || artifact.Backend != intent.Backend || artifact.TargetKind != string(proxy.TargetKindFile) ||
			(artifact.TargetPath != target.Path && artifact.TargetPath != keptRawPath(info, intent)) || !artifact.Enabled {
			report.Error = "post-apply attested artifact verification failed"
			reports = append(reports, report)
			continue
		}
		report.TargetKind = artifact.TargetKind
		report.TargetPath = artifact.TargetPath
		report.Content = artifact.Content
		report.Checksum = artifact.Checksum
		report.Enabled = artifact.Enabled
		report.Warnings = append([]string(nil), artifact.Warnings...)
		managed[intent.ArtifactID] = managedArtifact{targetKind: report.TargetKind, targetPath: report.TargetPath, checksum: report.Checksum}
		reports = append(reports, report)
	}
	return reports, managed
}

func (c *Client) managedAckReports(ctx context.Context, set proxymodel.IntentSet, applyError string) ([]proxymodel.ArtifactReport, map[string]managedArtifact) {
	reports := make([]proxymodel.ArtifactReport, 0, len(set.Intents))
	managed := make(map[string]managedArtifact, len(set.Intents))
	info := c.caddy.Info()
	var liveByPath map[string]proxy.Artifact
	var liveReadError string
	if applyError == "" && (info.Kind == proxy.KindNginx || info.Kind == proxy.KindApache) {
		reader, ok := c.caddy.(managedArtifactReader)
		if !ok {
			liveReadError = "post-apply live artifact reader unavailable"
		} else if live, err := reader.ReadManaged(ctx); err != nil {
			liveReadError = "post-apply live artifact read failed"
		} else {
			liveByPath = make(map[string]proxy.Artifact, len(live))
			for _, artifact := range live {
				if _, duplicate := liveByPath[artifact.Target.Path]; duplicate {
					liveReadError = "post-apply live artifact identity is ambiguous"
					break
				}
				liveByPath[artifact.Target.Path] = artifact
			}
		}
	}
	for _, intent := range set.Intents {
		report := proxymodel.ArtifactReport{ArtifactID: intent.ArtifactID, Host: intent.Route.Host, Backend: intent.Backend, Error: applyError}
		if applyError == "" {
			var artifact proxy.Artifact
			var err error
			if info.Kind == proxy.KindNginx || info.Kind == proxy.KindApache {
				if liveReadError != "" {
					report.Error = liveReadError
				} else {
					var target proxy.Target
					target, err = managedFileTarget(info, intent)
					if err == nil {
						var found bool
						artifact, found = liveByPath[target.Path]
						if !found || artifact.Target.Kind != proxy.TargetKindFile || artifact.Adopted || !artifact.Enabled || !proxy.HasManagedArtifactMarker(artifact.Content) {
							err = fmt.Errorf("helper-installed artifact is absent or lacks exact provenance")
						}
					}
				}
			} else {
				artifact, err = c.caddy.Render(ctx, intent.Route)
			}
			if report.Error == "" {
				if err != nil {
					report.Error = "post-apply live artifact verification failed"
				} else {
					report.TargetKind = string(artifact.Target.Kind)
					report.TargetPath = artifact.Target.Path
					report.Content = artifact.Content
					report.Checksum = checksum(artifact.Content)
					report.Enabled = artifact.Enabled
					report.Warnings = artifact.Warnings
					managed[intent.ArtifactID] = managedArtifact{targetKind: report.TargetKind, targetPath: report.TargetPath, checksum: report.Checksum}
				}
			}
		}
		reports = append(reports, report)
	}
	return reports, managed
}

// attributeManagedFailure points a failed batch apply at the routes whose
// managed vhost the helper's validator output names. The helper applies all
// routes of the agent as one unit, so one broken vhost fails every route;
// nginx and apachectl name the file (".../nurproxy-<host>.conf:<line>"), which
// identifies the route. That route's report gets the validator output, the
// others say which route blocked them. When no managed file is named, the
// reports keep the base message.
func attributeManagedFailure(reports []proxymodel.ArtifactReport, set proxymodel.IntentSet, kind proxy.Kind, base, result string) {
	if result == "" || len(reports) != len(set.Intents) {
		return
	}
	var culprits []string
	blamed := make([]bool, len(set.Intents))
	for i, intent := range set.Intents {
		var name string
		switch kind {
		case proxy.KindNginx:
			name = nginxproxy.ManagedFileName(intent.Route.Host)
		case proxy.KindApache:
			name = apacheproxy.ManagedFileName(intent.Route.Host)
		default:
			return
		}
		kept := keptRawPath(proxy.Info{Kind: kind}, intent)
		if strings.Contains(result, "/"+name+":") || (kept != "" && strings.Contains(result, "/"+filepath.Base(kept)+":")) {
			blamed[i] = true
			culprits = append(culprits, intent.Route.Host)
		}
	}
	if len(culprits) == 0 {
		return
	}
	for i := range reports {
		if blamed[i] {
			reports[i].Error = base + ": the proxy rejected this domain's config: " + result
		} else {
			reports[i].Error = base + ": the proxy rejected the config of " + strings.Join(culprits, ", ") + ", so no domain on this agent was applied"
		}
	}
}

// keptRawPath returns the path where the root helper may have kept the raw
// config of intent under the name its file had before the Apache wildcard
// rename, or "" when the host has no such name.
func keptRawPath(info proxy.Info, intent proxymodel.RouteIntent) string {
	if info.Kind != proxy.KindApache || !intent.Route.IsRaw() {
		return ""
	}
	name := apacheproxy.LegacyManagedFileName(intent.Route.Host)
	if name == "" {
		return ""
	}
	return filepath.Join(info.ConfigDir, name)
}

func managedFileTarget(info proxy.Info, intent proxymodel.RouteIntent) (proxy.Target, error) {
	if intent.Backend != string(info.Kind) || !filepath.IsAbs(info.ConfigDir) || filepath.Clean(info.ConfigDir) != info.ConfigDir {
		return proxy.Target{}, fmt.Errorf("managed file target does not match the detected root-owned backend")
	}
	var name string
	switch info.Kind {
	case proxy.KindNginx:
		name = nginxproxy.ManagedFileName(intent.Route.Host)
	case proxy.KindApache:
		name = apacheproxy.ManagedFileName(intent.Route.Host)
	default:
		return proxy.Target{}, fmt.Errorf("managed file target is unavailable for backend")
	}
	return proxy.Target{Kind: proxy.TargetKindFile, Path: filepath.Join(info.ConfigDir, name)}, nil
}

// startLogTail begins an on-demand tail for the requested session (§15). The path
// is checked against the configured proxy_log_paths allowlist (fail closed); a
// refused path is reported back as a terminal error chunk rather than silently
// dropped, so the dashboard shows why. The tailer runs in its own goroutine under
// a child context whose cancel is stored so a stop event (or stream shutdown) can
// end it. Re-starting an already-running session is a no-op. Chunks are POSTed
// back up the agent-initiated control plane — the orchestrator never reads the
// agent inbound (invariant #2).
func (c *Client) startLogTail(ctx context.Context, req proxymodel.LogTailRequest) {
	if req.SessionID == "" {
		return
	}
	c.tailsMu.Lock()
	if _, running := c.tails[req.SessionID]; running {
		c.tailsMu.Unlock()
		return
	}
	tailer, err := logtail.NewTailer(req.Path, req.Lines, c.logPaths, func(ch logtail.Chunk) {
		c.sendLogChunk(ctx, req.SessionID, req.Path, ch)
	})
	if err != nil {
		c.tailsMu.Unlock()
		log.Printf("Stream: refusing log tail for %q: %v", req.Path, err)
		c.sendLogChunk(ctx, req.SessionID, req.Path, logtail.Chunk{Err: err, EOF: true})
		return
	}
	tailCtx, cancel := context.WithCancel(ctx)
	c.tails[req.SessionID] = cancel
	c.tailsMu.Unlock()

	log.Printf("Stream: starting log tail session %s for %q", req.SessionID, req.Path)
	go func() {
		tailer.Run(tailCtx)
		// Tailer ended (stop or shutdown): drop the session so a later start can reuse
		// the ID and a stop becomes a no-op.
		c.tailsMu.Lock()
		delete(c.tails, req.SessionID)
		c.tailsMu.Unlock()
	}()
}

// stopLogTail cancels the tailer for a session (§15). Stopping an unknown or
// already-stopped session is a no-op. The tailer's own goroutine emits the
// terminal EOF chunk and removes the session entry.
func (c *Client) stopLogTail(sessionID string) {
	c.tailsMu.Lock()
	cancel := c.tails[sessionID]
	c.tailsMu.Unlock()
	if cancel != nil {
		log.Printf("Stream: stopping log tail session %s", sessionID)
		cancel()
	}
}

// sendLogChunk POSTs one tailed chunk back to the orchestrator over the
// agent-initiated control plane (§15). A send failure is logged but never fatal:
// the dashboard simply sees a gap and the operator can reopen the view.
func (c *Client) sendLogChunk(ctx context.Context, sessionID, path string, ch logtail.Chunk) {
	chunk := proxymodel.LogChunk{
		SessionID: sessionID,
		Path:      path,
		Lines:     ch.Lines,
		EOF:       ch.EOF,
	}
	if ch.Err != nil {
		chunk.Error = ch.Err.Error()
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return
	}
	url := fmt.Sprintf("%s/api/v1/agents/%s/logs/chunk", c.orchestratorURL, c.agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Stream: failed to send log chunk for session %s: %v", sessionID, err)
		return
	}
	_ = resp.Body.Close()
}

// applyIntents renders the pushed intent snapshot natively, replaces the agent's
// entire route set with it, and reports each rendered artifact back to the
// orchestrator in one atomic apply-ACK (§3/B1). The agent owns rendering: the
// orchestrator pushes backend-neutral intent, the agent produces native config
// (here, Caddy route JSON) and round-trips the rendered content + checksum so the
// store becomes the authoritative versioned artifact without the orchestrator
// modeling the host.
//
// Preflight ordering (§5): the push is "everything is ready, go live" — it carries
// both the cert bundles and the intent set. The agent installs the certs FIRST
// (InstallCerts), then applies the config that references them, so a generated
// config never validates against a missing cert file. A cert-install failure is
// surfaced via health and the apply still proceeds for the built-in Caddy path
// (which can self-ACME as a fallback, §7); file backends that hard-require the
// cert will fail their own validate, attributed per-artifact.
func (c *Client) applyIntents(ctx context.Context, set proxymodel.IntentSet) {
	c.applyIntentsRev(ctx, set, "")
}

// applyIntentsRev is applyIntents for a set with revision rev (empty without
// one).
func (c *Client) applyIntentsRev(ctx context.Context, set proxymodel.IntentSet, rev string) {
	c.apply(ctx, set, rev, false)
}

// apply puts set with revision rev live. stored marks a set read from the
// state file at an offline start (ApplyStored): it carries no private keys,
// so the certificates already in the cert store are used and none is
// installed or pruned; nothing is pruned, no recovery runs, file artifacts
// are left alone, and no ACK is sent.
func (c *Client) apply(ctx context.Context, set proxymodel.IntentSet, rev string, stored bool) {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	c.applyStateMu.Lock()
	kept := set
	c.lastSet, c.lastRev, c.lastStored = &kept, rev, stored
	c.applyStateMu.Unlock()
	c.setApplied("", nil, false)
	desired := recovery.DesiredState{Recovery: proxy.RecoveryDesired{KeepCertHosts: append([]string(nil), set.CertKeep...)}, Bundles: recoveryBundles(set.Certs)}
	if infoProvider, ok := c.caddy.(interface{ Info() proxy.Info }); ok {
		desired.Classification.ProxyInfo = infoProvider.Info()
		desired.Classification.ManagedRoots = append([]string(nil), desired.Classification.ProxyInfo.ManagedRoots...)
		if len(desired.Classification.ManagedRoots) == 0 && desired.Classification.ProxyInfo.ConfigDir != "" {
			desired.Classification.ManagedRoots = []string{desired.Classification.ProxyInfo.ConfigDir}
		}
	}
	for _, path := range set.Keep {
		desired.Recovery.KeepTargets = append(desired.Recovery.KeepTargets, proxy.Target{Kind: proxy.TargetKindFile, Path: path})
	}
	for _, intent := range set.Intents {
		if target := desiredTarget(desired.Classification.ProxyInfo, intent.Route.Host); target.Path != "" {
			desired.Recovery.KeepTargets = append(desired.Recovery.KeepTargets, target)
			bundle, hasBundle := desired.Bundles[intent.Route.Host]
			validBundle := hasBundle && len(bundle.CertPEM) > 0 && len(bundle.KeyPEM) > 0
			desired.Classification.DesiredResources = append(desired.Classification.DesiredResources, recovery.DesiredResource{ArtifactID: intent.ArtifactID, Host: intent.Route.Host, Target: target, Source: models.ArtifactSourceGenerated, ApplyState: models.ArtifactStateLive, ValidBundle: validBundle})
		}
	}
	if c.recovery != nil && !stored {
		initialDesired := desired
		c.recovery.SetDesired(func() recovery.DesiredState { return initialDesired })
		diagnostics, err := c.recovery.Inspect(ctx)
		if err != nil {
			log.Printf("Stream: recovery inspection failed: %v", err)
		} else {
			for _, diagnostic := range diagnostics {
				report, repairErr := c.recovery.AutoRepair(ctx, diagnostic)
				if repairErr != nil {
					log.Printf("Stream: safe recovery failed for %s: %v", diagnostic.Code, repairErr)
				}
				if report.State == recoverymodel.OperationStateSucceeded {
					c.applyStateMu.Lock()
					c.lastApplyClean = false
					c.applyStateMu.Unlock()
				}
			}
		}
		c.syncRecoveryHealth()
	}
	certsOK := stored || c.installCerts(ctx, set.Certs)

	// On a full push, scrub cert-store entries for hosts no longer managed (§7) —
	// notably a deleted cert-only host, which has no vhost to drive cleanup. Only
	// runs when the orchestrator marked this a complete cert set (both the instant
	// push and the periodic tick do). Runs BEFORE the change-suppression gate so a
	// suppressed re-apply still converges the cert store.
	if set.PruneCerts && c.certStore != nil && !stored {
		if n, err := c.certStore.Prune(set.CertKeep); err != nil {
			log.Printf("Stream: cert prune failed: %v", err)
		} else if n > 0 {
			log.Printf("Stream: pruned %d orphaned cert(s) for deleted host(s)", n)
		}
	}

	intents := set.Intents
	reports := make([]proxymodel.ArtifactReport, 0, len(intents))
	// managed is the fresh snapshot of artifacts this apply leaves live (artifactID
	// -> applied state). It replaces the prior snapshot wholesale, so artifacts
	// dropped from the intent set stop being reported (no stale drift on removed
	// configs).
	managed := make(map[string]managedArtifact, len(intents))
	applied := 0

	// fileArtifact ties a file-backed render to its slot in reports, so the batch
	// Apply below can attribute the outcome back per artifact. reportIdx is stable:
	// reports is fully built by the render loop and never appended to afterwards.
	type fileArtifact struct {
		intent    proxymodel.RouteIntent
		art       proxy.Artifact
		reportIdx int
	}
	var fileArts []fileArtifact
	// caddyArts are the admin-API built-in-Caddy renders, applied via AddRoute in
	// the apply phase below (after the suppression gate).
	type caddyArtifact struct {
		intent    proxymodel.RouteIntent
		art       proxy.Artifact
		reportIdx int
	}
	var caddyArts []caddyArtifact

	// Hand the backend the push's error pages before rendering: Render writes
	// the page file a route refers to, and drops those of removed hosts.
	if r, ok := c.caddy.(proxy.ErrorPageReceiver); ok {
		hosts := make([]string, 0, len(intents))
		for _, in := range intents {
			hosts = append(hosts, in.Route.Host)
		}
		r.SetErrorPages(set.ErrorPages, hosts)
	}

	// Render every intent first. Rendering is read-only with respect to the live
	// proxy (it produces the artifact bytes), so it can run before any mutation —
	// which lets the suppression gate below compare the fully-rendered set against
	// the last apply without touching the proxy at all.
	for _, in := range intents {
		host := in.Route.Host

		// Render the intent natively. A render failure is a per-artifact error;
		// it never aborts the whole batch (invariant #4).
		art, err := c.caddy.Render(ctx, in.Route)
		if err != nil {
			log.Printf("Stream: failed to render intent for %s: %v", host, err)
			c.observeRecovery(ctx, err)
			reports = append(reports, proxymodel.ArtifactReport{
				ArtifactID: in.ArtifactID,
				Host:       host,
				Backend:    in.Backend,
				Error:      err.Error(),
			})
			continue
		}

		report := proxymodel.ArtifactReport{
			ArtifactID: in.ArtifactID,
			Host:       host,
			Backend:    in.Backend,
			TargetKind: string(art.Target.Kind),
			TargetPath: art.Target.Path,
			Content:    art.Content,
			Checksum:   checksum(art.Content),
			Enabled:    art.Enabled,
			// Carry the dropped-option warnings back so the orchestrator audits
			// each one (invariant #4: dropped, logged, and audited).
			Warnings: art.Warnings,
		}
		reports = append(reports, report)

		// Dispatch by target kind. A file-backed artifact (nginx/apache/external
		// caddy) goes to the atomic batch Apply below — AddRoute is a no-op for
		// those backends, so applying through it would ACK success without ever
		// writing the file or reloading the proxy (§10). The admin-API built-in
		// Caddy applies its route via AddRoute.
		if art.Target.Kind == proxy.TargetKindFile {
			fileArts = append(fileArts, fileArtifact{intent: in, art: art, reportIdx: len(reports) - 1})
		} else {
			caddyArts = append(caddyArts, caddyArtifact{intent: in, art: art, reportIdx: len(reports) - 1})
		}
	}

	// Inspect the backend's owned artifacts after the desired set has been fully
	// rendered, but before the route apply. A successful safe repair is followed
	// by this same invocation's normal reconcile; no recursive apply is scheduled.
	if c.recovery != nil && !stored {
		for _, fa := range fileArts {
			desired.Recovery.KeepTargets = append(desired.Recovery.KeepTargets, fa.art.Target)
		}
		finalDesired := desired
		c.recovery.SetDesired(func() recovery.DesiredState { return finalDesired })
	}

	// Change suppression: the periodic reconcile tick re-pushes the same desired
	// set every interval. If the rendered set — artifacts, cert material, keep
	// paths, TLS policies — is identical to what the last clean apply put live,
	// re-applying buys nothing and costs a validate + reload on file backends and
	// a clear/re-add window on the admin-API path. Skip straight to the ACK (the
	// orchestrator's version store is equality-gated, so identical content never
	// churns versions, while domain status still refreshes). Bounded by
	// suppressionTTL, and only after a CLEAN apply — any apply-phase error forces
	// a retry on the next push.
	fp := setFingerprint(reports, set)
	c.applyStateMu.Lock()
	suppress := !stored && certsOK && c.lastApplyClean && fp == c.lastApplyFP && time.Since(c.lastFullApply) < suppressionTTL
	c.applyStateMu.Unlock()
	if suppress {
		for _, ca := range caddyArts {
			if ca.intent.ArtifactID != "" {
				rep := reports[ca.reportIdx]
				managed[ca.intent.ArtifactID] = managedArtifact{targetKind: rep.TargetKind, targetPath: rep.TargetPath, checksum: rep.Checksum}
			}
		}
		for _, fa := range fileArts {
			if fa.intent.ArtifactID != "" {
				rep := reports[fa.reportIdx]
				managed[fa.intent.ArtifactID] = managedArtifact{targetKind: rep.TargetKind, targetPath: rep.TargetPath, checksum: rep.Checksum}
			}
		}
		c.carryKeepManaged(set.Keep, managed)
		c.setManaged(managed)
		c.setApplied(rev, c.stampCerts(set.Certs), reportsClean(reports))
		if reportsClean(reports) {
			c.persist(set, rev, fp)
		}
		log.Printf("Stream: set unchanged since last apply, suppressed re-apply of %d intent(s)", len(intents))
		c.sendAckRev(ctx, reports, rev)
		return
	}

	// clean tracks whether every apply-phase mutation succeeded (cert install
	// included); only a clean apply may seed the suppression gate (a failed one
	// must retry on the next push, even an identical one).
	clean := certsOK
	// failedSteps names the agent-level steps that failed. Their errors are
	// in no artifact report, so the ACK carries them as ApplyError: the
	// orchestrator must not take this apply for a clean one.
	var failedSteps []string
	if !certsOK {
		failedSteps = append(failedSteps, "certificate install")
	}

	// Ensure the server exists first (creates the config path), then clear, then
	// add — so clearing doesn't hit a not-yet-created path on a fresh Caddy. These
	// admin-API primitives are safe no-ops on a file backend (the Holder forwards
	// them only when the current backend implements them).
	if err := c.caddy.EnsureServer(ctx); err != nil {
		log.Printf("Stream: failed to ensure server: %v", err)
		c.observeRecovery(ctx, err)
		clean = false
		failedSteps = append(failedSteps, "ensure server")
		if c.health != nil {
			c.health.SetCaddyRunning(false)
			c.health.SetError(fmt.Sprintf("Caddy could not start its HTTP server (ports 80/443 in use?): %v", err))
		}
	} else if c.health != nil {
		// Server is up — clear any prior bind error.
		c.health.SetCaddyRunning(true)
		c.health.SetError("")
	}
	if err := c.caddy.ClearRoutes(ctx); err != nil {
		log.Printf("Stream: failed to clear routes: %v", err)
		c.observeRecovery(ctx, err)
		clean = false
		failedSteps = append(failedSteps, "clear routes")
	}

	// Configure the server's TLS strategy from each host's policy (§7): central
	// provided certs run with automatic_https disabled and the installed bundle
	// fed in; self-ACME hosts keep Caddy's own ACME (the explicit fallback). This
	// runs after the certs are installed and the server exists, before routes are
	// applied. A failure is logged + surfaced via health but never aborts the
	// apply (invariant #1: the running Caddy path keeps serving; self-ACME still
	// covers TLS).
	if !c.applyServerTLS(ctx, intents, set.Certs) {
		clean = false
		failedSteps = append(failedSteps, "server TLS")
	}
	if !c.applyServerClientIP(ctx, intents) {
		clean = false
		failedSteps = append(failedSteps, "server client IP")
	}

	// caddyKept collects the targets of successfully-applied built-in-Caddy routes so
	// the post-apply Prune retains their cert material. Without it a pure-Caddy agent's
	// keep set holds only file targets; Prune's route-ID match then finds nothing
	// wanted and scrubs the provided cert of every live route, breaking central-TLS
	// (the cert is written on the issuing apply, then deleted on the next one).
	var caddyKept []proxy.Target

	// Caddy serves a request with the first matching route, so a catch-all
	// must not come before the single hosts it also matches.
	sort.SliceStable(caddyArts, func(i, j int) bool {
		return !caddygen.IsWildcardHost(caddyArts[i].intent.Route.Host) && caddygen.IsWildcardHost(caddyArts[j].intent.Route.Host)
	})
	for _, ca := range caddyArts {
		if err := c.caddy.AddRoute(ctx, json.RawMessage(ca.art.Content)); err != nil {
			log.Printf("Stream: failed to apply route for %s: %v", ca.intent.Route.Host, err)
			c.observeRecovery(ctx, err)
			reports[ca.reportIdx].Error = err.Error()
			clean = false
			continue
		}
		applied++
		caddyKept = append(caddyKept, ca.art.Target)
		// Track the successfully-applied artifact for the heartbeat drift check.
		if ca.intent.ArtifactID != "" {
			rep := reports[ca.reportIdx]
			managed[ca.intent.ArtifactID] = managedArtifact{
				targetKind: rep.TargetKind,
				targetPath: rep.TargetPath,
				checksum:   rep.Checksum,
			}
		}
	}
	if c.afterRoutes != nil {
		c.afterRoutes(ctx)
	}

	// Prune file-backed orphans before validating the desired batch. A deleted
	// TLS vhost can otherwise keep referencing a certificate that deletion has
	// already scrubbed; nginx -t then fails before the post-apply prune can remove
	// that same vhost, leaving the agent permanently wedged. A wanted host's file
	// under a previous name is not an orphan; Apply replaces it in its batch.
	fileKeep := make([]proxy.Target, 0, len(fileArts)+len(set.Keep))
	for _, fa := range fileArts {
		fileKeep = append(fileKeep, fa.art.Target)
	}
	for _, p := range set.Keep {
		fileKeep = append(fileKeep, proxy.Target{Kind: proxy.TargetKindFile, Path: p})
	}
	if stored && len(fileArts) > 0 {
		// The stored state never rewrites a host proxy's files: they still
		// hold what the last confirmed apply wrote.
		log.Printf("Stream: stored state has %d file artifact(s); leaving the host proxy's files as they are", len(fileArts))
		clean = false
		fileArts = nil
	}
	if len(fileArts) > 0 {
		if n, err := c.caddy.Prune(ctx, fileKeep); err != nil {
			log.Printf("Stream: prune of orphaned vhosts failed: %v", err)
			c.observeRecovery(ctx, err)
			clean = false
			failedSteps = append(failedSteps, "prune")
		} else if n > 0 {
			log.Printf("Stream: pruned %d orphaned vhost(s)", n)
		}
	}

	// Apply the file-backed artifacts as one atomic batch (write → validate →
	// reload). On failure the backend rolls back to the prior on-disk state, so we
	// attribute the error to every artifact in the batch and track none as live (no
	// false drift signal for config that never went live).
	fileApplyOK := true
	if len(fileArts) > 0 {
		arts := make([]proxy.Artifact, 0, len(fileArts))
		for _, fa := range fileArts {
			arts = append(arts, fa.art)
		}
		if err := c.caddy.Apply(ctx, arts); err != nil {
			fileApplyOK = false
			clean = false
			log.Printf("Stream: failed to apply %d file artifact(s): %v", len(arts), err)
			if c.health != nil {
				c.health.SetError(fmt.Sprintf("failed to apply proxy config: %v", err))
			}
			for _, fa := range fileArts {
				reports[fa.reportIdx].Error = err.Error()
			}
			c.observeRecovery(ctx, err)
		} else {
			if c.health != nil {
				c.health.SetError("")
			}
			for _, fa := range fileArts {
				applied++
				rep := reports[fa.reportIdx]
				if fa.intent.ArtifactID != "" {
					managed[fa.intent.ArtifactID] = managedArtifact{
						targetKind: rep.TargetKind,
						targetPath: rep.TargetPath,
						checksum:   rep.Checksum,
					}
				}
			}
		}
	}

	// The built-in Caddy path still prunes after AddRoute, because its live route
	// targets are only known once the additions above have succeeded. File-backed
	// agents were already pruned before batch validation.
	if len(fileArts) == 0 && fileApplyOK && !stored {
		keep := append([]proxy.Target(nil), fileKeep...)
		// Built-in-Caddy routes applied above are admin-API targets, not files; include
		// them so Prune retains their (still-wanted) cert material instead of scrubbing it.
		keep = append(keep, caddyKept...)
		if n, err := c.caddy.Prune(ctx, keep); err != nil {
			log.Printf("Stream: prune of orphaned vhosts failed: %v", err)
			c.observeRecovery(ctx, err)
			clean = false
			failedSteps = append(failedSteps, "prune")
		} else if n > 0 {
			log.Printf("Stream: pruned %d orphaned vhost(s)", n)
		}
	}

	// Once everything is live, no config names a page this push lacks.
	if p, ok := c.caddy.(proxy.ErrorPagePruner); ok && clean && !stored {
		if err := p.PruneErrorPages(); err != nil {
			log.Printf("Stream: removing unused error pages failed: %v", err)
		}
	}

	c.carryKeepManaged(set.Keep, managed)

	// Replace the managed snapshot so the heartbeat reports exactly what is live
	// now (additions and removals both reflected).
	c.setManaged(managed)

	// Seed the suppression gate: an identical push within suppressionTTL may now
	// skip its apply phase — but only because this one completed cleanly.
	c.applyStateMu.Lock()
	c.lastApplyFP = fp
	// A stored set lacks the private keys, so the first push must apply in
	// full (and install them) whatever it fingerprints to.
	c.lastApplyClean = clean && !stored
	c.lastFullApply = time.Now()
	c.applyStateMu.Unlock()
	if clean && c.recovery != nil && !stored {
		if err := c.recovery.ReconcileSucceeded(ctx, reportsClean(reports)); err != nil {
			log.Printf("Stream: post-reconcile recovery inspection failed, reported the apply's own outcome instead: %v", err)
		}
		c.syncRecoveryHealth()
	}

	var certHosts []string
	if clean {
		certHosts = c.stampCerts(set.Certs)
	}
	c.setApplied(rev, certHosts, clean && reportsClean(reports))

	if stored {
		log.Printf("Stream: applied %d/%d intents of the stored state (revision %q)", applied, len(intents), rev)
		if !clean || !reportsClean(reports) {
			log.Printf("WARNING: the stored state did not apply cleanly (failed steps: %s; failed artifacts: %d)",
				strings.Join(failedSteps, ", "), failedReports(reports))
		}
		return
	}
	if clean && reportsClean(reports) {
		c.persist(set, rev, fp)
	}
	log.Printf("Stream: applied %d/%d intents", applied, len(intents))
	c.sendAckErr(ctx, reports, rev, stepsError(failedSteps, reports))
}

// stepsError is the ApplyError of an apply whose agent-level steps failed
// while every artifact report is clean; empty otherwise (a report error
// already marks the apply failed). It names only the steps, so the same
// failure always gives the same text.
func stepsError(steps []string, reports []proxymodel.ArtifactReport) string {
	if len(steps) == 0 || !reportsClean(reports) {
		return ""
	}
	return "proxy apply step failed: " + strings.Join(steps, ", ")
}

func desiredTarget(info proxy.Info, host string) proxy.Target {
	switch info.Kind {
	case proxy.KindNginx:
		return proxy.Target{Kind: proxy.TargetKindFile, Path: nginxproxy.ResolveLayout(info.ConfigDir).AvailablePath(host)}
	case proxy.KindApache:
		return proxy.Target{Kind: proxy.TargetKindFile, Path: apacheproxy.ResolveLayout(info.ConfigDir).AvailablePath(host)}
	default:
		return proxy.Target{}
	}
}

func recoveryBundles(wire []proxymodel.CertBundle) map[string]proxy.CertBundle {
	bundles := make(map[string]proxy.CertBundle, len(wire))
	for _, bundle := range wire {
		bundles[bundle.Host] = proxy.CertBundle{Host: bundle.Host, CertPEM: []byte(bundle.CertPEM), KeyPEM: []byte(bundle.KeyPEM), MaterializeKey: bundle.MaterializeKey}
	}
	return bundles
}

func (c *Client) observeRecovery(ctx context.Context, err error) {
	if c.recovery == nil || err == nil {
		return
	}
	diagnostic := c.recovery.Observe(ctx, err)
	if diagnostic.AutoRepairEligible {
		if report, repairErr := c.recovery.AutoRepair(ctx, diagnostic); repairErr != nil {
			log.Printf("Stream: recovery of %s failed: %v", diagnostic.Code, repairErr)
		} else if report.State == recoverymodel.OperationStateSucceeded {
			c.applyStateMu.Lock()
			c.lastApplyClean = false
			c.applyStateMu.Unlock()
		}
	}
	c.syncRecoveryHealth()
}

func (c *Client) syncRecoveryHealth() {
	if c.recovery != nil && c.health != nil {
		c.health.SetDiagnostics(c.recovery.ActiveDiagnostics())
	}
}

// carryKeepManaged carries forward the managed entries for Keep'd paths (drifted
// artifacts the orchestrator retained but did not re-push). Keeping them in the
// managed set means the heartbeat keeps reporting their checksum, so the drift
// auto-clears when the operator reverts the file and drift_content refreshes on a
// re-edit (§11). Their last-applied checksum is the accepted baseline the
// orchestrator compares against, so this never masks a genuine divergence.
func (c *Client) carryKeepManaged(keep []string, managed map[string]managedArtifact) {
	if len(keep) == 0 {
		return
	}
	keepPaths := make(map[string]bool, len(keep))
	for _, p := range keep {
		keepPaths[p] = true
	}
	c.managedMu.RLock()
	for id, m := range c.managed {
		if _, alreadyApplied := managed[id]; !alreadyApplied && keepPaths[m.targetPath] {
			managed[id] = m
		}
	}
	c.managedMu.RUnlock()
}

// setFingerprint condenses everything a push would make live — the rendered
// artifacts (content checksums and per-artifact render errors), the pushed cert
// material, the keep paths, and each host's TLS policy and client address
// source — into one hash for the
// change-suppression gate. Components are sorted first: intents arrive in map
// order from the orchestrator, so the same set must fingerprint identically
// regardless of ordering.
func setFingerprint(reports []proxymodel.ArtifactReport, set proxymodel.IntentSet) string {
	lines := make([]string, 0, len(reports)+len(set.Certs)+len(set.Keep)+len(set.Intents))
	for _, r := range reports {
		lines = append(lines, fmt.Sprintf("art|%s|%s|%s|%s|%s|%s|%t|%s",
			r.ArtifactID, r.Host, r.Backend, r.TargetKind, r.TargetPath, r.Checksum, r.Enabled, r.Error))
	}
	for _, cb := range set.Certs {
		lines = append(lines, "cert|"+cb.Host+"|"+checksum(cb.CertPEM)+"|"+checksum(cb.KeyPEM))
	}
	for _, p := range set.Keep {
		lines = append(lines, "keep|"+p)
	}
	// The TLS policy feeds EnsureServerTLS and the client address source feeds
	// EnsureServerClientIP; neither shows in the rendered route content, so
	// they need their own components (a change must defeat suppression).
	for _, in := range set.Intents {
		if in.Route.Host == "" {
			continue
		}
		lines = append(lines, "tls|"+in.Route.Host+"|"+string(in.Route.TLS.Policy))
		if in.Route.ClientIP != nil {
			lines = append(lines, "clientip|"+in.Route.Host+"|"+string(in.Route.ClientIP.Source))
		}
	}
	sort.Strings(lines)
	return checksum(strings.Join(lines, "\n"))
}

// installCerts runs the preflight cert install for a push (§5/§7): it converts the
// wire cert bundles into the agent-side proxy.CertBundle form and hands them to the
// backend, which writes them to disk (encrypting keys at rest) BEFORE applyIntents
// applies any referencing config. An install error is logged and surfaced via
// health but never aborts the apply: the built-in Caddy can self-ACME as a fallback
// (§7), and per-artifact validation still attributes a genuinely missing cert. A
// nil/empty slice is a no-op (no TLS material in this push). The returned ok
// feeds the suppression gate: after a failed install the on-disk cert material
// may be stale, so an otherwise-identical push must re-run in full.
func (c *Client) installCerts(ctx context.Context, certs []proxymodel.CertBundle) bool {
	if len(certs) == 0 {
		return true
	}
	bundles := make([]proxy.CertBundle, 0, len(certs))
	for _, cb := range certs {
		bundles = append(bundles, proxy.CertBundle{
			Host:           cb.Host,
			CertPEM:        []byte(cb.CertPEM),
			KeyPEM:         []byte(cb.KeyPEM),
			MaterializeKey: cb.MaterializeKey,
		})
	}
	if err := c.caddy.InstallCerts(ctx, bundles); err != nil {
		log.Printf("Stream: failed to install %d cert bundle(s): %v", len(bundles), err)
		c.observeRecovery(ctx, err)
		if c.health != nil {
			c.health.SetError(fmt.Sprintf("failed to install TLS certificates: %v", err))
		}
		return false
	}
	log.Printf("Stream: %d cert bundle(s) in place before apply", len(bundles))
	return true
}

// applyServerTLS derives each host's TLS policy from its pushed intent and asks
// the backend to configure the bundled Caddy's TLS strategy (§7). The default
// policy is central provided certs (automatic_https disabled, the installed
// bundle fed in); a host whose Route.TLS.Policy is self-acme keeps Caddy's own
// ACME as the explicit fallback. A raw route is included too: a Caddy route cannot
// configure TLS itself, so without an entry here its host has no certificate. An
// older orchestrator sends raw routes without a policy; such a host counts as
// central when certs has a bundle for it and is left out otherwise.
//
// A failure is logged and surfaced via health but never aborts the apply: the
// already-running Caddy keeps serving and self-ACME still covers TLS, preserving
// invariant #1. The returned ok feeds the suppression gate — a failed TLS
// configure must not count as a clean apply.
func (c *Client) applyServerTLS(ctx context.Context, intents []proxymodel.RouteIntent, certs []proxymodel.CertBundle) bool {
	hasCert := make(map[string]bool, len(certs))
	for _, cb := range certs {
		hasCert[cb.Host] = true
	}
	tlsIntents := make([]proxy.TLSIntent, 0, len(intents))
	for _, in := range intents {
		if in.Route.Host == "" {
			continue
		}
		policy := in.Route.TLS.Policy
		if policy == "" {
			if in.Route.IsRaw() && !hasCert[in.Route.Host] {
				continue
			}
			policy = proxymodel.TLSPolicyCentral
		}
		tlsIntents = append(tlsIntents, proxy.TLSIntent{Host: in.Route.Host, Policy: policy})
	}
	if err := c.caddy.EnsureServerTLS(ctx, tlsIntents); err != nil {
		log.Printf("Stream: failed to configure TLS strategy: %v", err)
		c.observeRecovery(ctx, err)
		if c.health != nil {
			c.health.SetError(fmt.Sprintf("failed to configure TLS strategy: %v", err))
		}
		return false
	}
	return true
}

// applyServerClientIP sets the server-level client address settings of a
// backend that keeps them there (the built-in Caddy) from every
// route of the push; other backends render them per route. A failure is
// logged and surfaced like a TLS strategy failure: routes with ClientIP then
// fall back to the TCP peer until the next push.
func (c *Client) applyServerClientIP(ctx context.Context, intents []proxymodel.RouteIntent) bool {
	cfg, ok := c.caddy.(proxy.ServerClientIPConfigurer)
	if !ok {
		return true
	}
	routes := make([]proxymodel.Route, 0, len(intents))
	for _, in := range intents {
		routes = append(routes, in.Route)
	}
	if err := cfg.EnsureServerClientIP(ctx, routes); err != nil {
		log.Printf("Stream: failed to configure the client address settings: %v", err)
		c.observeRecovery(ctx, err)
		if c.health != nil {
			c.health.SetError(fmt.Sprintf("failed to configure the client address settings: %v", err))
		}
		return false
	}
	return true
}

// checksum returns the hex-encoded SHA-256 of the rendered content. It matches
// db.ChecksumContent on the orchestrator so the round-tripped checksum agrees
// across the wire.
func checksum(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// sendAckRev reports the rendered artifacts (content + checksum) and
// per-artifact errors of the push with revision rev to the orchestrator in
// one atomic apply-ACK (§3/B1).
func (c *Client) sendAckRev(ctx context.Context, reports []proxymodel.ArtifactReport, rev string) {
	c.sendAckErr(ctx, reports, rev, "")
}

// sendAckErr is sendAckRev with an apply-level error outside the reports
// (proxymodel.ApplyAck.ApplyError).
func (c *Client) sendAckErr(ctx context.Context, reports []proxymodel.ArtifactReport, rev, applyErr string) {
	body, err := json.Marshal(proxymodel.ApplyAck{Reports: reports, Revision: rev, ApplyError: applyErr})
	if err != nil {
		return
	}

	url := fmt.Sprintf("%s/api/v1/agents/%s/routes/ack", c.orchestratorURL, c.agentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	ackClient := &http.Client{Timeout: 15 * time.Second}
	resp, err := ackClient.Do(req)
	if err != nil {
		log.Printf("Stream: failed to send route ack: %v", err)
		return
	}
	_ = resp.Body.Close()
}

// sleep waits for d or until ctx is canceled. It returns false if ctx ended.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
