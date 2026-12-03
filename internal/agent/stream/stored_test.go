package stream

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/offline"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// recordingCaddy is an admin-API backend that records every call.
type recordingCaddy struct {
	mu        sync.Mutex
	calls     []string
	installed []proxy.CertBundle
	tls       [][]proxy.TLSIntent
}

func (b *recordingCaddy) record(call string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, call)
}

func (b *recordingCaddy) take() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.calls
	b.calls = nil
	return out
}

func (b *recordingCaddy) Info() proxy.Info { return proxy.Info{Kind: proxy.KindCaddy} }
func (b *recordingCaddy) EnsureServer(context.Context) error {
	b.record("ensure")
	return nil
}
func (b *recordingCaddy) ClearRoutes(context.Context) error {
	b.record("clear")
	return nil
}
func (b *recordingCaddy) AddRoute(context.Context, json.RawMessage) error {
	b.record("add")
	return nil
}
func (b *recordingCaddy) Apply(context.Context, []proxy.Artifact) error {
	b.record("fileapply")
	return nil
}
func (b *recordingCaddy) Prune(context.Context, []proxy.Target) (int, error) {
	b.record("prune")
	return 0, nil
}
func (b *recordingCaddy) Render(_ context.Context, route proxymodel.Route) (proxy.Artifact, error) {
	return proxy.Artifact{
		Target:  proxy.Target{Kind: proxy.TargetKindCaddyRoute, Path: "caddy:route:" + route.Host},
		Content: `{"@id":"` + route.Host + `"}`,
		Enabled: true,
	}, nil
}
func (b *recordingCaddy) InstallCerts(_ context.Context, certs []proxy.CertBundle) error {
	b.record("install")
	b.mu.Lock()
	b.installed = append(b.installed, certs...)
	b.mu.Unlock()
	return nil
}
func (b *recordingCaddy) EnsureServerTLS(_ context.Context, intents []proxy.TLSIntent) error {
	b.record("tls")
	b.mu.Lock()
	b.tls = append(b.tls, intents)
	b.mu.Unlock()
	return nil
}

// memStateStore is a StateStore in memory.
type memStateStore struct {
	mu      sync.Mutex
	saves   []string // revisions saved
	last    *proxymodel.IntentSet
	removed int
	err     error
}

func (m *memStateStore) Save(set proxymodel.IntentSet, rev string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.saves = append(m.saves, rev)
	m.last = &set
	return nil
}

func (m *memStateStore) Remove() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removed++
	m.last = nil
	return nil
}

func (m *memStateStore) saved() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.saves...)
}

// noOrchestrator fails the test on any request: a stored apply must not
// talk to the orchestrator.
func noOrchestrator(t *testing.T) *httptest.Server {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func builtinIntent(host string) proxymodel.RouteIntent {
	return proxymodel.RouteIntent{
		ArtifactID: "dom-" + host, Backend: "caddy",
		Route: proxymodel.Route{Host: host, Upstream: proxymodel.Upstream{Addr: "10.0.0.1", Port: 80}},
	}
}

func storedSet() proxymodel.IntentSet {
	return proxymodel.IntentSet{
		Intents:    []proxymodel.RouteIntent{builtinIntent("app.example.com"), builtinIntent("api.example.com")},
		Certs:      []proxymodel.CertBundle{{Host: "app.example.com", CertPEM: "cert"}},
		PruneCerts: true,
		CertKeep:   []string{"app.example.com"},
	}
}

func TestApplyStoredServesFromCertStoreWithoutOrchestrator(t *testing.T) {
	ts := noOrchestrator(t)
	be := &recordingCaddy{}
	store := &memStateStore{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true).WithStateStore(store)

	c.ApplyStored(context.Background(), storedSet(), "rev-7")

	calls := be.take()
	for _, forbidden := range []string{"install", "prune", "fileapply"} {
		if slices.Contains(calls, forbidden) {
			t.Errorf("stored apply called %s: %v", forbidden, calls)
		}
	}
	if n := countOf(calls, "add"); n != 2 {
		t.Errorf("routes added = %d, want 2 (%v)", n, calls)
	}
	if !slices.Contains(calls, "tls") {
		t.Errorf("TLS strategy not set from the cert store: %v", calls)
	}
	if len(be.tls) != 1 || len(be.tls[0]) != 2 {
		t.Errorf("tls intents = %+v", be.tls)
	}
	if got := c.SyncState(); got.AppliedRevision != "rev-7" || got.Resync {
		t.Errorf("SyncState = %+v, want applied rev-7", got)
	}
	if got := c.resumeRevision(); got != "rev-7" {
		t.Errorf("resume revision = %q, want rev-7", got)
	}
	if len(c.ManagedChecksums()) != 2 {
		t.Errorf("managed checksums = %+v", c.ManagedChecksums())
	}
	if saves := store.saved(); len(saves) != 0 {
		t.Errorf("stored apply wrote the state file again: %v", saves)
	}
}

// A restarted Caddy gets the stored set back the stored way, still without
// installing (empty) keys.
func TestReapplyOfStoredSetStaysStored(t *testing.T) {
	ts := noOrchestrator(t)
	be := &recordingCaddy{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true)
	c.ApplyStored(context.Background(), storedSet(), "rev-7")
	be.take()

	if !c.Reapply(context.Background()) {
		t.Fatal("Reapply found no set")
	}
	calls := be.take()
	if slices.Contains(calls, "install") || slices.Contains(calls, "prune") {
		t.Errorf("Reapply of the stored set installed or pruned: %v", calls)
	}
	if countOf(calls, "add") != 2 {
		t.Errorf("Reapply did not put the routes back: %v", calls)
	}
}

// The first push after an offline start applies in full, certificates
// included, even when it renders to the same routes.
func TestFirstPushAfterStoredApplyIsNotSuppressed(t *testing.T) {
	ts, acks := ackSink(t)
	be := &recordingCaddy{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true)
	stored := storedSet()
	c.ApplyStored(context.Background(), stored, "rev-7")
	be.take()

	pushed := storedSet()
	pushed.Certs[0].KeyPEM = "key"
	pushed.Certs[0].CertPEM = "cert"
	data, _ := json.Marshal(pushed)
	c.handleEventID(context.Background(), "routes", string(data), "rev-7")
	<-acks
	calls := be.take()
	if !slices.Contains(calls, "install") || countOf(calls, "add") != 2 {
		t.Fatalf("first push after the stored apply was not applied in full: %v", calls)
	}
}

func TestApplyStoredLeavesHostProxyFilesAlone(t *testing.T) {
	ts := noOrchestrator(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "app.conf")
	stale := filepath.Join(dir, "stale.conf")
	for _, p := range []string{path, stale} {
		if err := os.WriteFile(p, []byte("on disk"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	be := &fileBackend{path: path, content: "rendered", managedPaths: []string{path, stale}}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true)

	c.ApplyStored(context.Background(), proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")}}, "rev-1")

	if be.applyHit || be.pruneHit || be.addRouteHit {
		t.Errorf("stored apply touched the host proxy: apply=%t prune=%t add=%t", be.applyHit, be.pruneHit, be.addRouteHit)
	}
	for _, p := range []string{path, stale} {
		if got, err := os.ReadFile(p); err != nil || string(got) != "on disk" {
			t.Errorf("%s changed: %q %v", p, got, err)
		}
	}
	// Not counted as applied: the next connect asks for a push.
	if got := c.SyncState(); got.AppliedRevision != "" {
		t.Errorf("SyncState = %+v, want no applied revision", got)
	}
}

func TestCleanApplyIsStoredOncePerChange(t *testing.T) {
	ts, acks := ackSink(t)
	be := &recordingCaddy{}
	store := &memStateStore{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true).WithStateStore(store)
	push := func(set proxymodel.IntentSet, rev string) {
		t.Helper()
		data, _ := json.Marshal(set)
		c.handleEventID(context.Background(), "routes", string(data), rev)
		<-acks
	}
	set := storedSet()
	set.Certs[0].KeyPEM = "key"

	push(set, "r1")
	push(set, "r1") // suppressed, unchanged
	push(set, "r2") // same content, new revision
	more := set
	more.Intents = append(slices.Clone(set.Intents), builtinIntent("new.example.com"))
	push(more, "r3")

	if got, want := store.saved(), []string{"r1", "r2", "r3"}; !slices.Equal(got, want) {
		t.Fatalf("saved revisions = %v, want %v", got, want)
	}
	if store.last == nil || len(store.last.Intents) != 3 {
		t.Errorf("last saved set = %+v", store.last)
	}
}

func TestFailedApplyIsNotStored(t *testing.T) {
	ts, acks := ackSink(t)
	store := &memStateStore{}
	be := &fileBackend{path: filepath.Join(t.TempDir(), "app.conf"), content: "server {}", applyErr: errors.New("nginx -t failed")}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true).WithStateStore(store)
	data, _ := json.Marshal(proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")}})
	c.handleEventID(context.Background(), "routes", string(data), "r1")
	<-acks
	if saves := store.saved(); len(saves) != 0 {
		t.Fatalf("failed apply was stored: %v", saves)
	}
}

func TestRevokeClearsRoutesAndForgetsState(t *testing.T) {
	ts := noOrchestrator(t)
	be := &recordingCaddy{}
	store := &memStateStore{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true).WithStateStore(store)
	c.ApplyStored(context.Background(), storedSet(), "rev-7")
	be.take()

	c.Revoke(context.Background(), true)

	if store.removed != 1 {
		t.Errorf("state file removed %d times, want 1", store.removed)
	}
	calls := be.take()
	if !slices.Contains(calls, "clear") || !slices.Contains(calls, "tls") || slices.Contains(calls, "add") {
		t.Errorf("revoke calls = %v, want clear and tls without add", calls)
	}
	if last := be.tls[len(be.tls)-1]; len(last) != 0 {
		t.Errorf("revoke left TLS hosts: %+v", last)
	}
	if got := c.SyncState(); got.AppliedRevision != "" {
		t.Errorf("SyncState after revoke = %+v", got)
	}
	if c.Reapply(context.Background()) {
		t.Error("Reapply after revoke put a set back")
	}
	if n := len(c.ManagedChecksums()); n != 0 {
		t.Errorf("managed checksums after revoke = %d", n)
	}
}

func TestRevokeInExistingModeLeavesProxyAlone(t *testing.T) {
	ts := noOrchestrator(t)
	be := &recordingCaddy{}
	store := &memStateStore{}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithStateStore(store)
	c.Revoke(context.Background(), false)
	if store.removed != 1 {
		t.Errorf("state file removed %d times, want 1", store.removed)
	}
	if calls := be.take(); len(calls) != 0 {
		t.Errorf("revoke without clearProxy called the proxy: %v", calls)
	}
}

// A pushed set with private keys goes through the real state file and comes
// back usable for an offline start, without its keys.
func TestStoredStateRoundTripThroughFile(t *testing.T) {
	ts, acks := ackSink(t)
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	file, err := offline.NewStore(dir, key, "agent-1", ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := New(ts.URL, "agent-1", "tok", &recordingCaddy{}, health.New()).WithRevisions(true).WithStateStore(file)
	set := storedSet()
	set.Certs[0].KeyPEM = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
	data, _ := json.Marshal(set)
	c.handleEventID(context.Background(), "routes", string(data), "rev-9")
	<-acks

	st, err := file.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.Revision != "rev-9" || len(st.Set.Intents) != 2 || st.Set.Certs[0].KeyPEM != "" {
		t.Fatalf("stored state = rev %q, %d intents, key %q", st.Revision, len(st.Set.Intents), st.Set.Certs[0].KeyPEM)
	}

	be := &recordingCaddy{}
	restarted := New(noOrchestrator(t).URL, "agent-1", "tok", be, health.New()).WithRevisions(true)
	restarted.ApplyStored(context.Background(), st.Set, st.Revision)
	if got := restarted.resumeRevision(); got != "rev-9" {
		t.Errorf("resume revision after restart = %q", got)
	}
	if len(be.installed) != 0 {
		t.Errorf("restart installed certs from the state file: %+v", be.installed)
	}
}

func countOf(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}
	return n
}
