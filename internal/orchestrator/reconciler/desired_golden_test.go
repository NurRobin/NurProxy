package reconciler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// TestDesiredStateGolden pins what the reconciler computes as an agent's
// desired state today: the desired routes with their keep list, the intent set
// pushed over the stream (intents, cert bundles, cert keep, prune) and, for
// nginx/apache agents with an enrolled helper, the signed apply intent with
// its deletion set built from the route tombstones. It also pins the domain
// and artifact rows the build writes on the way (cert-only domains turning
// active, invalid settings held back).
//
// The files are the reference for reworking how the desired state is loaded:
// a rework must reproduce them byte for byte. Rewrite them with -update only
// for an intended change of the result, never to make a refactor pass.
func TestDesiredStateGolden(t *testing.T) {
	cases := []struct {
		name       string
		backend    string // "" is a built-in agent with its bundled Caddy
		pathRoutes bool   // the existing-mode backend reports path route support
	}{
		{name: "builtin_caddy"},
		{name: "existing_nginx", backend: "nginx", pathRoutes: true},
		{name: "existing_apache", backend: "apache", pathRoutes: true},
		{name: "existing_apache_without_path_routes", backend: "apache"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runDesiredStateGolden(t, tc.backend, tc.pathRoutes)
			path := filepath.Join("testdata", "desired_state_"+tc.name+".golden.json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("desired state differs from %s (run with -update only for an intended change)\n%s", path, firstDiff(string(want), string(got)))
			}
		})
	}
}

// The stable parts of the fixture. The DB key and the signing seed are derived
// from fixed labels, so every run encrypts and signs with the same keys and
// nothing secret lives in the repository.
const (
	goldenPrimary = "edge-a"
	goldenBackup  = "edge-b"
)

var goldenSeedTime = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func goldenKey(label string) []byte {
	sum := sha256.Sum256([]byte("nurproxy reconciler golden test: " + label))
	return sum[:]
}

type goldenOutput struct {
	Backend   string           `json:"backend"`
	Agents    []goldenAgent    `json:"agents"`
	Domains   []goldenDomain   `json:"domains"`
	Artifacts []goldenArtifact `json:"artifacts"`
}

type goldenAgent struct {
	ID        string          `json:"id"`
	Desired   []goldenDesired `json:"desired_routes"`
	KeepExtra []string        `json:"keep_extra"`
	// PublishedAs is how PushAgentRoutes handed the set to the hub: "intent_set" for the
	// plain stream push, "managed_intent_set" for the signed helper push.
	PublishedAs string                           `json:"published_as"`
	IntentSet   proxymodel.IntentSet             `json:"intent_set"`
	ApplyIntent *goldenSignedIntent              `json:"signed_apply_intent,omitempty"`
	Tombstones  []helperprotocol.ManagedDeletion `json:"stored_tombstones,omitempty"`
}

type goldenDesired struct {
	FQDN       string           `json:"fqdn"`
	ArtifactID string           `json:"artifact_id"`
	Zone       string           `json:"zone"`
	Standby    bool             `json:"standby"`
	DomainID   int64            `json:"domain_id"`
	Intent     proxymodel.Route `json:"intent"`
	Route      string           `json:"route"`
}

// goldenSignedIntent is the signed apply intent with the fields that depend on
// the wall clock (operation id, issue and expiry time, and the signature over
// them) replaced by a marker. Everything else is a pure function of the
// desired state and the fixed signing key.
type goldenSignedIntent struct {
	KeyID    string                                              `json:"key_id"`
	Envelope helperprotocol.Envelope[helperprotocol.ApplyIntent] `json:"envelope"`
}

type goldenDomain struct {
	ID     int64  `json:"id"`
	Host   string `json:"host"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type goldenArtifact struct {
	ID         string `json:"id"`
	Source     string `json:"source"`
	Drifted    bool   `json:"drifted"`
	ApplyState string `json:"apply_state"`
	LastError  string `json:"last_error,omitempty"`
}

func runDesiredStateGolden(t *testing.T, backend string, pathRoutes bool) []byte {
	t.Helper()
	d, err := db.Open(":memory:", goldenKey("db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	fx := seedDesiredStateFixture(t, d, backend, pathRoutes)

	authority, err := recoveryauth.New(goldenKey("authority")[:32])
	if err != nil {
		t.Fatal(err)
	}
	hub := newGoldenHub(goldenPrimary, goldenBackup)
	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)
	r.SetApplyAuthority(authority)

	out := goldenOutput{Backend: backendForAgent(mustAgent(t, d, goldenPrimary))}
	for _, agentID := range []string{goldenPrimary, goldenBackup} {
		agent := mustAgent(t, d, agentID)
		desired, keep, err := r.buildDesiredRoutes(agent)
		if err != nil {
			t.Fatalf("buildDesiredRoutes(%s): %v", agentID, err)
		}
		ga := goldenAgent{ID: agentID, Desired: []goldenDesired{}, KeepExtra: keep}
		for fqdn, dr := range desired {
			ga.Desired = append(ga.Desired, goldenDesired{
				FQDN: fqdn, ArtifactID: dr.artifactID, Zone: dr.zoneName, Standby: dr.standby,
				DomainID: dr.domain.ID, Intent: dr.intent, Route: string(dr.route),
			})
		}
		sort.Slice(ga.Desired, func(i, j int) bool { return ga.Desired[i].FQDN < ga.Desired[j].FQDN })

		if err := r.PushAgentRoutes(agentID); err != nil {
			t.Fatalf("PushAgentRoutes(%s): %v", agentID, err)
		}
		pub, ok := hub.last(agentID)
		if !ok {
			t.Fatalf("PushAgentRoutes(%s) published nothing", agentID)
		}
		ga.PublishedAs = pub.kind
		ga.IntentSet = pub.set
		if pub.signed != nil {
			if err := pub.signed.Validate(); err != nil {
				t.Fatalf("published signed intent for %s does not verify: %v", agentID, err)
			}
			env := pub.signed.Envelope
			env.Payload.OperationID = "<clock>"
			env.Payload.IssuedAt = "<clock>"
			env.Payload.ExpiresAt = "<clock>"
			// The event id is a prefix of the pinned revision. Written out, it
			// trips the secret scanners' high-entropy rule, so check it here
			// and keep only the rule in the file.
			if want := "desired-" + env.Payload.DesiredStateRevision[:24]; env.Payload.AuthorizationEventID != want {
				t.Fatalf("authorization event id = %q, want %q", env.Payload.AuthorizationEventID, want)
			}
			env.Payload.AuthorizationEventID = "desired-<revision[:24]>"
			ga.ApplyIntent = &goldenSignedIntent{KeyID: pub.signed.KeyID, Envelope: env}
		}
		if backend != "" {
			ga.Tombstones, err = d.ListManagedRouteTombstones(agentID)
			if err != nil {
				t.Fatal(err)
			}
		}
		out.Agents = append(out.Agents, ga)
	}

	for _, id := range fx.domainIDs {
		dom, err := d.GetDomain(id)
		if err != nil {
			t.Fatal(err)
		}
		out.Domains = append(out.Domains, goldenDomain{ID: dom.ID, Host: fx.hosts[id], Status: string(dom.Status), Error: dom.ErrorMsg})
	}
	for _, id := range fx.artifactIDs {
		art, err := d.GetConfigArtifact(id)
		if err != nil {
			t.Fatal(err)
		}
		out.Artifacts = append(out.Artifacts, goldenArtifact{ID: art.ID, Source: string(art.Source), Drifted: art.Drifted, ApplyState: string(art.ApplyState), LastError: art.LastError})
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type desiredStateFixture struct {
	domainIDs   []int64
	hosts       map[int64]string
	artifactIDs []string
}

// seedDesiredStateFixture writes the same topology for every backend: two
// agents of that backend, the primary serving every route shape the desired
// state knows (headers and IP lists, path routes to two servers, a zone
// wildcard cert, an imported cert overriding it, cert-only with and without a
// cert, a failover domain held as standby by the second agent, a drifted, a
// manual, an invalid and a deleting domain, a raw domain row, a domain in a
// second zone without a cert) and, on nginx/apache, route tombstones that the
// deletion set keeps or drops.
func seedDesiredStateFixture(t *testing.T, d *db.DB, backend string, pathRoutes bool) desiredStateFixture {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fx := desiredStateFixture{hosts: map[int64]string{}}

	must(d.CreateProvider(&models.Provider{ID: "prov-1", Type: "mock", Name: "Mock", Config: `{}`}))
	must(d.CreateZone(&models.Zone{ID: "zone-com", ProviderID: "prov-1", ExternalID: "ext-com", Name: "example.com"}))
	must(d.CreateZone(&models.Zone{ID: "zone-org", ProviderID: "prov-1", ExternalID: "ext-org", Name: "example.org"}))

	for i, id := range []string{goldenPrimary, goldenBackup} {
		seen := goldenSeedTime
		must(d.CreateAgent(&models.Agent{
			ID: id, Name: id, FQDN: id + ".example.com", APIURL: "https://" + id + ".example.com:8443",
			TokenHash: "token-hash-" + id, DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &seen,
		}))
		must(d.AddAgentZone(id, "zone-com"))
		if backend == "" {
			continue
		}
		must(d.UpdateAgentHealth(id, "", "", "", false, "existing"))
		must(d.UpdateAgentDetection(id, &models.ProxyDetection{Installed: true, Kind: backend, Version: "1.0.0"}))
		must(d.UpdateAgentCapabilities(id, &models.ProxyCapabilities{
			ReverseProxy: true, WebSocket: true, ForceHTTPS: true, CustomHeaders: true, PathRewrite: true,
			IPFilter: true, RateLimit: true, CentralTLS: true, AccessLog: true, ErrorLogLevel: true, PathRoutes: pathRoutes,
		}))
		attestation := sha256.Sum256([]byte("attestation " + id))
		must(d.EnrollRecoveryHelper(id, helperprotocol.HelperHello{
			RequestID: "hello-" + id, HelperInstanceID: "helper-" + id, HelperBuildID: "build-golden",
			AttestationKeyID: "attestation-" + id, AttestationPublicKey: base64.RawURLEncoding.EncodeToString(attestation[:]),
		}, strings.Repeat(string(rune('a'+i)), 64), goldenSeedTime))
	}

	must(d.CreateServer(&models.Server{ID: "srv-a1", AgentID: goldenPrimary, Name: "app server", Address: "10.0.1.1"}))
	must(d.CreateServer(&models.Server{ID: "srv-a2", AgentID: goldenPrimary, Name: "api server", Address: "10.0.1.2:9000"}))
	must(d.CreateServer(&models.Server{ID: "srv-b1", AgentID: goldenBackup, Name: "backup server", Address: "10.0.2.1"}))

	zoneNames := map[string]string{"zone-com": "example.com", "zone-org": "example.org"}
	addDomain := func(dom models.Domain) *models.Domain {
		t.Helper()
		if dom.ZoneID == "" {
			dom.ZoneID = "zone-com"
		}
		if dom.Status == "" {
			dom.Status = models.DomainStatusActive
		}
		if dom.SSLMode == "" {
			dom.SSLMode = models.SSLModeAuto
		}
		must(d.CreateDomain(&dom))
		fx.domainIDs = append(fx.domainIDs, dom.ID)
		fx.hosts[dom.ID] = dom.FQDN(zoneNames[dom.ZoneID])
		return &dom
	}
	addCert := func(host string, wildcard bool, source string, expires time.Time) {
		t.Helper()
		must(d.UpsertCertificate(&models.Certificate{
			ID: "cert-" + host, Host: host, Names: []string{host}, IsWildcard: wildcard, Source: source,
			CertPEM: "test cert for " + host, KeyPEM: "test key for " + host,
			IssuedAt: goldenSeedTime, ExpiresAt: expires,
		}))
	}
	addArtifact := func(dom *models.Domain, source models.ArtifactSource, content string) string {
		t.Helper()
		id := artifactIDForDomain(dom.ID)
		art := &models.ConfigArtifact{ID: id, AgentID: goldenPrimary, Source: source, Content: content}
		host := fx.hosts[dom.ID]
		if backend == "" {
			art.Backend = "caddy"
			art.Target = models.Target{Kind: models.TargetKindCaddyRoute, Path: "caddy:route:" + id}
		} else {
			art.Backend = backend
			art.Target = models.Target{Kind: models.TargetKindFile, Path: "/etc/" + backend + "/nurproxy/" + host + ".conf"}
		}
		must(d.CreateConfigArtifact(art, "golden", "seed"))
		fx.artifactIDs = append(fx.artifactIDs, id)
		return id
	}
	rawContent := func(host string) string {
		if backend == "" {
			return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"manual"}],"terminal":true}`
		}
		return "server {\n    listen 80;\n    server_name " + host + ";\n    return 204;\n}\n"
	}
	rawBackend := backend
	if rawBackend == "" {
		rawBackend = "caddy"
	}
	farFuture := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	acmeExpiry := time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC)

	app := addDomain(models.Domain{Subdomain: "app", ServerID: "srv-a1", Port: 8080, ForceHTTPS: true, ProxyConfig: models.ProxyConfig{
		CustomRequestHeaders:  map[string]string{"X-Team": "edge", "X-Env": "golden"},
		CustomResponseHeaders: map[string]string{"X-Frame-Options": "DENY"},
		IPAllowlist:           []string{"10.0.0.0/8", "192.168.0.0/16"},
		TimeoutRead:           60,
	}})
	addCert("app.example.com", false, models.CertSourceACME, acmeExpiry)

	addDomain(models.Domain{Subdomain: "paths", ServerID: "srv-a1", Port: 3000, ProxyConfig: models.ProxyConfig{Routes: []models.PathRoute{
		{Match: "prefix", Path: "/api", ServerID: "srv-a2", Port: 9001, StripPrefix: true},
		{Match: "exact", Path: "/health", ServerID: "srv-a1", Port: 8081},
		{Match: "prefix", Path: "/ws", ServerID: "srv-a2", UpstreamScheme: "https", WebSocket: true},
	}}})
	addCert("paths.example.com", false, models.CertSourceACME, acmeExpiry)

	addDomain(models.Domain{Subdomain: "wild", ServerID: "srv-a1", Port: 8082, ProxyConfig: models.ProxyConfig{TLSWildcard: true}})
	addCert("*.example.com", true, models.CertSourceACME, acmeExpiry)

	addDomain(models.Domain{Subdomain: "imported", ServerID: "srv-a1", Port: 8083, ProxyConfig: models.ProxyConfig{TLSWildcard: true}})
	addCert("imported.example.com", false, models.CertSourceImported, farFuture)

	addDomain(models.Domain{Subdomain: "certonly", ServerID: "srv-a1", Port: 443, CertOnly: true, Status: models.DomainStatusPending})
	addCert("certonly.example.com", false, models.CertSourceACME, acmeExpiry)
	addDomain(models.Domain{Subdomain: "certonly-waiting", ServerID: "srv-a1", Port: 443, CertOnly: true, Status: models.DomainStatusPending})

	failoverDom := addDomain(models.Domain{Subdomain: "failover", ServerID: "srv-a1", Port: 8084, WebSocket: true})
	addCert("failover.example.com", false, models.CertSourceACME, acmeExpiry)
	if _, err := d.SetDomainBackups(failoverDom.ID, []string{"srv-b1"}, goldenSeedTime); err != nil {
		t.Fatalf("SetDomainBackups: %v", err)
	}

	// The drifted and the invalid domain share a server and are created in
	// this order, so their keep-list order cannot depend on the query plan.
	drifted := addDomain(models.Domain{Subdomain: "drifted", ServerID: "srv-a2", Port: 8085})
	must(d.MarkConfigArtifactDrifted(addArtifact(drifted, models.ArtifactSourceGenerated, "generated before drift")))
	broken := addDomain(models.Domain{Subdomain: "broken", ServerID: "srv-a2", Port: 8086, ProxyConfig: models.ProxyConfig{
		CustomRequestHeaders: map[string]string{"Bad Header": "x"},
	}})
	must(d.SetConfigArtifactApplyState(addArtifact(broken, models.ArtifactSourceGenerated, "generated before the bad edit"), models.ArtifactStateApplying, ""))

	manual := addDomain(models.Domain{Subdomain: "manual", ServerID: "srv-a1", Port: 8087})
	addArtifact(manual, models.ArtifactSourceManual, rawContent("manual.example.com"))
	addCert("manual.example.com", false, models.CertSourceACME, acmeExpiry)

	addDomain(models.Domain{Subdomain: "rawrow", ServerID: "srv-a1", Port: 8088, ProxyConfig: models.ProxyConfig{
		RawConfig: models.RawConfig{Backend: rawBackend, Content: rawContent("rawrow.example.com")},
	}})

	addDomain(models.Domain{Subdomain: "gone", ServerID: "srv-a1", Port: 8089, Status: models.DomainStatusDeleting})
	addCert("gone.example.com", false, models.CertSourceACME, acmeExpiry)

	addDomain(models.Domain{Subdomain: "shop", ZoneID: "zone-org", ServerID: "srv-a1", Port: 80})

	addDomain(models.Domain{Subdomain: "edge", ServerID: "srv-b1", Port: 8443, ProxyConfig: models.ProxyConfig{UpstreamScheme: "https", MaxBodySize: "50MB"}})
	addCert("edge.example.com", false, models.CertSourceACME, acmeExpiry)

	if backend != "" {
		tombstones := []struct {
			agent string
			del   helperprotocol.ManagedDeletion
		}{
			// Kept: nothing renders this host any more.
			{goldenPrimary, helperprotocol.ManagedDeletion{ResourceID: "dom-99", Host: "old.example.com", Backend: backend}},
			// Dropped: the resource is rendered again.
			{goldenPrimary, helperprotocol.ManagedDeletion{ResourceID: artifactIDForDomain(app.ID), Host: "app-renamed.example.com", Backend: backend}},
			// Dropped: a second tombstone for an already listed host.
			{goldenPrimary, helperprotocol.ManagedDeletion{ResourceID: "dom-98", Host: "old.example.com", Backend: backend}},
			// Dropped: the host is rendered by another resource.
			{goldenPrimary, helperprotocol.ManagedDeletion{ResourceID: "dom-97", Host: "paths.example.com", Backend: backend}},
			// Kept: vhost files are case-sensitive.
			{goldenPrimary, helperprotocol.ManagedDeletion{ResourceID: "dom-96", Host: "Paths.example.com", Backend: backend}},
			{goldenBackup, helperprotocol.ManagedDeletion{ResourceID: "dom-95", Host: "moved.example.com", Backend: backend}},
		}
		for i, ts := range tombstones {
			must(d.UpsertManagedRouteTombstone(ts.agent, ts.del, goldenSeedTime.Add(time.Duration(i)*time.Second)))
		}
	}
	return fx
}

func mustAgent(t *testing.T, d *db.DB, id string) *models.Agent {
	t.Helper()
	agent, err := d.GetAgent(id)
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

type goldenPublish struct {
	kind   string
	set    proxymodel.IntentSet
	signed *helperprotocol.Signed[helperprotocol.ApplyIntent]
}

// goldenHub records the last push per agent, for both the plain stream push
// and the managed (signed) push nginx/apache agents with a helper get.
type goldenHub struct {
	mu        sync.Mutex
	connected map[string]bool
	pushes    map[string]goldenPublish
}

func newGoldenHub(agents ...string) *goldenHub {
	h := &goldenHub{connected: map[string]bool{}, pushes: map[string]goldenPublish{}}
	for _, id := range agents {
		h.connected[id] = true
	}
	return h
}

func (h *goldenHub) Connected(agentID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.connected[agentID]
}

func (h *goldenHub) PublishIntents(agentID string, intents []proxymodel.RouteIntent) bool {
	return h.PublishIntentSet(agentID, proxymodel.IntentSet{Intents: intents})
}

func (h *goldenHub) PublishIntentSet(agentID string, set proxymodel.IntentSet) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pushes[agentID] = goldenPublish{kind: "intent_set", set: set}
	return h.connected[agentID]
}

func (h *goldenHub) PublishManagedIntentSet(agentID string, env helperprotocol.ManagedIntentSetEnvelope) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	signed := env.Intent
	h.pushes[agentID] = goldenPublish{kind: "managed_intent_set", set: env.IntentSet, signed: &signed}
	return h.connected[agentID]
}

func (h *goldenHub) last(agentID string) (goldenPublish, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.pushes[agentID]
	return p, ok
}

// firstDiff shows the first differing line with a little context, so a
// failing run points at the change instead of dumping two large files.
func firstDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return fmt.Sprintf("first difference at line %d:\n--- want\n%s\n+++ got\n%s", i+1, w, g)
		}
	}
	return "no line differs (trailing bytes?)"
}
