package db

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func countedDB(t *testing.T) (*DB, *QueryCounter) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, c, err := OpenCounted(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, c
}

// The snapshot holds every row of the agent, in a fixed number of queries,
// also past one IN list (inChunkSize). Two of them read the global error
// page setting and the domains' own error pages.
func TestLoadAgentPushSnapshot(t *testing.T) {
	cases := []struct {
		name    string
		domains int
		queries int64
	}{
		{"few domains", 3, 8},
		{"one IN list", inChunkSize - 1, 8},
		{"two IN lists", inChunkSize + 20, 11},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, counter := countedDB(t)
			p := createTestProvider(t, d)
			z := createTestZone(t, d, p.ID)
			a := createTestAgent(t, d)
			srv := createTestServer(t, d, a.ID)
			if err := d.CreateAgent(&models.Agent{ID: "agent-2", Name: "Two", FQDN: "agent2.example.com", Status: models.AgentStatusAdopted}); err != nil {
				t.Fatal(err)
			}
			other := &models.Server{ID: "srv-other", AgentID: "agent-2", Name: "Other", Address: "10.9.9.9"}
			if err := d.CreateServer(other); err != nil {
				t.Fatal(err)
			}
			var first models.Domain
			for i := range tc.domains {
				dom := &models.Domain{Subdomain: fmt.Sprintf("d%d", i), ZoneID: z.ID, ServerID: srv.ID, Port: 80, Status: models.DomainStatusActive}
				if i == 0 {
					// A path route to another agent's server: the snapshot must
					// hold that server so the build can name it in the error.
					dom.ProxyConfig.Routes = []models.PathRoute{{Match: "prefix", Path: "/api", ServerID: other.ID, Port: 9000}}
				}
				if err := d.CreateDomain(dom); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = *dom
				}
				host := dom.FQDN(z.Name)
				if err := d.UpsertCertificate(&models.Certificate{ID: "c" + host, Host: host, Names: []string{host}, CertPEM: "CERT-" + host, KeyPEM: "KEY-" + host}); err != nil {
					t.Fatal(err)
				}
				if err := d.CreateConfigArtifact(&models.ConfigArtifact{ID: domainArtifactID(dom.ID), AgentID: a.ID, Backend: "caddy",
					Target: models.Target{Kind: "caddy-route", Path: "r" + host}, Content: "{}"}, "t", "seed"); err != nil {
					t.Fatal(err)
				}
			}

			counter.Reset()
			snap, err := d.LoadAgentPushSnapshot(a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := counter.Queries(); got != tc.queries {
				t.Errorf("snapshot sent %d queries, want %d", got, tc.queries)
			}
			if len(snap.Domains) != tc.domains || len(snap.Artifacts) != tc.domains || len(snap.Certs) != tc.domains {
				t.Fatalf("snapshot holds %d domains, %d artifacts, %d certs; want %d each",
					len(snap.Domains), len(snap.Artifacts), len(snap.Certs), tc.domains)
			}
			for host, c := range snap.Certs {
				if c.CertPEM != "" || c.KeyPEM != "" {
					t.Fatalf("certificate head %s carries key material", host)
				}
			}
			if _, ok := snap.Servers[other.ID]; !ok {
				t.Error("path route server of another agent missing")
			}
			if snap.Zones[z.ID] != z.Name {
				t.Errorf("zone name = %q", snap.Zones[z.ID])
			}
			// The pure path route check gives the same answer as the DB one.
			want, wantErr := d.PathRouteAddrs(first)
			got, gotErr := snap.PathRouteAddrs(first)
			if fmt.Sprint(want, wantErr) != fmt.Sprint(got, gotErr) {
				t.Errorf("snapshot PathRouteAddrs = %v, %v; DB = %v, %v", got, gotErr, want, wantErr)
			}

			hosts := make([]string, 0, len(snap.Certs))
			for host := range snap.Certs {
				hosts = append(hosts, host)
			}
			counter.Reset()
			bundles, err := d.LoadCertBundles(hosts)
			if err != nil {
				t.Fatal(err)
			}
			if want := int64((len(hosts) + inChunkSize - 1) / inChunkSize); counter.Queries() != want {
				t.Errorf("LoadCertBundles sent %d queries, want %d", counter.Queries(), want)
			}
			if len(bundles) != tc.domains {
				t.Fatalf("got %d bundles, want %d", len(bundles), tc.domains)
			}
			for host, c := range bundles {
				if c.KeyPEM != "KEY-"+host || c.CertPEM != "CERT-"+host {
					t.Fatalf("bundle %s: key %q cert %q", host, c.KeyPEM, c.CertPEM)
				}
			}
		})
	}
}

// ListAgentsBrief is ListAgents without the detection lists.
func TestListAgentsBrief(t *testing.T) {
	d := testDB(t)
	a := createTestAgent(t, d)
	det := &models.ProxyDetection{
		Installed: true, Kind: "nginx", Version: "1.29", BinaryPath: "/usr/sbin/nginx", ConfigDir: "/etc/nginx",
		LogPaths:            []string{"/var/log/nginx/access.log"},
		DiscoveredUpstreams: []models.DiscoveredUpstream{{Host: "10.0.0.5", Port: 8080}},
	}
	if err := d.UpdateAgentDetection(a.ID, det); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateAgentCapabilities(a.ID, &models.ProxyCapabilities{ReverseProxy: true}); err != nil {
		t.Fatal(err)
	}
	full, err := d.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	brief, err := d.ListAgentsBrief()
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != 1 || len(brief) != 1 {
		t.Fatalf("got %d full and %d brief agents", len(full), len(brief))
	}
	f, b := full[0], brief[0]
	if b.ProxyDetection == nil || b.ProxyDetection.Kind != "nginx" || b.ProxyDetection.Version != "1.29" || !b.ProxyDetection.Installed {
		t.Fatalf("brief detection = %+v", b.ProxyDetection)
	}
	if len(b.ProxyDetection.LogPaths) != 0 || len(b.ProxyDetection.DiscoveredUpstreams) != 0 {
		t.Errorf("brief detection carries lists: %+v", b.ProxyDetection)
	}
	if len(f.ProxyDetection.LogPaths) != 1 || len(f.ProxyDetection.DiscoveredUpstreams) != 1 {
		t.Errorf("full detection lost its lists: %+v", f.ProxyDetection)
	}
	// Everything else is the same.
	f.ProxyDetection, b.ProxyDetection = nil, nil
	if !reflect.DeepEqual(f, b) {
		t.Errorf("brief differs beyond detection:\n full %+v\nbrief %+v", f, b)
	}
}

// One heartbeat is one commit, and a repeated beat leaves the report
// columns alone.
func TestApplyHeartbeat(t *testing.T) {
	d, counter := countedDB(t)
	a := createTestAgent(t, d)
	if err := d.UpdateAgentStatus(a.ID, models.AgentStatusOffline); err != nil {
		t.Fatal(err)
	}
	det := &models.ProxyDetection{Installed: true, Kind: "nginx", LogPaths: []string{"/var/log/x"}}
	caps := &models.ProxyCapabilities{ReverseProxy: true}
	update := HeartbeatUpdate{
		PublicIP: "203.0.113.7", CaddyRunning: true, ProxyMode: "existing",
		Detection: det, Capabilities: caps, Version: "2.0.0",
		SelfUpdate: &models.SelfUpdateStatus{Supported: true},
	}

	for beat := range 2 {
		prev, err := d.GetAgent(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		counter.Reset()
		got, err := d.ApplyHeartbeat(prev, update)
		if err != nil {
			t.Fatal(err)
		}
		if c := counter.Commits(); c != 1 {
			t.Errorf("beat %d: %d commits, want 1", beat, c)
		}
		stored, err := d.GetAgent(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.Status != models.AgentStatusAdopted || stored.PublicIP != "203.0.113.7" || !stored.CaddyRunning ||
			stored.ProxyMode != "existing" || stored.Version != "2.0.0" || stored.ProxyDetection == nil ||
			stored.ProxyDetection.Kind != "nginx" || stored.ProxyCapabilities == nil {
			t.Fatalf("beat %d stored %+v", beat, stored)
		}
		if got.Status != stored.Status || got.Version != stored.Version || got.PublicIP != stored.PublicIP {
			t.Errorf("beat %d: returned agent %+v differs from stored %+v", beat, got, stored)
		}
		if stored.LastSeen == nil || time.Since(*stored.LastSeen) > time.Minute {
			t.Errorf("beat %d: last_seen = %v", beat, stored.LastSeen)
		}
	}

	// An invalid recovery capability stores nothing.
	prev, err := d.GetAgent(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	counter.Reset()
	bad := update
	bad.RecoveryCapability = &recoverymodel.Capability{Stage: 0}
	if _, err := d.ApplyHeartbeat(prev, bad); err == nil {
		t.Fatal("invalid recovery capability accepted")
	}
	if c := counter.Commits(); c != 0 {
		t.Errorf("rejected beat committed %d times", c)
	}
}

func TestArtifactDriftStateNeedsReconcile(t *testing.T) {
	cases := []struct {
		name            string
		state           ArtifactDriftState
		checksum, bytes string
		want            bool
	}{
		{"in agreement", ArtifactDriftState{Checksum: "a", ApplyState: models.ArtifactStateLive}, "a", "", false},
		{"back in agreement", ArtifactDriftState{Checksum: "a", Drifted: true, ApplyState: models.ArtifactStateDrifted}, "a", "", true},
		{"newly diverged", ArtifactDriftState{Checksum: "a", ApplyState: models.ArtifactStateLive}, "b", "", true},
		{"still drifted, same bytes", ArtifactDriftState{Checksum: "a", Drifted: true, DriftContent: "x"}, "b", "x", false},
		{"still drifted, no bytes", ArtifactDriftState{Checksum: "a", Drifted: true, DriftContent: "x"}, "b", "", false},
		{"still drifted, edited again", ArtifactDriftState{Checksum: "a", Drifted: true, DriftContent: "x"}, "c", "y", true},
		{"apply failed owns the state", ArtifactDriftState{Checksum: "a", ApplyState: models.ArtifactStateApplyFailed}, "b", "", false},
		{"applying owns the state", ArtifactDriftState{Checksum: "a", ApplyState: models.ArtifactStateApplying}, "b", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.NeedsReconcile(tc.checksum, tc.bytes); got != tc.want {
				t.Errorf("NeedsReconcile = %v, want %v", got, tc.want)
			}
		})
	}
}

// NeedsReconcile agrees with what ReconcileArtifactChecksum actually changes.
func TestArtifactDriftStateMatchesReconcile(t *testing.T) {
	cases := []struct {
		name            string
		drifted         bool
		driftBytes      string
		checksum, bytes string
	}{
		{"match", false, "", "", ""},
		{"diverge", false, "", "other", "edited"},
		{"recover", true, "edited", "", ""},
		{"same drift", true, "edited", "other", "edited"},
		{"new drift bytes", true, "edited", "other", "edited again"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			createTestAgentRow(t, d, "agent-1")
			art := createTestArtifact(t, d, "art-1", "agent-1")
			checksum := tc.checksum
			if checksum == "" {
				checksum = art.Checksum
			}
			if tc.drifted {
				if _, _, err := d.ReconcileArtifactChecksum(art.ID, "agent-1", "other", tc.driftBytes); err != nil {
					t.Fatal(err)
				}
			}
			states, err := d.ArtifactDriftStates("agent-1")
			if err != nil {
				t.Fatal(err)
			}
			need := states[art.ID].NeedsReconcile(checksum, tc.bytes)
			if _, _, err := d.ReconcileArtifactChecksum(art.ID, "agent-1", checksum, tc.bytes); err != nil {
				t.Fatal(err)
			}
			after, err := d.ArtifactDriftStates("agent-1")
			if err != nil {
				t.Fatal(err)
			}
			if changed := after[art.ID] != states[art.ID]; changed != need {
				t.Errorf("NeedsReconcile = %v, but the reconcile changed the state = %v", need, changed)
			}
		})
	}
}

// A certificate whose key does not decrypt is left out of the bundles, but
// both digest paths still cover it with the same digest: otherwise the
// reconcile cycle and the push compute different revisions for good.
func TestCertDigestsCoverUnreadableKey(t *testing.T) {
	d := testDB(t)
	hosts := []string{"ok.example.com", "broken.example.com", "missing.example.com"}
	for _, h := range hosts[:2] {
		if err := d.UpsertCertificate(&models.Certificate{ID: h, Host: h, Names: []string{h}, CertPEM: "CERT-" + h, KeyPEM: "KEY-" + h}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.sql.Exec(`UPDATE certificates SET key_pem_enc = 'garbage' WHERE host = ?`, "broken.example.com"); err != nil {
		t.Fatal(err)
	}
	cycle, err := d.CertDigests(hosts)
	if err != nil {
		t.Fatal(err)
	}
	bundles, push, err := d.LoadCertBundlesDigests(hosts)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bundles["broken.example.com"]; ok {
		t.Fatal("bundle with an undecryptable key was returned")
	}
	if _, ok := bundles["ok.example.com"]; !ok {
		t.Fatal("readable bundle missing")
	}
	if len(cycle) != 2 || len(push) != 2 {
		t.Fatalf("digests cover %d (cycle) and %d (push) hosts, want 2", len(cycle), len(push))
	}
	for h, dg := range cycle {
		if push[h] != dg {
			t.Fatalf("digest of %s: cycle %q, push %q", h, dg, push[h])
		}
	}
}
