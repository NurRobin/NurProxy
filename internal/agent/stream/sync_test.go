package stream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func nginxIntent(host string) proxymodel.RouteIntent {
	return proxymodel.RouteIntent{
		ArtifactID: "dom-1", Backend: "nginx",
		Route: proxymodel.Route{Host: host, Upstream: proxymodel.Upstream{Addr: "10.0.0.1", Port: 80}},
	}
}

// ackSink is an orchestrator that records apply-ACKs.
func ackSink(t *testing.T) (*httptest.Server, chan proxymodel.ApplyAck) {
	t.Helper()
	acks := make(chan proxymodel.ApplyAck, 8)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ack proxymodel.ApplyAck
		_ = json.NewDecoder(r.Body).Decode(&ack)
		acks <- ack
	}))
	t.Cleanup(ts.Close)
	return ts, acks
}

func TestRevisionReachesAckAndHeartbeat(t *testing.T) {
	cases := []struct {
		name        string
		revisions   bool
		id          string
		applyErr    error
		wantAck     string
		wantApplied string
	}{
		{"clean apply", true, "rev-1", nil, "rev-1", "rev-1"},
		{"failed apply keeps no revision", true, "rev-1", errors.New("nginx -t failed"), "rev-1", ""},
		{"orchestrator without revisions", true, "", nil, "", ""},
		{"feature off ignores the id", false, "rev-1", nil, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, acks := ackSink(t)
			be := &fileBackend{path: filepath.Join(t.TempDir(), "app.conf"), content: "server {}", applyErr: tc.applyErr}
			c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(tc.revisions)
			data, _ := json.Marshal(proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")}})
			c.handleEventID(context.Background(), "routes", string(data), tc.id)
			ack := <-acks
			if ack.Revision != tc.wantAck {
				t.Errorf("ack revision = %q, want %q", ack.Revision, tc.wantAck)
			}
			if got := c.SyncState(); got.AppliedRevision != tc.wantApplied || got.Resync {
				t.Errorf("SyncState = %+v, want applied %q", got, tc.wantApplied)
			}
		})
	}
}

// An apply whose agent-level step failed while every artifact report is
// clean says so in the ACK, so the orchestrator backs off instead of taking
// it for a clean apply; with a report error the ACK needs no extra field.
func TestAckCarriesStepFailure(t *testing.T) {
	cases := []struct {
		name      string
		pruneErr  error
		applyErr  error
		wantError string
	}{
		{"clean", nil, nil, ""},
		{"prune failed, reports clean", errors.New("permission denied"), nil, "proxy apply step failed: prune"},
		{"report error", nil, errors.New("nginx -t failed"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, acks := ackSink(t)
			be := &fileBackend{path: filepath.Join(t.TempDir(), "app.conf"), content: "server {}", pruneErr: tc.pruneErr, applyErr: tc.applyErr}
			c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true)
			data, _ := json.Marshal(proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")}})
			c.handleEventID(context.Background(), "routes", string(data), "rev-1")
			ack := <-acks
			if ack.ApplyError != tc.wantError {
				t.Fatalf("ApplyError = %q, want %q", ack.ApplyError, tc.wantError)
			}
			wantApplied := "rev-1"
			if tc.pruneErr != nil || tc.applyErr != nil {
				wantApplied = ""
			}
			if got := c.SyncState().AppliedRevision; got != wantApplied {
				t.Fatalf("applied revision = %q, want %q", got, wantApplied)
			}
		})
	}
}

// The parser takes the "id:" line of an event and does not carry it over to
// the next event.
func TestStreamReadsEventID(t *testing.T) {
	data, _ := json.Marshal(proxymodel.IntentSet{})
	acks := make(chan proxymodel.ApplyAck, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agents/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "id: rev-9\nevent: routes\ndata: %s\n\n", data)
		fmt.Fprintf(w, "event: routes\ndata: %s\n\n", data)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /api/v1/agents/{id}/routes/ack", func(w http.ResponseWriter, r *http.Request) {
		var ack proxymodel.ApplyAck
		_ = json.NewDecoder(r.Body).Decode(&ack)
		acks <- ack
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	be := &fileBackend{path: filepath.Join(t.TempDir(), "app.conf")}
	c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	for i, want := range []string{"rev-9", ""} {
		select {
		case ack := <-acks:
			if ack.Revision != want {
				t.Fatalf("ack %d revision = %q, want %q", i, ack.Revision, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no ack %d", i)
		}
	}
}

// SyncState asks for a resync when a certificate or config file the last
// clean apply put in place is gone, and a clean apply ends the request.
func TestSyncStateFindsMissingFiles(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, vhost, certDir string)
		want   string
	}{
		{"nothing changed", func(*testing.T, string, string) {}, ""},
		{"certificate deleted", func(t *testing.T, _, certDir string) {
			if err := os.Remove(filepath.Join(certDir, "app.example.com.crt")); err != nil {
				t.Fatal(err)
			}
		}, "certificate files missing or replaced: app.example.com"},
		{"certificate replaced", func(t *testing.T, _, certDir string) {
			if err := os.WriteFile(filepath.Join(certDir, "app.example.com.crt"), []byte("other cert"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "certificate files missing or replaced: app.example.com"},
		{"vhost deleted", func(t *testing.T, vhost, _ string) {
			if err := os.Remove(vhost); err != nil {
				t.Fatal(err)
			}
		}, "managed config files missing: "},
		{"vhost edited is drift, not resync", func(t *testing.T, vhost, _ string) {
			if err := os.WriteFile(vhost, []byte("server { edited }"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, acks := ackSink(t)
			dir := t.TempDir()
			vhost := filepath.Join(dir, "app.conf")
			certDir := filepath.Join(dir, "certs")
			store := certstore.New(certDir, nil)
			be := &fileBackend{path: vhost, content: "server {}"}
			c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(true).WithCertStore(store)
			set := proxymodel.IntentSet{
				Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")},
				Certs:   []proxymodel.CertBundle{{Host: "app.example.com", CertPEM: "cert", KeyPEM: "key"}},
			}
			// The backend's own store writes the files; the stream stamps them.
			if _, err := certstore.New(certDir, nil).Install(certstore.Bundle{Host: "app.example.com", CertPEM: []byte("cert"), KeyPEM: []byte("key")}); err != nil {
				t.Fatal(err)
			}
			c.applyIntentsRev(context.Background(), set, "rev-1")
			<-acks

			tc.damage(t, vhost, certDir)
			st := c.SyncState()
			if st.AppliedRevision != "rev-1" {
				t.Fatalf("applied revision = %q", st.AppliedRevision)
			}
			if tc.want == "" {
				if st.Resync {
					t.Fatalf("unexpected resync: %s", st.ResyncReason)
				}
				return
			}
			if !st.Resync || !strings.HasPrefix(st.ResyncReason, tc.want) {
				t.Fatalf("SyncState = %+v, want resync %q", st, tc.want)
			}
			c.applyStateMu.Lock()
			clean := c.lastApplyClean
			c.applyStateMu.Unlock()
			if clean {
				t.Fatal("resync left the suppression gate armed")
			}
			// The resync push applies cleanly and ends the request.
			if _, err := store.Install(certstore.Bundle{Host: "app.example.com", CertPEM: []byte("cert"), KeyPEM: []byte("key")}); err != nil {
				t.Fatal(err)
			}
			c.applyIntentsRev(context.Background(), set, "rev-1")
			<-acks
			if st := c.SyncState(); st.Resync {
				t.Fatalf("resync still set after a clean apply: %s", st.ResyncReason)
			}
		})
	}
}

// An edited managed file is re-read; an unchanged one is served from the
// cache, and a drifted one disarms the suppression gate.
func TestManagedChecksumsReadsOnlyChangedFiles(t *testing.T) {
	ts, acks := ackSink(t)
	vhost := filepath.Join(t.TempDir(), "app.conf")
	be := &fileBackend{path: vhost, content: "server {}"}
	c := New(ts.URL, "agent-1", "tok", be, health.New())
	c.applyIntents(context.Background(), proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{nginxIntent("app.example.com")}})
	<-acks

	first := c.ManagedChecksums()
	if len(first) != 1 || first[0].Checksum != checksum("server {}") || first[0].Content != "" {
		t.Fatalf("checksums = %+v", first)
	}
	c.fileSumsMu.Lock()
	cached := c.fileSums[vhost]
	c.fileSumsMu.Unlock()
	if cached.info == nil {
		t.Fatal("read not cached")
	}
	if again := c.ManagedChecksums(); again[0] != first[0] {
		t.Fatalf("unchanged file reported %+v", again)
	}
	c.fileSumsMu.Lock()
	if !c.fileSums[vhost].readAt.Equal(cached.readAt) {
		t.Error("unchanged file was read again")
	}
	c.fileSumsMu.Unlock()

	if err := os.WriteFile(vhost, []byte("server { edited }"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := c.ManagedChecksums()
	if got[0].Checksum != checksum("server { edited }") || got[0].Content != "server { edited }" {
		t.Fatalf("edited file reported %+v", got)
	}
	c.applyStateMu.Lock()
	clean := c.lastApplyClean
	c.applyStateMu.Unlock()
	if clean {
		t.Fatal("drift left the suppression gate armed")
	}
}

// A stream is opened with Last-Event-ID only when the agent applied a
// revision cleanly, wants no resync and has revisions on.
func TestConnectSendsResumeRevision(t *testing.T) {
	tests := []struct {
		name      string
		revisions bool
		setup     func(c *Client)
		want      string
	}{
		{"clean apply", true, func(c *Client) { c.setApplied("rev-1", nil, true) }, "rev-1"},
		{"nothing applied", true, func(c *Client) {}, ""},
		{"failed apply", true, func(c *Client) {
			c.setApplied("rev-1", nil, true)
			c.setApplied("rev-2", nil, false)
		}, ""},
		{"resync pending", true, func(c *Client) {
			c.setApplied("rev-1", nil, true)
			c.resync, c.resyncReason = true, "test"
		}, ""},
		{"revisions off", false, func(c *Client) { c.setApplied("rev-1", nil, true) }, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan []string, 1)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got <- r.Header.Values(models.LastEventIDHeader)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer ts.Close()
			be := &fileBackend{path: filepath.Join(t.TempDir(), "app.conf")}
			c := New(ts.URL, "agent-1", "tok", be, health.New()).WithRevisions(tc.revisions)
			tc.setup(c)
			if _, err := c.connect(context.Background()); err == nil {
				t.Fatal("connect against a 503 returned no error")
			}
			var want []string
			if tc.want != "" {
				want = []string{tc.want}
			}
			if h := <-got; !slices.Equal(h, want) {
				t.Fatalf("%s = %q, want %q", models.LastEventIDHeader, h, want)
			}
		})
	}
}
