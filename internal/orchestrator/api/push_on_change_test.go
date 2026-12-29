package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// syncPusher records what the API tells a push-on-change pusher.
type syncPusher struct {
	mu        sync.Mutex
	reports   []models.AgentSyncReport
	acks      []proxymodel.ApplyAck
	dirty     []string
	confirmed map[string]time.Time
}

func (p *syncPusher) PushAgentRoutes(string) error    { return nil }
func (p *syncPusher) PushAgentRoutesNow(string) error { return nil }
func (p *syncPusher) NoteRoutesAck(_ string, ack proxymodel.ApplyAck) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.acks = append(p.acks, ack)
}
func (p *syncPusher) NoteAgentSync(_ string, rep models.AgentSyncReport) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reports = append(p.reports, rep)
}
func (p *syncPusher) MarkAgentDirty(agentID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = append(p.dirty, agentID)
}
func (p *syncPusher) RoutesConfirmedAt(agentID string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.confirmed[agentID]
}

// A newer agent's extra heartbeat and ACK fields must not break an older
// orchestrator: readJSON ignores fields it does not know. This pins that, since
// the push-on-change rollout relies on it (new agent, old orchestrator).
func TestReadJSONIgnoresUnknownFields(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"heartbeat with revision fields", `{"public_ip":"1.2.3.4","applied_revision":"abc","resync":true,"resync_reason":"x","future":{"a":1}}`},
		{"ack with revision", `{"reports":[],"revision":"abc","future":[1,2]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var v struct {
				PublicIP string                      `json:"public_ip"`
				Reports  []proxymodel.ArtifactReport `json:"reports"`
			}
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			if err := readJSON(r, &v); err != nil {
				t.Fatalf("readJSON refused unknown fields: %v", err)
			}
		})
	}
}

func TestHeartbeatAndAckReachSyncTracker(t *testing.T) {
	srv, database := testServer(t)
	token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	p := &syncPusher{}
	srv.SetAgentHub(agenthub.New(), p)
	h := srv.Handler()

	w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{
		"features":         []string{models.AgentFeatureDesiredRevision},
		"applied_revision": "rev-1",
		"resync":           true,
		"resync_reason":    strings.Repeat("x", 2000),
	}, token)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	// An older agent sends none of it.
	w = doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{"public_ip": "1.2.3.4"}, token)
	if w.Code != http.StatusOK {
		t.Fatalf("old heartbeat: %d %s", w.Code, w.Body.String())
	}
	w = doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/routes/ack", proxymodel.ApplyAck{Revision: "rev-1"}, token)
	if w.Code != http.StatusOK {
		t.Fatalf("ack: %d %s", w.Code, w.Body.String())
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reports) != 2 {
		t.Fatalf("got %d sync reports, want 2", len(p.reports))
	}
	first, old := p.reports[0], p.reports[1]
	if first.AppliedRevision != "rev-1" || !first.Resync || len([]rune(first.ResyncReason)) != 512 || len(first.Features) != 1 {
		t.Errorf("report = %+v (reason %d runes)", first, len([]rune(first.ResyncReason)))
	}
	if old.AppliedRevision != "" || old.Resync || len(old.Features) != 0 {
		t.Errorf("old agent's report = %+v, want empty", old)
	}
	if len(p.acks) != 1 || p.acks[0].Revision != "rev-1" {
		t.Errorf("acks = %+v", p.acks)
	}
}

// A drift transition asks for a push on the next cycle; a beat that changes
// nothing does not.
func TestDriftTransitionMarksAgentDirty(t *testing.T) {
	srv, database := testServer(t)
	token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	p := &syncPusher{}
	srv.SetAgentHub(agenthub.New(), p)
	h := srv.Handler()
	art := seedArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)

	beat := func(sum string) {
		t.Helper()
		w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{
			"artifact_checksums": []map[string]string{{"artifact_id": "dom-1", "checksum": sum}},
		}, token)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
	}
	steps := []struct {
		sum       string
		wantDirty int
	}{
		{art.Checksum, 0}, // in agreement
		{"deadbeef", 1},   // drifted
		{"deadbeef", 1},   // still drifted: no transition
		{art.Checksum, 2}, // back in agreement
	}
	for i, st := range steps {
		beat(st.sum)
		p.mu.Lock()
		got := len(p.dirty)
		p.mu.Unlock()
		if got != st.wantDirty {
			t.Fatalf("step %d: %d dirty marks, want %d", i, got, st.wantDirty)
		}
	}
}

// An active domain's last_synced moves up to the agent's last confirmation;
// it never moves back and stays empty for a domain never synced.
func TestDomainLastSyncedFromConfirmation(t *testing.T) {
	srv, database := testServer(t)
	_ = makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	written := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		status    models.DomainStatus
		synced    *time.Time
		confirmed time.Time
		want      *time.Time
	}{
		{"confirmed later", models.DomainStatusActive, &written, written.Add(time.Hour), ptrTime(written.Add(time.Hour))},
		{"confirmed earlier", models.DomainStatusActive, &written, written.Add(-time.Hour), &written},
		{"never confirmed", models.DomainStatusActive, &written, time.Time{}, &written},
		{"never synced", models.DomainStatusActive, nil, written, nil},
		{"not active", models.DomainStatusDegraded, &written, written.Add(time.Hour), &written},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &syncPusher{confirmed: map[string]time.Time{"agent-1": tc.confirmed}}
			srv.SetAgentHub(agenthub.New(), p)
			if err := database.CreateServer(&models.Server{ID: "srv-" + tc.name, AgentID: "agent-1", Name: tc.name, Address: "10.0.0.1"}); err != nil {
				t.Fatal(err)
			}
			doms := []models.Domain{{ServerID: "srv-" + tc.name, Status: tc.status, LastSynced: tc.synced}}
			srv.fillConfirmedSync(doms)
			got := doms[0].LastSynced
			if (got == nil) != (tc.want == nil) || (got != nil && !got.Equal(*tc.want)) {
				t.Fatalf("last_synced = %v, want %v", got, tc.want)
			}
		})
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestRouteResyncIntervalSetting(t *testing.T) {
	cases := []struct {
		value string
		ok    bool
	}{
		{"0", true}, {"300", true}, {"1800", true}, {"86400", true},
		{"-1", false}, {"86401", false}, {"30m", false}, {"", false},
	}
	for _, tc := range cases {
		_, err := validateSetting("route_resync_interval", tc.value)
		if (err == nil) != tc.ok {
			t.Errorf("route_resync_interval=%q: err = %v, want ok=%v", tc.value, err, tc.ok)
		}
	}
}

func TestWriteSSEEventID(t *testing.T) {
	cases := []struct {
		name string
		ev   agenthub.Event
		want string
	}{
		{"no id", agenthub.Event{Type: "routes", Data: []byte(`{}`)}, "event: routes\ndata: {}\n\n"},
		{"revision", agenthub.Event{Type: "routes", Data: []byte(`{}`), ID: "abc"}, "id: abc\nevent: routes\ndata: {}\n\n"},
		{"line breaks dropped", agenthub.Event{Type: "routes", Data: []byte(`{}`), ID: "a\nevent: x\r"}, "id: aevent: x\nevent: routes\ndata: {}\n\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeSSEEvent(w, tc.ev)
			if got := w.Body.String(); got != tc.want {
				t.Fatalf("wrote %q, want %q", got, tc.want)
			}
		})
	}
}
