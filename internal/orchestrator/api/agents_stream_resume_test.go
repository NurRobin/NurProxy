package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// resumePusher is a coalescing pusher that takes stream revisions and
// treats one revision as current.
type resumePusher struct {
	current string
	mu      sync.Mutex
	log     []string
}

func (p *resumePusher) record(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, s)
}

func (p *resumePusher) PushAgentRoutes(agentID string) error {
	p.record("push")
	return nil
}

func (p *resumePusher) PushAgentRoutesNow(agentID string) error {
	p.record("now")
	return nil
}

func (p *resumePusher) NoteRoutesAck(string, proxymodel.ApplyAck) {}

func (p *resumePusher) NoteStreamRevision(agentID, rev string) bool {
	p.record("note " + rev)
	return rev == p.current
}

// A stream opened with the current revision gets no connect push; another
// revision, or none (older agent), gets it as before.
func TestAgentStreamResume(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   []string
	}{
		{"current revision", "rev-current", []string{"note rev-current"}},
		{"older revision", "rev-old", []string{"note rev-old", "now"}},
		{"no header", "", []string{"now"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
			pusher := &resumePusher{current: "rev-current"}
			srv.SetAgentHub(agenthub.New(), pusher)
			ts := httptest.NewServer(srv.Handler())

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/agents/agent-1/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			if tc.header != "" {
				req.Header.Set(models.LastEventIDHeader, tc.header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("stream request: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("stream status = %d", resp.StatusCode)
			}
			// The connect step runs before the handler watches the context;
			// Close waits for the handler, so the log is complete after it.
			cancel()
			_ = resp.Body.Close()
			ts.Close()

			pusher.mu.Lock()
			defer pusher.mu.Unlock()
			if !slices.Equal(pusher.log, tc.want) {
				t.Fatalf("pusher calls = %q, want %q", pusher.log, tc.want)
			}
		})
	}
}
