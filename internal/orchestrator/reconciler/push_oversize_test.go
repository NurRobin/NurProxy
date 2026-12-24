package reconciler

import (
	"slices"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestOversizedPushIsAuditedOnceAndRetried: a configuration too large to send
// is one activity entry, the agent stays due for a push whatever revision it
// reports, and the next push that goes out ends both.
func TestOversizedPushIsAuditedOnceAndRetried(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)
	upsertCert(t, d, models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"},
		CertPEM: string(make([]byte, proxymodel.MaxStreamLineBytes)), KeyPEM: "K"})
	hub := agenthub.New()
	_, unsubscribe := hub.Subscribe(agent.ID)
	defer unsubscribe()
	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)
	push := func(want bool) {
		t.Helper()
		published, _, err := r.pushAgent(agent)
		if err != nil || published != want {
			t.Fatalf("published = %t, %v; want %t", published, err, want)
		}
		if dirty := r.sync.get(agent.ID).dirty; dirty == want {
			t.Fatalf("dirty = %t after published = %t", dirty, want)
		}
	}
	push(false)
	push(false)
	upsertCert(t, d, models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K"})
	push(true)
	push(true)
	entries, _, err := d.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"agent"}, EntityID: agent.ID, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		if e.Action == "config_push_failed" || e.Action == "config_push_recovered" {
			actions = append(actions, e.Action)
		}
	}
	slices.Sort(actions)
	if !slices.Equal(actions, []string{"config_push_failed", "config_push_recovered"}) {
		t.Fatalf("audit = %v", actions)
	}
}
