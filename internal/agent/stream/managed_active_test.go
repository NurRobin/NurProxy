package stream

import (
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
)

func TestManagedApplyActiveOnlyOnceAHelperIsWired(t *testing.T) {
	c := New("http://orchestrator.invalid", "agent", "token", nil, health.New())
	if c.ManagedApplyActive() {
		t.Fatal("ManagedApplyActive = true before any helper was wired")
	}
	c.WithManagedApply(&sequencedApplier{})
	if !c.ManagedApplyActive() {
		t.Fatal("ManagedApplyActive = false after WithManagedApply")
	}
}
