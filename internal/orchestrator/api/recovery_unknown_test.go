package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func TestUnknownRecoveryActionsAreDroppedNotRejected(t *testing.T) {
	tests := []struct {
		name        string
		actions     []string
		extra       map[string]any // fields this build does not know
		wantStatus  int
		wantStored  []recoverymodel.Action
		wantLogged  []string
		wantStorage bool
	}{
		{name: "known", actions: []string{"remove_managed_temp"}, wantStatus: http.StatusOK,
			wantStored: []recoverymodel.Action{recoverymodel.ActionRemoveManagedTemp}, wantStorage: true},
		{name: "unknown", actions: []string{"future_action"}, wantStatus: http.StatusOK,
			wantStored: []recoverymodel.Action{}, wantLogged: []string{"future_action"}, wantStorage: true},
		{name: "mixed", actions: []string{"future_action", "prune_managed_orphan", "other_action"}, wantStatus: http.StatusOK,
			wantStored: []recoverymodel.Action{recoverymodel.ActionPruneManagedOrphan}, wantLogged: []string{"future_action", "other_action"}, wantStorage: true},
		{name: "unknown field ignored", actions: []string{"remove_managed_temp"}, extra: map[string]any{"future_field": true}, wantStatus: http.StatusOK,
			wantStored: []recoverymodel.Action{recoverymodel.ActionRemoveManagedTemp}, wantStorage: true},
		{name: "duplicate known still rejected", actions: []string{"remove_managed_temp", "remove_managed_temp"}, wantStatus: http.StatusBadRequest},
	}
	endpoints := []struct {
		name string
		path string
		body func(json.RawMessage) any
		ok   int
	}{
		{name: "heartbeat", path: "/api/v1/agents/agent-1/heartbeat", ok: http.StatusOK,
			body: func(c json.RawMessage) any { return map[string]any{"recovery_capability": c} }},
		{name: "report", path: "/api/v1/agents/agent-1/recovery/report", ok: http.StatusNoContent,
			body: func(c json.RawMessage) any {
				return map[string]any{"report": map[string]any{"capability": c, "diagnostics": []any{}, "operations": []any{}}}
			}},
	}
	for _, ep := range endpoints {
		for _, tc := range tests {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				_, database, h, _ := recoveryFixture(t)
				raw := map[string]any{"stage": 1, "actions": tc.actions}
				for k, v := range tc.extra {
					raw[k] = v
				}
				capability, _ := json.Marshal(raw)
				var buf bytes.Buffer
				log.SetOutput(&buf)
				defer log.SetOutput(os.Stderr)

				want := tc.wantStatus
				if want == http.StatusOK {
					want = ep.ok
				}
				w := doRequestWithAuth(t, h, http.MethodPost, ep.path, ep.body(capability), recoveryAgentToken)
				if w.Code != want {
					t.Fatalf("status = %d, want %d: %s", w.Code, want, w.Body.String())
				}
				agent, err := database.GetAgent("agent-1")
				if err != nil {
					t.Fatal(err)
				}
				if !tc.wantStorage {
					if agent.RecoveryCapability != nil {
						t.Fatalf("rejected capability was stored: %#v", agent.RecoveryCapability)
					}
					return
				}
				if agent.RecoveryCapability == nil || fmt.Sprint(agent.RecoveryCapability.Actions) != fmt.Sprint(tc.wantStored) {
					t.Fatalf("stored capability = %#v, want actions %v", agent.RecoveryCapability, tc.wantStored)
				}
				if ep.name == "heartbeat" && agent.LastSeen == nil {
					t.Fatal("heartbeat with unknown actions did not record last_seen")
				}
				for _, name := range tc.wantLogged {
					if strings.Count(buf.String(), fmt.Sprintf("unknown recovery action %q", name)) != 1 {
						t.Errorf("log should name %q once: %q", name, buf.String())
					}
				}
				if len(tc.wantLogged) == 0 && strings.Contains(buf.String(), "unknown recovery action") {
					t.Errorf("unexpected unknown-action log: %q", buf.String())
				}
			})
		}
	}
}

func TestUnknownRecoveryActionLoggedOncePerAgentAndAction(t *testing.T) {
	_, _, h, _ := recoveryFixture(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	beat := func(actions ...string) {
		t.Helper()
		capability, _ := json.Marshal(map[string]any{"stage": 1, "actions": actions})
		w := doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-1/heartbeat",
			map[string]any{"recovery_capability": json.RawMessage(capability)}, recoveryAgentToken)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat = %d: %s", w.Code, w.Body.String())
		}
	}
	for range 3 {
		beat("future_action", "remove_managed_temp")
	}
	beat("future_action", "next_action")
	if n := strings.Count(buf.String(), `unknown recovery action "future_action"`); n != 1 {
		t.Errorf("future_action logged %d times, want 1: %q", n, buf.String())
	}
	if n := strings.Count(buf.String(), `unknown recovery action "next_action"`); n != 1 {
		t.Errorf("next_action logged %d times, want 1: %q", n, buf.String())
	}
}

func TestUnknownActionLogFirstSeen(t *testing.T) {
	var l unknownActionLog
	steps := []struct {
		agent string
		names []string
		want  []string
	}{
		{agent: "a1", names: []string{"x", "y"}, want: []string{"x", "y"}},
		{agent: "a1", names: []string{"x"}, want: nil},
		{agent: "a2", names: []string{"x"}, want: []string{"x"}},
		{agent: "a1", names: []string{"y", "z"}, want: []string{"z"}},
	}
	for i, s := range steps {
		if got := l.firstSeen(s.agent, s.names); fmt.Sprint(got) != fmt.Sprint(s.want) {
			t.Errorf("step %d: firstSeen(%s, %v) = %v, want %v", i, s.agent, s.names, got, s.want)
		}
	}
	var full unknownActionLog
	names := make([]string, maxUnknownActionLogEntries+10)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	if got := full.firstSeen("a1", names); len(got) != maxUnknownActionLogEntries {
		t.Errorf("bounded log took %d names, want %d", len(got), maxUnknownActionLogEntries)
	}
}
