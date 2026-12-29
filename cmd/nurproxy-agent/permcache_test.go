package main

import (
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/proxy/permcheck"
)

func TestPermissionCache(t *testing.T) {
	ok := permissionResult{res: permcheck.Result{CanWrite: true, CanReload: true}, checked: true}
	denied := permissionResult{res: permcheck.Result{CanWrite: true, CanReload: false, ReloadError: "denied"}, checked: true}
	builtin := permissionResult{res: permcheck.Result{CanWrite: true, CanReload: true}}

	type step struct {
		at         time.Duration
		key        string
		result     permissionResult
		invalidate bool
		wantProbe  bool
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{"passing probe is reused for 5 minutes", []step{
			{at: 0, key: "existing/nginx", result: ok, wantProbe: true},
			{at: 30 * time.Second, key: "existing/nginx", result: ok},
			{at: 4 * time.Minute, key: "existing/nginx", result: ok},
			{at: 5 * time.Minute, key: "existing/nginx", result: ok, wantProbe: true},
		}},
		{"failing probe runs every beat", []step{
			{at: 0, key: "existing/nginx", result: denied, wantProbe: true},
			{at: 30 * time.Second, key: "existing/nginx", result: denied, wantProbe: true},
			{at: time.Minute, key: "existing/nginx", result: ok, wantProbe: true},
			{at: 90 * time.Second, key: "existing/nginx", result: ok},
		}},
		{"backend switch probes again", []step{
			{at: 0, key: "existing/nginx", result: ok, wantProbe: true},
			{at: 30 * time.Second, key: "existing/apache", result: ok, wantProbe: true},
		}},
		{"unchecked result is not cached", []step{
			{at: 0, key: "built-in/caddy", result: builtin, wantProbe: true},
			{at: 30 * time.Second, key: "built-in/caddy", result: builtin, wantProbe: true},
		}},
		{"invalidate probes again", []step{
			{at: 0, key: "existing/nginx", result: ok, wantProbe: true},
			{at: 30 * time.Second, key: "existing/nginx", result: ok, invalidate: true, wantProbe: true},
			{at: time.Minute, key: "existing/nginx", result: ok},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
			var now time.Time
			c := newPermissionCache(permissionOKEvery)
			c.now = func() time.Time { return now }
			for i, s := range tt.steps {
				now = start.Add(s.at)
				if s.invalidate {
					c.invalidate()
				}
				probed := false
				got := c.get(s.key, func() permissionResult { probed = true; return s.result })
				if probed != s.wantProbe {
					t.Fatalf("step %d: probed = %t, want %t", i, probed, s.wantProbe)
				}
				if got.res != s.result.res {
					t.Fatalf("step %d: result = %+v, want %+v", i, got.res, s.result.res)
				}
			}
		})
	}
}
