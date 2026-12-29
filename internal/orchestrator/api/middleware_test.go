package api

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoggingMiddleware(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		path    string
		status  int
		delay   time.Duration
		logAll  bool
		wantLog bool
	}{
		{name: "heartbeat ok", method: "POST", path: "/api/v1/agents/a1/heartbeat", status: 200},
		{name: "plan poll ok", method: "GET", path: "/api/v1/agents/a1/recovery/plans", status: 200},
		{name: "recovery report ok", method: "POST", path: "/api/v1/agents/a1/recovery/report", status: 204},
		{name: "route ack ok", method: "POST", path: "/api/v1/agents/a1/routes/ack", status: 200},
		{name: "adoption status ok", method: "GET", path: "/api/v1/agents/a1/status", status: 200},
		{name: "managed apply plan ok", method: "POST", path: "/api/v1/agents/a1/recovery/applies/op-1/plan", status: 201},
		{name: "managed apply receipt ok", method: "POST", path: "/api/v1/agents/a1/recovery/applies/op-1/receipt", status: 204},
		{name: "managed apply plan failed", method: "POST", path: "/api/v1/agents/a1/recovery/applies/op-1/plan", status: 409, wantLog: true},
		{name: "managed apply read", method: "GET", path: "/api/v1/agents/a1/recovery/applies/op-1", status: 200, wantLog: true},
		{name: "managed apply without operation", method: "POST", path: "/api/v1/agents/a1/recovery/applies//plan", status: 404, wantLog: true},
		{name: "managed apply nested step", method: "POST", path: "/api/v1/agents/a1/recovery/applies/op-1/plan/x", status: 200, wantLog: true},
		{name: "hard plan receipt", method: "POST", path: "/api/v1/agents/a1/recovery/plans/p1/receipt", status: 204, wantLog: true},
		{name: "stream ok and short", method: "GET", path: "/api/v1/agents/a1/stream", status: 200},
		{name: "heartbeat failed", method: "POST", path: "/api/v1/agents/a1/heartbeat", status: 401, wantLog: true},
		{name: "heartbeat slow", method: "POST", path: "/api/v1/agents/a1/heartbeat", status: 200, delay: slowRequest + 50*time.Millisecond, wantLog: true},
		{name: "heartbeat with log all", method: "POST", path: "/api/v1/agents/a1/heartbeat", status: 200, logAll: true, wantLog: true},
		{name: "dashboard request", method: "GET", path: "/api/v1/agents", status: 200, wantLog: true},
		{name: "admin plan list", method: "GET", path: "/api/v1/agents/a1/recovery/hard-plans", status: 200, wantLog: true},
		{name: "plan submit", method: "POST", path: "/api/v1/agents/a1/recovery/plans", status: 200, wantLog: true},
		{name: "register", method: "POST", path: "/api/v1/agents/register", status: 201, wantLog: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.delay > 0 && testing.Short() {
				t.Skip("slow request case")
			}
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)
			h := loggingMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				time.Sleep(tc.delay)
				w.WriteHeader(tc.status)
			}), tc.logAll)
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.path, nil))
			if got := strings.Contains(buf.String(), tc.path); got != tc.wantLog {
				t.Errorf("logged = %v, want %v (log %q)", got, tc.wantLog, buf.String())
			}
		})
	}
}
