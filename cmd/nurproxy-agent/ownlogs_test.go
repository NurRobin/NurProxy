package main

import (
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/logtail"
	"github.com/NurRobin/NurProxy/internal/shared/logging"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestWithOwnLogPaths(t *testing.T) {
	tests := []struct {
		name string
		in   *models.ProxyDetection
		own  []string
		want []string
	}{
		{name: "nil detection stays nil", in: nil, own: []string{"/d/logs/a.log"}, want: nil},
		{name: "appends own paths", in: &models.ProxyDetection{LogPaths: []string{"/var/log/caddy/access.log"}}, own: []string{"/d/logs/a.log", "/d/logs/c.log"}, want: []string{"/var/log/caddy/access.log", "/d/logs/a.log", "/d/logs/c.log"}},
		{name: "no duplicates", in: &models.ProxyDetection{LogPaths: []string{"/d/logs/a.log"}}, own: []string{"/d/logs/a.log"}, want: []string{"/d/logs/a.log"}},
		{name: "nothing own leaves it alone", in: &models.ProxyDetection{}, own: nil, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := withOwnLogPaths(tt.in, tt.own)
			if tt.in == nil {
				if got != nil {
					t.Fatalf("got %+v, want nil", got)
				}
				return
			}
			if !reflect.DeepEqual(got.LogPaths, tt.want) {
				t.Errorf("LogPaths = %v, want %v", got.LogPaths, tt.want)
			}
		})
	}
}

func TestSetupOwnLogs(t *testing.T) {
	t.Cleanup(func() { logging.Setup("agent") })
	tests := []struct {
		name      string
		withProxy bool
		wantN     int
	}{
		{name: "agent log only", withProxy: false, wantN: 1},
		{name: "agent and caddy log", withProxy: true, wantN: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			o := setupOwnLogs(dir, tt.withProxy)
			if got := len(o.paths()); got != tt.wantN {
				t.Fatalf("paths = %v, want %d", o.paths(), tt.wantN)
			}
			if (o.proxyOut != nil) != tt.withProxy {
				t.Errorf("proxyOut set = %t, want %t", o.proxyOut != nil, tt.withProxy)
			}
			log.Printf("hello-from-test")
			b, err := os.ReadFile(filepath.Join(dir, "logs", logtail.AgentLogName))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "hello-from-test") {
				t.Errorf("agent log = %q", b)
			}
		})
	}
}

func TestSetupOwnLogs_noDataDir(t *testing.T) {
	if got := setupOwnLogs("", true).paths(); len(got) != 0 {
		t.Errorf("paths = %v, want none", got)
	}
}
