package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbeOrchestrator(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()

	tests := []struct {
		name     string
		url      string
		wantOK   bool
		wantText string
	}{
		{name: "any HTTP answer counts as reachable", url: up.URL, wantOK: true, wantText: "✓ reached"},
		{name: "refused connection warns and continues", url: downURL, wantOK: false, wantText: "reachable FROM THIS machine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			ok := probeOrchestrator(&out, &http.Client{Timeout: 2 * time.Second}, tt.url)
			if ok != tt.wantOK {
				t.Fatalf("probeOrchestrator() = %v, want %v", ok, tt.wantOK)
			}
			if !strings.Contains(out.String(), tt.wantText) {
				t.Fatalf("output %q does not contain %q", out.String(), tt.wantText)
			}
		})
	}
}

func TestPrintApproveHintNamesTheDashboard(t *testing.T) {
	var out strings.Builder
	printApproveHint(&out)
	if !strings.Contains(out.String(), "approve") || !strings.Contains(out.String(), "dashboard") {
		t.Fatalf("hint %q does not point to approving in the dashboard", out.String())
	}
}
