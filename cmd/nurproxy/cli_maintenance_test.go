package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceFlagsBody(t *testing.T) {
	page := filepath.Join(t.TempDir(), "page.html")
	if err := os.WriteFile(page, []byte("<p>back soon</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		args    []string
		want    string // JSON of the body
		wantErr bool
	}{
		{name: "show only", args: nil, want: `{}`},
		{name: "on for two hours", args: []string{"--on", "--for", "2h"}, want: `{"enabled":true,"until":"2026-12-23T12:00:00Z"}`},
		{name: "off", args: []string{"--off"}, want: `{"enabled":false}`},
		{name: "until", args: []string{"--until", "2026-12-24T18:00:00+01:00"}, want: `{"until":"2026-12-24T18:00:00+01:00"}`},
		{name: "no end", args: []string{"--no-end"}, want: `{"until":null}`},
		{name: "allow list", args: []string{"--allow", "192.0.2.1, 10.0.0.0/8"}, want: `{"allow":["192.0.2.1","10.0.0.0/8"]}`},
		{name: "allow none", args: []string{"--allow", "none"}, want: `{"allow":[]}`},
		{name: "own page", args: []string{"--page-file", page}, want: `{"html":"\u003cp\u003eback soon\u003c/p\u003e"}`},
		{name: "standard page", args: []string{"--standard-page"}, want: `{"html":null}`},
		{name: "on and off", args: []string{"--on", "--off"}, wantErr: true},
		{name: "until and for", args: []string{"--until", "2026-12-24T18:00:00Z", "--for", "1h"}, wantErr: true},
		{name: "negative duration", args: []string{"--for", "-1h"}, wantErr: true},
		{name: "page and standard page", args: []string{"--page-file", page, "--standard-page"}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mf maintenanceFlags
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			mf.register(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			body, err := mf.body(fs, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			got, _ := json.Marshal(body)
			if string(got) != tc.want {
				t.Errorf("body = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMaintenanceText(t *testing.T) {
	raw := []byte(`{"enabled":true,"active":true,"until":"2026-12-24T17:00:00Z","allow":["192.0.2.1"],"page":{"set":true},"unsupported_agents":["edge1"]}`)
	got := maintenanceText(raw)
	for _, want := range []string{"maintenance: on", "until:", "allowed:     192.0.2.1", "page:        own", "agents cannot serve maintenance", "edge1"} {
		if !strings.Contains(got, want) {
			t.Errorf("output %q lacks %q", got, want)
		}
	}
	off := maintenanceText([]byte(`{"enabled":false,"active":false,"allow":[],"page":{"set":false},"unsupported_agents":[]}`))
	if !strings.Contains(off, "maintenance: off") || !strings.Contains(off, "allowed:     none") || !strings.Contains(off, "page:        standard") {
		t.Errorf("off output = %q", off)
	}
}
