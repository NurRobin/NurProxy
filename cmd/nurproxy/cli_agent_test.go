package main

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestFindAgent(t *testing.T) {
	agents := []models.Agent{
		{ID: "a-1", Name: "edge1", FQDN: "edge1.example.com"},
		{ID: "a-2", Name: "edge2", FQDN: "edge2.example.com"},
		{ID: "a-3", Name: "twin", FQDN: "t1.example.com"},
		{ID: "a-4", Name: "twin", FQDN: "t2.example.com"},
	}
	tests := []struct {
		ref     string
		wantID  string
		wantErr string
	}{
		{"a-2", "a-2", ""},
		{"EDGE1", "a-1", ""},
		{"edge2.example.com", "a-2", ""},
		{"twin", "", "use the agent id"},
		{"missing", "", "no agent"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			a, err := findAgent(agents, tt.ref)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || a.ID != tt.wantID {
				t.Fatalf("got %q, %v; want %q", a.ID, err, tt.wantID)
			}
		})
	}
}

func TestFormatAgentStatus(t *testing.T) {
	out := formatAgentStatus(models.Agent{ID: "a-1", Name: "edge1", Status: "online"})
	for _, want := range []string{"ID:", "a-1", "Status:", "online", "Last seen:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
