package db

import (
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestAgentReachability(t *testing.T) {
	d := testDB(t)
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	first := []models.AgentReachability{
		{Family: "v4", Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseRefused, Detail: "connection refused", CheckedAt: at},
		{Family: "v6", Port: 443, State: models.ReachReachable, Cause: models.ReachCauseOK, CheckedAt: at},
	}
	if err := d.ReplaceAgentReachability("a1", models.ReachVantageOrchestrator, first); err != nil {
		t.Fatal(err)
	}
	// Another vantage point keeps its own rows.
	if err := d.ReplaceAgentReachability("a1", "agent:b", first[:1]); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListAgentReachability("a1")
	if err != nil || len(got) != 3 {
		t.Fatalf("list = %+v, %v; want 3 rows", got, err)
	}
	if got[1].Vantage != models.ReachVantageOrchestrator || got[1].Family != "v4" || got[1].State != models.ReachUnreachable ||
		got[1].Detail != "connection refused" || !got[1].CheckedAt.Equal(at) {
		t.Fatalf("row = %+v", got[1])
	}

	// A new check replaces the rows of its vantage: v6 is gone.
	later := at.Add(time.Hour)
	if err := d.ReplaceAgentReachability("a1", models.ReachVantageOrchestrator, []models.AgentReachability{
		{Family: "v4", Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, CheckedAt: later},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ = d.ListAgentReachability("a1")
	if len(got) != 2 {
		t.Fatalf("after replace = %+v", got)
	}
	last, err := d.LastReachabilityChecks(models.ReachVantageOrchestrator)
	if err != nil || !last["a1"].Equal(later) {
		t.Fatalf("last checks = %v, %v", last, err)
	}

	// The check constraint refuses other ports.
	if err := d.ReplaceAgentReachability("a1", models.ReachVantageOrchestrator, []models.AgentReachability{
		{Family: "v4", Port: 8080, State: models.ReachReachable, CheckedAt: later},
	}); err == nil {
		t.Fatal("port 8080 was stored")
	}

	// A check of a deleted agent stores nothing; its rows go with it.
	if err := d.DeleteAgent("a1"); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceAgentReachability("a1", models.ReachVantageOrchestrator, first); err != nil {
		t.Fatalf("store after delete: %v", err)
	}
	if got, _ := d.ListAgentReachability("a1"); len(got) != 0 {
		t.Fatalf("rows of a deleted agent: %+v", got)
	}
}
