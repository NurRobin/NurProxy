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
	orch := models.ReachVantageOrchestrator
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	// One check, two vantages: a peer checked v4, the orchestrator v6.
	first := []models.AgentReachability{
		{Family: "v4", Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseRefused, Vantage: "peer-b", Detail: "connection refused", CheckedAt: at},
		{Family: "v6", Port: 443, State: models.ReachReachable, Cause: models.ReachCauseOK, Vantage: orch, CheckedAt: at},
	}
	if err := d.ReplaceAgentReachability("a1", first); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListAgentReachability("a1")
	if err != nil || len(got) != 2 {
		t.Fatalf("list = %+v, %v; want 2 rows", got, err)
	}
	if got[1].Vantage != "peer-b" || got[1].Family != "v4" || got[1].State != models.ReachUnreachable ||
		got[1].Detail != "connection refused" || !got[1].CheckedAt.Equal(at) {
		t.Fatalf("row = %+v", got[1])
	}

	// A new check replaces every row of the agent: the peer's v4 row and
	// the v6 row are gone.
	later := at.Add(time.Hour)
	if err := d.ReplaceAgentReachability("a1", []models.AgentReachability{
		{Family: "v4", Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, Vantage: orch, CheckedAt: later},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ = d.ListAgentReachability("a1")
	if len(got) != 1 || got[0].Vantage != orch {
		t.Fatalf("after replace = %+v", got)
	}
	last, err := d.LastReachabilityChecks()
	if err != nil || !last["a1"].Equal(later) {
		t.Fatalf("last checks = %v, %v", last, err)
	}

	// The check constraint refuses other ports.
	if err := d.ReplaceAgentReachability("a1", []models.AgentReachability{
		{Family: "v4", Port: 8080, State: models.ReachReachable, Vantage: orch, CheckedAt: later},
	}); err == nil {
		t.Fatal("port 8080 was stored")
	}

	// An external check replaces only its own rows, and a regular check
	// leaves them; they do not count as a regular check.
	ext := models.ReachVantageExternalPrefix + "check-host"
	extAt := later.Add(time.Hour)
	extRow := models.AgentReachability{Family: "v4", Port: 443, State: models.ReachReachable, Cause: models.ReachCauseTCPOpen, Vantage: ext, CheckedAt: extAt}
	if err := d.ReplaceExternalReachability("a1", ext, []models.AgentReachability{extRow}); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceExternalReachability("a1", ext, []models.AgentReachability{{Family: "v4", Port: 80, State: models.ReachReachable, Vantage: orch, CheckedAt: extAt}}); err == nil {
		t.Fatal("an orchestrator row was stored as external")
	}
	if err := d.ReplaceExternalReachability("a1", orch, nil); err == nil {
		t.Fatal("the orchestrator's rows were replaced as external")
	}
	got, _ = d.ListAgentReachability("a1")
	if len(got) != 2 {
		t.Fatalf("after external check = %+v", got)
	}
	if last, _ := d.LastReachabilityChecks(); !last["a1"].Equal(later) {
		t.Fatalf("external row counted as a regular check: %v", last)
	}
	if err := d.ReplaceAgentReachability("a1", []models.AgentReachability{
		{Family: "v6", Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, Vantage: orch, CheckedAt: extAt},
	}); err != nil {
		t.Fatal(err)
	}
	got, _ = d.ListAgentReachability("a1")
	if len(got) != 2 || got[0].Vantage != ext || got[1].Family != "v6" {
		t.Fatalf("regular check after external = %+v", got)
	}
	if err := d.DeleteExternalReachability("a1"); err != nil {
		t.Fatal(err)
	}
	if got, _ = d.ListAgentReachability("a1"); len(got) != 1 || got[0].Vantage != orch {
		t.Fatalf("after delete external = %+v", got)
	}

	// A check of a deleted agent stores nothing; its rows go with it.
	if err := d.DeleteAgent("a1"); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceAgentReachability("a1", first); err != nil {
		t.Fatalf("store after delete: %v", err)
	}
	if got, _ := d.ListAgentReachability("a1"); len(got) != 0 {
		t.Fatalf("rows of a deleted agent: %+v", got)
	}
}
