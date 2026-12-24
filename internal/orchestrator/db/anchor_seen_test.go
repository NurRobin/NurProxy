package db

import "testing"

// The address read at the provider counts only for the name and anchor it was
// read with, and goes with the agent.
func TestAgentAnchorSeen(t *testing.T) {
	const name, written, read = "agent.apex.test", "203.0.113.10", "198.51.100.66"
	d := testDB(t)
	dom := apexDomain(t, d)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := func(want string) {
		t.Helper()
		if got, err := d.AgentAnchorSeen("agent-1", "A"); err != nil || got != want {
			t.Fatalf("seen = %q, %v, want %q", got, err, want)
		}
	}
	anchor := func(id, content string) {
		t.Helper()
		_, err := d.SetAgentAnchorRecord("agent-1", name, "A", id, "zone-1", true, content)
		must(err)
	}
	seen("")
	must(d.SetAgentAnchorSeen("agent-1", name, "A", "", "", read)) // no anchor stored
	seen(read)
	anchor("rec-1", written)
	seen("")
	must(d.SetAgentAnchorSeen("agent-1", name, "A", "rec-0", written, read)) // read with an older anchor
	must(d.SetAgentAnchorSeen("agent-1", "old.apex.test", "A", "rec-1", written, read))
	seen("")
	must(d.SetAgentAnchorSeen("agent-1", name, "A", "rec-1", written, "198.51.100.1"))
	must(d.SetAgentAnchorSeen("agent-1", name, "A", "rec-1", written, read))
	seen(read)
	if got, err := d.AgentAnchorSeen("agent-1", "AAAA"); err != nil || got != "" {
		t.Fatalf("AAAA = %q, %v", got, err)
	}
	must(d.UpdateAgentAnchorRecord("agent-1", name, "rec-1", AnchorRecord{RecordType: "A", RecordID: "rec-1", Owned: true, ZoneID: "zone-1", Content: written}))
	seen("")
	must(d.SetAgentAnchorSeen("agent-1", name, "A", "rec-1", written, read))
	a, err := d.GetAgent("agent-1")
	must(err)
	a.FQDN = "new.apex.test"
	must(d.UpdateAgent(a))
	seen("")
	must(d.SetAgentAnchorSeen("agent-1", a.FQDN, "A", "", "", read))
	seen(read)
	must(d.DeleteDomain(dom.ID))
	must(d.DeleteAgent("agent-1"))
	var n int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM agent_anchor_seen`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left after deleting the agent = %d, %v", n, err)
	}
}
