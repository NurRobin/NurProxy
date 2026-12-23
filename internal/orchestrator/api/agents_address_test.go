package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestAgentAddress: only a unicast address of the right family without a
// zone suffix is taken from an agent, in canonical form. Private ranges stay
// allowed for intranet edges; loopback only while DNS is simulated.
func TestAgentAddress(t *testing.T) {
	tests := []struct {
		raw      string
		v6, loop bool
		want     string
		ok       bool
	}{
		{"", false, false, "", true},
		{"203.0.113.5", false, false, "203.0.113.5", true},
		{" 203.0.113.5 ", false, false, "203.0.113.5", true},
		{"10.0.0.5", false, false, "10.0.0.5", true},
		{"192.168.1.20", false, false, "192.168.1.20", true},
		{"100.64.0.9", false, false, "100.64.0.9", true},
		{"127.0.0.1", false, false, "", false},
		{"127.0.0.1", false, true, "127.0.0.1", true},
		{"0.0.0.0", false, false, "", false},
		{"0.0.0.0", false, true, "", false},
		{"255.255.255.255", false, false, "", false},
		{"224.0.0.1", false, false, "", false},
		{"169.254.10.1", false, false, "", false},
		{"2001:db8::1", false, false, "", false},
		{"::ffff:203.0.113.5", false, false, "", false},
		{"not-an-ip", false, false, "", false},
		{"203.0.113.5/24", false, false, "", false},
		{"2001:DB8::0001", true, false, "2001:db8::1", true},
		{"fd00::5", true, false, "fd00::5", true},
		{"203.0.113.5", true, false, "", false},
		{"::ffff:203.0.113.5", true, false, "", false},
		{"::1", true, false, "", false},
		{"::1", true, true, "::1", true},
		{"::", true, false, "", false},
		{"ff02::1", true, false, "", false},
		{"fe80::1", true, false, "", false},
		{"fe80::1%eth0", true, false, "", false},
		{"2001:db8::1%eth0", true, false, "", false},
	}
	for _, tc := range tests {
		got, ok := agentAddress(tc.raw, tc.v6, tc.loop)
		if got != tc.want || ok != tc.ok {
			t.Errorf("agentAddress(%q, v6=%t, loopback=%t) = %q, %t; want %q, %t", tc.raw, tc.v6, tc.loop, got, ok, tc.want, tc.ok)
		}
	}
}

// TestHeartbeatIgnoresInvalidAddress: an address that is not a unicast
// address of its family is never stored; the known one stays and no DNS
// pass runs.
func TestHeartbeatIgnoresInvalidAddress(t *testing.T) {
	srv, database := testServer(t)
	fake := &agentDNSFake{fakeTakeover: &fakeTakeover{}, agents: make(chan string, 8)}
	srv.SetDNSTakeover(fake)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10", "public_ip6": "2001:db8::1"})
	<-fake.agents

	for _, bad := range []map[string]any{
		{"public_ip": "127.0.0.1", "public_ip6": "::1"},
		{"public_ip": "0.0.0.0", "public_ip6": "fe80::1%eth0"},
		{"public_ip": "2001:db8::2", "public_ip6": "203.0.113.11"},
		{"public_ip": "224.0.0.5", "public_ip6": "ff02::1"},
	} {
		beatFrom(t, h, "10.0.0.9:1", bad)
		a, err := database.GetAgent("agent-1")
		if err != nil {
			t.Fatal(err)
		}
		if a.PublicIP != "203.0.113.10" || a.PublicIP6 != "2001:db8::1" {
			t.Fatalf("after %v: addresses = %q / %q, want the known ones", bad, a.PublicIP, a.PublicIP6)
		}
	}
	select {
	case id := <-fake.agents:
		t.Fatalf("DNS pass for %s after refused addresses", id)
	default:
	}
}

// TestRegisterDropsInvalidAddress: register stores a private address but
// drops one that DNS must never carry.
func TestRegisterDropsInvalidAddress(t *testing.T) {
	registerLimiter.Reset("192.0.2.1")
	srv, database := testServer(t)
	h := srv.Handler()
	w := doRequest(t, h, "POST", "/api/v1/agents/register", map[string]any{
		"id": "agent-bad", "fqdn": "edge9.example.com", "token": "secret-token",
		"public_ip": "10.0.0.7", "public_ip6": "fe80::7",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("register = %d: %s", w.Code, w.Body.String())
	}
	a, err := database.GetAgent("agent-bad")
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicIP != "10.0.0.7" || a.PublicIP6 != "" {
		t.Fatalf("addresses = %q / %q, want 10.0.0.7 and none", a.PublicIP, a.PublicIP6)
	}
}

// TestAgentFQDNRefusedAtApexAddressDomain: an agent cannot take the apex of
// a zone whose apex domain gets A/AAAA records as its FQDN, at register,
// adopt or update; and an apex domain is refused where an agent already
// uses the apex as its name.
func TestAgentFQDNRefusedAtApexAddressDomain(t *testing.T) {
	registerLimiter.Reset("192.0.2.1")
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	apexFixture(t, database)
	w := doRequest(t, h, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": "zone-fake", "server_id": "srv-1", "port": 8080,
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("apex domain = %d: %s", w.Code, w.Body.String())
	}

	w = doRequest(t, h, http.MethodPost, "/api/v1/agents/register", map[string]any{
		"id": "agent-new", "fqdn": "fake.test", "token": "secret-token",
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "apex") {
		t.Fatalf("register = %d, want 409: %s", w.Code, w.Body.String())
	}

	w = doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1", map[string]any{"fqdn": "FAKE.test"}, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("update = %d, want 409: %s", w.Code, w.Body.String())
	}

	// Registered with that name before the domain existed.
	if err := database.CreateAgent(&models.Agent{ID: "agent-p", Name: "fake.test", FQDN: "fake.test", Status: models.AgentStatusPending}); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-p/adopt", map[string]any{"name": "p"}, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("adopt = %d, want 409: %s", w.Code, w.Body.String())
	}
	if a, err := database.GetAgent("agent-p"); err != nil || a.Status != models.AgentStatusPending {
		t.Fatalf("agent-p = %+v, %v; want it still pending", a, err)
	}
}

// TestDomainApexRefusedOnAgentName: an apex domain that would get A/AAAA
// records is refused while an agent uses the apex as its FQDN.
func TestDomainApexRefusedOnAgentName(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	apexFixture(t, database)
	if err := database.CreateAgent(&models.Agent{ID: "agent-z", Name: "zoned", FQDN: "fake.test", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, h, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": "zone-fake", "server_id": "srv-1", "port": 8080,
	}, cookie)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "agent zoned already uses fake.test") {
		t.Fatalf("apex domain = %d, want 400 naming the agent: %s", w.Code, w.Body.String())
	}
	// A subdomain in that zone gets a CNAME and is not affected.
	w = doRequest(t, h, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "www", "zone_id": "zone-fake", "server_id": "srv-1", "port": 8080,
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("subdomain = %d: %s", w.Code, w.Body.String())
	}
}
