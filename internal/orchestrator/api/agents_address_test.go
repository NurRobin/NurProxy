package api

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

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
		{"0.1.2.3", false, false, "", false},
		{"0.255.255.255", false, true, "", false},
		{"240.0.0.1", false, false, "", false},
		{"254.1.2.3", false, false, "", false},
		{"1.0.0.1", false, false, "1.0.0.1", true},
		{"239.255.255.255", false, false, "", false},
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

// TestDomainApexIgnoresPendingAgentName: a pending agent, which anyone can
// register, does not block an apex domain at its FQDN. Adopting it is
// refused afterwards instead.
func TestDomainApexIgnoresPendingAgentName(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	apexFixture(t, database)
	if err := database.CreateAgent(&models.Agent{ID: "agent-p", Name: "fake.test", FQDN: "fake.test", Status: models.AgentStatusPending}); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, h, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": "zone-fake", "server_id": "srv-1", "port": 8080,
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("apex domain = %d, a pending agent must not block it: %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-p/adopt", map[string]any{"name": "p"}, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("adopt = %d, want 409: %s", w.Code, w.Body.String())
	}
}

// TestBadAddressLog: a refused address is logged cut to badAddressMax bytes,
// at most once per badAddressLogEvery for an adopted agent whatever its
// value, and nothing is remembered for a registration or a pending agent.
func TestBadAddressLog(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var l badAddressLog
	now := time.Now()
	junk := strings.Repeat("x", 4096)
	l.note("edge9.example.com", "IPv4", junk, false, now)
	if strings.Contains(out.String(), strings.Repeat("x", badAddressMax+1)) || !strings.Contains(out.String(), strings.Repeat("x", badAddressMax)) {
		t.Fatalf("log = %q, want the value cut to %d bytes", out.String(), badAddressMax)
	}
	if _, kept := l.last.Load("edge9.example.com"); kept {
		t.Fatal("a registration's refused address was remembered")
	}

	count := func() int { return strings.Count(out.String(), "agent agent-1 reported") }
	l.note("agent-1", "IPv4", "a", true, now)
	l.note("agent-1", "IPv6", "b", true, now.Add(time.Minute))
	l.note("agent-1", "IPv4", "c", true, now.Add(2*time.Minute))
	if n := count(); n != 1 {
		t.Fatalf("logged %d times within the interval, want 1", n)
	}
	l.note("agent-1", "IPv4", "d", true, now.Add(badAddressLogEvery+time.Second))
	if n := count(); n != 2 {
		t.Fatalf("logged %d times after the interval, want 2", n)
	}
	l.forget("agent-1")
	if _, kept := l.last.Load("agent-1"); kept {
		t.Fatal("forget kept the entry")
	}

	// An entry past its interval, like one of an agent a cascade deleted,
	// goes when another is stored.
	l.note("agent-gone", "IPv4", "e", true, now)
	l.note("agent-2", "IPv4", "f", true, now.Add(badAddressLogEvery))
	if _, kept := l.last.Load("agent-gone"); kept {
		t.Fatal("an expired entry was not pruned")
	}
}

// TestBadAddressLogShared: refused addresses of registrations and pending
// agents, which keep no entry each, share one interval, so changing values
// from many of them log at most once per badAddressSharedEvery.
func TestBadAddressLogShared(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	var l badAddressLog
	now := time.Now()
	count := func() int { return strings.Count(out.String(), " reported ") }
	for i := range 1000 {
		l.note(fmt.Sprintf("agent-p%d", i%7), "IPv4", fmt.Sprintf("junk-%d", i), false, now.Add(time.Duration(i)*time.Millisecond))
	}
	if n := count(); n != 1 {
		t.Fatalf("logged %d times within the interval, want 1", n)
	}
	l.note("agent-p1", "IPv6", "junk", false, now.Add(badAddressSharedEvery+time.Second))
	if n := count(); n != 2 {
		t.Fatalf("logged %d times after the interval, want 2", n)
	}
	n := 0
	l.last.Range(func(any, any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d per-agent entries for pending agents, want none", n)
	}
}

// TestBadAddressEntries: register and a pending agent's heartbeat keep no
// entry, an adopted agent's heartbeat does, and rejecting or deleting an
// agent drops its entry.
func TestBadAddressEntries(t *testing.T) {
	registerLimiter.Reset("192.0.2.1")
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, "POST", "/api/v1/agents/register", map[string]any{
		"id": "agent-junk", "fqdn": "edge8.example.com", "token": "secret-token",
		"public_ip": strings.Repeat("9", 2048),
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("register = %d: %s", w.Code, w.Body.String())
	}
	n := 0
	srv.badAddresses.last.Range(func(any, any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d entries after register, want none", n)
	}

	seedLiveTopology(t, srv)
	beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "0.1.2.3"})
	if _, kept := srv.badAddresses.last.Load("agent-1"); !kept {
		t.Fatal("no entry for the adopted agent's refused address")
	}

	// The pending agent's heartbeat with junk keeps no entry either.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-junk/heartbeat", strings.NewReader(`{"public_ip":"not-an-address"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer secret-token")
	hw := httptest.NewRecorder()
	h.ServeHTTP(hw, req)
	if hw.Code != http.StatusOK {
		t.Fatalf("pending heartbeat = %d: %s", hw.Code, hw.Body.String())
	}
	if _, kept := srv.badAddresses.last.Load("agent-junk"); kept {
		t.Fatal("the pending agent's heartbeat left an entry")
	}

	srv.badAddresses.last.Store("agent-junk", time.Now())
	if w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-junk/reject", nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("reject = %d: %s", w.Code, w.Body.String())
	}
	if _, kept := srv.badAddresses.last.Load("agent-junk"); kept {
		t.Fatal("rejecting the agent kept its entry")
	}
	if _, err := database.GetAgent("agent-junk"); err == nil {
		t.Fatal("agent-junk still there after reject")
	}

	// Deleting an agent drops its entry.
	if err := database.CreateAgent(&models.Agent{ID: "agent-del", Name: "del", FQDN: "edge7.example.com", Status: models.AgentStatusAdopted}); err != nil {
		t.Fatal(err)
	}
	srv.badAddresses.last.Store("agent-del", time.Now())
	if w := doRequest(t, h, http.MethodDelete, "/api/v1/agents/agent-del", nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("delete = %d: %s", w.Code, w.Body.String())
	}
	if _, kept := srv.badAddresses.last.Load("agent-del"); kept {
		t.Fatal("deleting the agent kept its entry")
	}
}
