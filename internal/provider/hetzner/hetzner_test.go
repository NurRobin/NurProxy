package hetzner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/hetzner/hetznerfake"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
)

// fakeCredential is what the fake accepts as API token. It is deliberately
// not shaped like a real Hetzner token.
const fakeCredential = "unit-test-credential"

func newFake(t *testing.T) (*hetznerfake.Server, *Provider) {
	t.Helper()
	fake := hetznerfake.New(fakeCredential)
	srv := fake.Start()
	t.Cleanup(srv.Close)
	p := New(srv.URL)
	p.actionPoll = time.Millisecond
	p.retryWait = time.Millisecond
	return fake, p
}

func cfg(token, zone string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"api_token": token, "zone_id": zone})
	return b
}

func TestContract(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	// One value per page, so every listing in the suite has to page.
	fake.PerPageMax = 1
	providertest.Run(t, p, providertest.Options{
		Config:        cfg(fakeCredential, "example.com"),
		Zone:          "example.com",
		CNAMEConflict: true,
	})
}

// TestForeignRecordsCanBeListedAndDeleted: a takeover has to see and remove
// what the operator wrote, also a TXT value split differently.
func TestForeignRecordsCanBeListedAndDeleted(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	values := map[string]string{"MX": "10 mx.example.com.", "CAA": `0 issue "ca.example.net"`, "TXT": `"v=DKIM1; " "p=abc"`}
	for typ, v := range values {
		fake.SetRRSet("example.com", "mail", typ, 0, v)
	}
	c, ctx := cfg(fakeCredential, "example.com"), context.Background()
	recs, err := p.ListRecords(ctx, c, "mail.example.com", "")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListRecords = %+v, %v, want 3 records", recs, err)
	}
	for _, rec := range recs {
		if err := p.DeleteRecord(ctx, c, rec.ID); err != nil {
			t.Errorf("DeleteRecord %s: %v", rec.Type, err)
		}
	}
	for typ := range values {
		if left, _, ok := fake.RRSet("example.com", "mail", typ); ok {
			t.Errorf("%s left at the server: %v", typ, left)
		}
	}
}

func TestInfo(t *testing.T) {
	info := New("").Info()
	if info.ID != ID || !info.ListsZones || info.ApexCNAME || info.SupportsProxied {
		t.Errorf("Info = %+v", info)
	}
	if info.MinTTL != 60 || info.ClampTTL(30) != 60 || info.ClampTTL(0) != 0 {
		t.Errorf("MinTTL = %d, ClampTTL(30) = %d", info.MinTTL, info.ClampTTL(30))
	}
	if info.PropagationTimeout <= 0 {
		t.Error("no PropagationTimeout")
	}
	if !strings.HasPrefix(info.SetupURL, "https://console.hetzner.com/") || info.HelpPage != "hetzner-token" {
		t.Errorf("SetupURL %q, HelpPage %q", info.SetupURL, info.HelpPage)
	}
	if New("").baseURL != "https://api.hetzner.cloud/v1" {
		t.Errorf("default base URL = %q", New("").baseURL)
	}
	if _, err := provider.Get(ID); err != nil {
		t.Errorf("provider not registered: %v", err)
	}
}

func TestListZonesPagesAndSkipsSecondary(t *testing.T) {
	fake, p := newFake(t)
	for i := 1; i <= 7; i++ {
		fake.AddZone(fmt.Sprintf("zone%d.test", i), "primary")
	}
	fake.AddZone("transfer.test", "secondary")
	fake.PerPageMax = 3
	zones, err := p.ListZones(context.Background(), cfg(fakeCredential, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 7 {
		t.Fatalf("got %d zones, want 7: %+v", len(zones), zones)
	}
	for _, z := range zones {
		if z.ID != z.Name || z.Name == "transfer.test" {
			t.Errorf("zone %+v", z)
		}
	}
	pages := 0
	for _, r := range fake.Requests() {
		if strings.HasPrefix(r, "GET /zones?") {
			pages++
		}
	}
	if pages != 3 {
		t.Errorf("fetched %d pages, want 3", pages)
	}
}

func TestListRecordsPages(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	fake.SetRRSet("example.com", "multi", "A", 300, "192.0.2.1", "192.0.2.2")
	fake.SetRRSet("example.com", "multi", "AAAA", 0, "2001:db8::1")
	fake.SetRRSet("example.com", "multi", "TXT", 0, `"hello"`)
	fake.SetRRSet("example.com", "other", "A", 0, "192.0.2.9")
	fake.PerPageMax = 1
	c := cfg(fakeCredential, "example.com")

	recs, err := p.ListRecords(context.Background(), c, "multi.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 4 {
		t.Fatalf("got %d records, want 4: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Name != "multi.example.com" || r.ID == "" {
			t.Errorf("record %+v", r)
		}
		if r.Type == "A" && r.TTL != 300 {
			t.Errorf("A TTL = %d, want 300", r.TTL)
		}
		if r.Type == "TXT" && r.Content != "hello" {
			t.Errorf("TXT content = %q, want it unquoted", r.Content)
		}
	}
	recs, err = p.ListRecords(context.Background(), c, "multi.example.com.", "a")
	if err != nil || len(recs) != 2 {
		t.Fatalf("A only: %v %+v", err, recs)
	}
	if _, err := p.ListRecords(context.Background(), c, "host.elsewhere.org", "A"); err == nil {
		t.Error("a name outside the zone was accepted")
	}
}

func TestValuesOnTheWire(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	c := cfg(fakeCredential, "example.com")
	ctx := context.Background()

	if _, err := p.CreateRecord(ctx, c, provider.Record{Type: "CNAME", Name: "www.example.com", Content: "edge.example.net"}); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := fake.RRSet("example.com", "www", "CNAME"); len(v) != 1 || v[0] != "edge.example.net." {
		t.Errorf("CNAME stored as %q, want an absolute name", v)
	}
	recs, _ := p.ListRecords(ctx, c, "www.example.com", "CNAME")
	if len(recs) != 1 || recs[0].Content != "edge.example.net" {
		t.Errorf("CNAME read back as %+v", recs)
	}

	txt := `say "hi" \ ` + strings.Repeat("x", 300)
	id, err := p.CreateRecord(ctx, c, provider.Record{Type: "TXT", Name: "_acme-challenge.example.com", Content: txt, TTL: 120})
	if err != nil {
		t.Fatal(err)
	}
	v, ttl, _ := fake.RRSet("example.com", "_acme-challenge", "TXT")
	if len(v) != 1 || !strings.HasPrefix(v[0], `"say \"hi\" \\ `) || strings.Count(v[0], `" "`) != 1 {
		t.Errorf("TXT stored as %q, want quoted chunks of 255", v)
	}
	if ttl != 120 {
		t.Errorf("TXT TTL = %d, want 120", ttl)
	}
	rec, err := p.GetRecord(ctx, c, id)
	if err != nil || rec.Content != txt {
		t.Errorf("GetRecord = %+v, %v", rec, err)
	}

	// The apex is "@"; a TTL under the minimum is raised.
	if _, err := p.CreateRecord(ctx, c, provider.Record{Type: "A", Name: "example.com", Content: "192.0.2.5", TTL: 30}); err != nil {
		t.Fatal(err)
	}
	if _, ttl, ok := fake.RRSet("example.com", "@", "A"); !ok || ttl != 60 {
		t.Errorf("apex A: exists %v, TTL %d, want 60", ok, ttl)
	}
}

func TestFormatParseTXT(t *testing.T) {
	for _, s := range []string{"", "plain", `with "quotes"`, `back\slash`, strings.Repeat("a", 255), strings.Repeat("b", 600)} {
		f := formatTXT(s)
		if !strings.HasPrefix(f, `"`) || !strings.HasSuffix(f, `"`) {
			t.Errorf("formatTXT(%q) = %q is not quoted", s, f)
		}
		if got := parseTXT(f); got != s {
			t.Errorf("parseTXT(formatTXT(%q)) = %q", s, got)
		}
	}
	if got := parseTXT("unquoted"); got != "unquoted" {
		t.Errorf("parseTXT(unquoted) = %q", got)
	}
}

func TestSetTTLAndPatch(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	fake.SetRRSet("example.com", "anchor", "A", 3600, "192.0.2.1")
	c := cfg(fakeCredential, "example.com")
	ctx := context.Background()

	// A second value on a set with its own TTL keeps the set's TTL instead
	// of being refused for a different one.
	id, err := p.CreateRecord(ctx, c, provider.Record{Type: "A", Name: "anchor.example.com", Content: "192.0.2.2", TTL: 60})
	if err != nil {
		t.Fatal(err)
	}
	ttl := 60
	if err := p.PatchRecord(ctx, c, id, provider.RecordPatch{TTL: &ttl}); err != nil {
		t.Fatal(err)
	}
	v, got, _ := fake.RRSet("example.com", "anchor", "A")
	if got != 60 || len(v) != 2 {
		t.Errorf("after TTL patch: values %v, TTL %d", v, got)
	}

	content := "192.0.2.3"
	if err := p.PatchRecord(ctx, c, id, provider.RecordPatch{Content: &content}); err != nil {
		t.Fatal(err)
	}
	v, _, _ = fake.RRSet("example.com", "anchor", "A")
	if strings.Join(v, ",") != "192.0.2.1,192.0.2.3" {
		t.Errorf("after content patch: %v, want the other value untouched", v)
	}
	// Patching a value that is gone is ErrRecordNotFound.
	if err := p.PatchRecord(ctx, c, id, provider.RecordPatch{Content: &content}); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("patch of a gone value = %v", err)
	}
	// Creating a value that is already there succeeds without a second copy.
	if _, err := p.CreateRecord(ctx, c, provider.Record{Type: "A", Name: "anchor.example.com", Content: "192.0.2.3"}); err != nil {
		t.Fatal(err)
	}
	if v, _, _ = fake.RRSet("example.com", "anchor", "A"); len(v) != 2 {
		t.Errorf("duplicate create changed the set: %v", v)
	}
}

func TestWaitsForRunningActions(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	fake.SlowActions(2)
	c := cfg(fakeCredential, "example.com")
	if _, err := p.CreateRecord(context.Background(), c, provider.Record{Type: "TXT", Name: "t.example.com", Content: "v"}); err != nil {
		t.Fatal(err)
	}
	polls := 0
	for _, r := range fake.Requests() {
		if strings.HasPrefix(r, "GET /actions/") {
			polls++
		}
	}
	if polls != 3 {
		t.Errorf("polled the action %d times, want 3 (running, running, success)", polls)
	}

	p.actionWait = 0
	fake.SlowActions(5)
	_, err := p.CreateRecord(context.Background(), c, provider.Record{Type: "TXT", Name: "u.example.com", Content: "v"})
	if err == nil || !strings.Contains(err.Error(), "still running") {
		t.Errorf("an action that never finishes gave %v", err)
	}
}

func TestNumericZoneID(t *testing.T) {
	fake, p := newFake(t)
	id := fake.AddZone("example.com", "primary")
	c := cfg(fakeCredential, fmt.Sprint(id))
	if _, err := p.CreateRecord(context.Background(), c, provider.Record{Type: "A", Name: "a.example.com", Content: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := fake.RRSet("example.com", "a", "A"); !ok {
		t.Error("record not written to the zone found by ID")
	}
}

func TestSecondaryZoneIsRefused(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("transfer.test", "secondary")
	_, err := p.CreateRecord(context.Background(), cfg(fakeCredential, "transfer.test"), provider.Record{Type: "A", Name: "a.transfer.test", Content: "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "incorrect_zone_mode") {
		t.Errorf("write to a secondary zone gave %v", err)
	}
}

func TestErrors(t *testing.T) {
	reset := time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		fail     []hetznerfake.Failure
		token    string
		wantErr  []string
		status   int
		notFound bool
	}{
		{name: "wrong token", token: "some-other-credential", status: 401,
			wantErr: []string{"HTTP 401 unauthorized", "token is wrong"}},
		{name: "read-only token", status: 403,
			fail:    []hetznerfake.Failure{{Status: 403, Code: "forbidden", Message: "insufficient permissions"}},
			wantErr: []string{"HTTP 403 forbidden", "Read & Write"}},
		{name: "rate limit", status: 429,
			fail: []hetznerfake.Failure{{Status: 429, Code: "rate_limit_exceeded", Message: "limit reached",
				Header: map[string]string{"RateLimit-Reset": fmt.Sprint(reset.Unix())}}},
			wantErr: []string{"HTTP 429", "3600 requests per hour", "2026-12-02T20:00:00Z"}},
		{name: "server error", status: 500,
			fail:    []hetznerfake.Failure{{Status: 500, Code: "server_error", Message: "backend failed"}},
			wantErr: []string{"HTTP 500 server_error"}},
		{name: "unavailable three times", status: 503,
			fail: []hetznerfake.Failure{
				{Status: 503, Code: "unavailable"}, {Status: 503, Code: "unavailable"}, {Status: 503, Code: "unavailable"},
			},
			wantErr: []string{"HTTP 503 unavailable"}},
		{name: "token echoed by the server", status: 400,
			fail:    []hetznerfake.Failure{{Status: 400, Code: "json_error", Message: "bad header Bearer " + fakeCredential}},
			wantErr: []string{"[redacted]"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake, p := newFake(t)
			fake.AddZone("example.com", "primary")
			fake.FailNext(tc.fail...)
			token := tc.token
			if token == "" {
				token = fakeCredential
			}
			err := p.ValidateConfig(context.Background(), cfg(token, "example.com"))
			if err == nil {
				t.Fatal("no error")
			}
			for _, w := range tc.wantErr {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("error %q contains the token", err)
			}
			var ae *APIError
			if !errors.As(err, &ae) || ae.Status != tc.status {
				t.Errorf("error %v is not an APIError with status %d", err, tc.status)
			}
		})
	}
}

func TestRetriesTransientErrors(t *testing.T) {
	fake, p := newFake(t)
	fake.AddZone("example.com", "primary")
	fake.FailNext(hetznerfake.Failure{Status: 503, Code: "unavailable"}, hetznerfake.Failure{Status: 409, Code: "conflict"})
	if err := p.ValidateConfig(context.Background(), cfg(fakeCredential, "example.com")); err != nil {
		t.Fatalf("two transient errors were not retried: %v", err)
	}
	// 429 is not retried: the limit recovers at one request per second.
	fake.FailNext(hetznerfake.Failure{Status: 429, Code: "rate_limit_exceeded"})
	before := len(fake.Requests())
	if err := p.ValidateConfig(context.Background(), cfg(fakeCredential, "example.com")); err == nil {
		t.Fatal("429 was retried into success")
	}
	if n := len(fake.Requests()) - before; n != 1 {
		t.Errorf("429 sent %d requests, want 1", n)
	}
}

func TestConfigErrors(t *testing.T) {
	_, p := newFake(t)
	ctx := context.Background()
	if err := p.ValidateConfig(ctx, json.RawMessage(`{"api_token":"  "}`)); err == nil {
		t.Error("empty token accepted")
	}
	if _, err := p.CreateRecord(ctx, cfg(fakeCredential, ""), provider.Record{Type: "A", Name: "a.example.com", Content: "192.0.2.1"}); err == nil {
		t.Error("write without a zone accepted")
	}
	if _, err := p.CreateRecord(ctx, cfg(fakeCredential, "example.com"), provider.Record{Type: "MX", Name: "example.com", Content: "10 mx.example.com"}); err == nil {
		t.Error("MX accepted")
	}
	if err := p.DeleteRecord(ctx, cfg(fakeCredential, "example.com"), "not-an-id"); err == nil {
		t.Error("bad record ID accepted")
	}
}

func TestAPIErrorText(t *testing.T) {
	e := &APIError{Status: http.StatusForbidden, Code: "maintenance", Message: "down"}
	if strings.Contains(e.Error(), "Read & Write") {
		t.Errorf("maintenance 403 blamed the token: %s", e)
	}
}

// RateLimit-Reset names the time the whole hour's allowance is back, so the
// wait after a 429 is capped.
func TestRetryIn(t *testing.T) {
	tests := []struct {
		name   string
		err    *APIError
		ok     bool
		lo, hi time.Duration
	}{
		{"reset in an hour", &APIError{Status: http.StatusTooManyRequests, RetryAt: time.Now().Add(time.Hour)}, true, maxRetryIn, maxRetryIn},
		{"reset in 20 s", &APIError{Status: http.StatusTooManyRequests, RetryAt: time.Now().Add(20 * time.Second)}, true, 15 * time.Second, 20 * time.Second},
		{"no reset", &APIError{Status: http.StatusTooManyRequests}, true, maxRetryIn, maxRetryIn},
		{"reset passed", &APIError{Status: http.StatusTooManyRequests, RetryAt: time.Now().Add(-time.Hour)}, true, 0, 0},
		{"not a limit", &APIError{Status: http.StatusConflict}, false, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wait, ok := provider.RetryIn(tt.err)
			if ok != tt.ok || wait < tt.lo || wait > tt.hi {
				t.Fatalf("RetryIn = %s, %t", wait, ok)
			}
		})
	}
}
