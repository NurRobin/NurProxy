package desec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/desec/desectest"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

const testToken = "s3cr3t-desec-token-value"

// sleeps records the waits the provider asked for instead of sleeping.
type sleeps struct {
	mu  sync.Mutex
	all []time.Duration
}

func (s *sleeps) sleep(_ context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = append(s.all, d)
	return nil
}

func (s *sleeps) list() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.all...)
}

func newTestProvider(t *testing.T, h http.Handler) (*Provider, *sleeps) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	noGap := time.Duration(0)
	s := &sleeps{}
	return &Provider{baseURL: srv.URL + "/api/v1", client: srv.Client(), sleep: s.sleep, gap: &noGap}, s
}

func cfg(zone string) json.RawMessage {
	return cfgToken(testToken, zone)
}

func cfgToken(token, zone string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"api_token": token, "zone_id": zone})
	return b
}

func newFake() *desectest.Fake {
	f := desectest.New(testToken)
	f.AddDomain("example.test", DefaultMinTTL)
	return f
}

func TestContract(t *testing.T) {
	p, _ := newTestProvider(t, newFake())
	providertest.Run(t, p, providertest.Options{
		Config:        cfg("example.test"),
		Zone:          "example.test",
		CNAMEConflict: true,
	})
}

// TestForeignRecordsCanBeListedAndDeleted: a takeover has to see and remove
// what the operator wrote, also a TXT value split differently.
func TestForeignRecordsCanBeListedAndDeleted(t *testing.T) {
	f := newFake()
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	c, err := parseZoneConfig(cfg("example.test"))
	if err != nil {
		t.Fatal(err)
	}
	for typ, value := range map[string]string{"MX": "10 mx.example.test.", "CAA": `0 issue "ca.example.net"`, "TXT": `"v=DKIM1; " "p=abc"`} {
		tg, err := target("example.test", typ, "mail.example.test")
		if err != nil {
			t.Fatal(err)
		}
		if err := p.write(ctx, c.APIToken, tg, request{method: http.MethodPost, path: tg.listPath(),
			body: apiRRset{Subname: tg.sub, Type: typ, Records: []string{value}, TTL: 3600}}); err != nil {
			t.Fatal(err)
		}
	}
	recs, err := p.ListRecords(ctx, cfg("example.test"), "mail.example.test", "")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListRecords = %+v, %v, want 3 records", recs, err)
	}
	for _, rec := range recs {
		if err := p.DeleteRecord(ctx, cfg("example.test"), rec.ID); err != nil {
			t.Errorf("DeleteRecord %s: %v", rec.Type, err)
		}
	}
	if left := f.RRsets("example.test"); len(left) != 0 {
		t.Errorf("left at the server: %+v", left)
	}
}

func TestInfo(t *testing.T) {
	info := (&Provider{}).Info()
	if info.ID != "desec" || !info.ListsZones || info.ApexCNAME || info.SupportsProxied {
		t.Errorf("Info = %+v", info)
	}
	if info.MinTTL != 3600 {
		t.Errorf("MinTTL = %d, want 3600", info.MinTTL)
	}
	if got := info.ClampTTL(60); got != 3600 {
		t.Errorf("ClampTTL(60) = %d, want 3600", got)
	}
	if info.PropagationTimeout < 2*time.Minute {
		t.Errorf("PropagationTimeout = %s, too short for deSEC", info.PropagationTimeout)
	}
	if info.SetupURL != "https://desec.io/tokens" || info.HelpPage != "desec-token" {
		t.Errorf("SetupURL/HelpPage = %q/%q", info.SetupURL, info.HelpPage)
	}
	if p, err := provider.Get("desec"); err != nil || p.Info().ID != "desec" {
		t.Errorf("not registered: %v", err)
	}
}

func TestListZonesPaginates(t *testing.T) {
	f := desectest.New(testToken)
	f.PageSize = 2
	for i := 1; i <= 5; i++ {
		f.AddDomain(fmt.Sprintf("zone%d.test", i), 3600)
	}
	p, _ := newTestProvider(t, f)
	zones, err := p.ListZones(context.Background(), cfgToken(testToken, ""))
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	if len(zones) != 5 {
		t.Fatalf("got %d zones, want 5: %+v", len(zones), zones)
	}
	seen := map[string]bool{}
	for _, z := range zones {
		if z.ID != z.Name {
			t.Errorf("zone ID %q != name %q", z.ID, z.Name)
		}
		seen[z.Name] = true
	}
	if len(seen) != 5 {
		t.Errorf("duplicate zones: %+v", zones)
	}
	// One unpaginated try that needs pagination, then 3 pages.
	if all, _ := f.Requests(); all != 4 {
		t.Errorf("made %d requests, want 4", all)
	}
}

func TestListRecordsPaginates(t *testing.T) {
	f := newFake()
	f.PageSize = 1
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	for _, r := range []provider.Record{
		{Type: "A", Name: "multi.example.test", Content: "192.0.2.1"},
		{Type: "AAAA", Name: "multi.example.test", Content: "2001:db8::1"},
		{Type: "TXT", Name: "multi.example.test", Content: "hello"},
	} {
		if _, err := p.CreateRecord(ctx, cfg("example.test"), r); err != nil {
			t.Fatalf("CreateRecord %s: %v", r.Type, err)
		}
	}
	recs, err := p.ListRecords(ctx, cfg("example.test"), "multi.example.test", "")
	if err != nil {
		t.Fatalf("ListRecords: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3: %+v", len(recs), recs)
	}
}

func TestPaginationLinkToOtherHostIsRefused(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example/api/v1/domains/?cursor=x>; rel="next"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"name":"a.test","minimum_ttl":3600}]`))
	})
	p, _ := newTestProvider(t, h)
	_, err := p.ListZones(context.Background(), cfgToken(testToken, ""))
	if err == nil || !strings.Contains(err.Error(), "another host") {
		t.Fatalf("err = %v, want refusal of the foreign link", err)
	}
}

func TestErrorStatuses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		want   string
	}{
		{"unauthorized", http.StatusUnauthorized, "401"},
		{"forbidden", http.StatusForbidden, "scoping policy"},
		{"server error", http.StatusBadGateway, "server error (502)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			f.Fail(100, c.status)
			p, _ := newTestProvider(t, f)
			_, err := p.CreateRecord(context.Background(), cfg("example.test"), provider.Record{Type: "A", Name: "x.example.test", Content: "192.0.2.1"})
			if err == nil {
				t.Fatal("CreateRecord succeeded")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not contain %q", err, c.want)
			}
			if strings.Contains(err.Error(), testToken) {
				t.Errorf("error contains the token: %q", err)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != c.status {
				t.Errorf("error is not an APIError with status %d: %v", c.status, err)
			}
		})
	}
}

func TestWrongTokenIsRejectedWithoutLeaking(t *testing.T) {
	p, _ := newTestProvider(t, newFake())
	const wrong = "wrong-token-should-not-appear"
	err := p.ValidateConfig(context.Background(), cfgToken(wrong, ""))
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("ValidateConfig = %v, want a 401 error", err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Errorf("error contains the token: %q", err)
	}
	if err := p.ValidateConfig(context.Background(), cfgToken(testToken, "")); err != nil {
		t.Errorf("ValidateConfig with the right token: %v", err)
	}
	if err := p.ValidateConfig(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Error("ValidateConfig without a token succeeded")
	}
}

func TestTokenEchoedByServerIsScrubbed(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"detail":"bad header %s"}`, r.Header.Get("Authorization"))
	})
	p, _ := newTestProvider(t, h)
	err := p.ValidateConfig(context.Background(), cfgToken(testToken, ""))
	if err == nil {
		t.Fatal("ValidateConfig succeeded")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Errorf("error contains the token: %q", err)
	}
}

func TestRateLimitWaitsRetryAfter(t *testing.T) {
	f := newFake()
	p, s := newTestProvider(t, f)
	f.Throttle(2, 3)
	_, err := p.CreateRecord(context.Background(), cfg("example.test"), provider.Record{Type: "A", Name: "x.example.test", Content: "192.0.2.1"})
	if err != nil {
		t.Fatalf("CreateRecord after short throttling: %v", err)
	}
	got := s.list()
	if len(got) != 2 || got[0] != 3*time.Second || got[1] != 3*time.Second {
		t.Errorf("waits = %v, want [3s 3s]", got)
	}
	if f.RRset("example.test", "x", "A") == nil {
		t.Error("record not written")
	}
}

func TestRateLimitTooLongIsAReadableError(t *testing.T) {
	f := newFake()
	p, s := newTestProvider(t, f)
	f.Throttle(1, 120)
	_, err := p.CreateRecord(context.Background(), cfg("example.test"), provider.Record{Type: "A", Name: "x.example.test", Content: "192.0.2.1"})
	if err == nil {
		t.Fatal("CreateRecord succeeded while throttled")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter != 120*time.Second {
		t.Fatalf("err = %#v, want 429 with RetryAfter 120s", err)
	}
	if !strings.Contains(err.Error(), "rate limit") || !strings.Contains(err.Error(), "2m0s") {
		t.Errorf("error text %q does not say rate limit and the wait", err)
	}
	if len(s.list()) != 0 {
		t.Errorf("waited %v although Retry-After is above the cap", s.list())
	}
}

func TestRateLimitGivesUpAfterAttempts(t *testing.T) {
	f := newFake()
	p, s := newTestProvider(t, f)
	f.Throttle(100, 1)
	_, err := p.ListRecords(context.Background(), cfg("example.test"), "x.example.test", "A")
	if err == nil {
		t.Fatal("ListRecords succeeded while throttled")
	}
	if n := len(s.list()); n != maxAttempts-1 {
		t.Errorf("waited %d times, want %d", n, maxAttempts-1)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	cases := []struct {
		header, detail string
		want           time.Duration
	}{
		{"7", "", 7 * time.Second},
		{"", "Request was throttled. Expected available in 12 seconds.", 12 * time.Second},
		{"", "", time.Second},
		{time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat), "", 0},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.header != "" {
			h.Set("Retry-After", c.header)
		}
		if got := retryAfter(h, c.detail); got != c.want {
			t.Errorf("retryAfter(%q, %q) = %s, want %s", c.header, c.detail, got, c.want)
		}
	}
}

func TestServerErrorRetriedOnlyForReads(t *testing.T) {
	f := newFake()
	p, s := newTestProvider(t, f)
	ctx := context.Background()

	f.Fail(1, http.StatusServiceUnavailable)
	if _, err := p.ListRecords(ctx, cfg("example.test"), "x.example.test", "A"); err != nil {
		t.Fatalf("ListRecords after one 503: %v", err)
	}
	if len(s.list()) != 1 {
		t.Errorf("read was not retried: waits %v", s.list())
	}

	f.Fail(1, http.StatusServiceUnavailable)
	if _, err := p.ListRecords(provider.WithSingleAttempt(ctx), cfg("example.test"), "x.example.test", "A"); err == nil {
		t.Error("a read with a single attempt was retried")
	}

	// Warm the min-TTL cache and the set read, so the next failure hits the write.
	if _, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "w.example.test", Content: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	_, writesBefore := f.Requests()
	failWrites := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.ServeHTTP(w, r)
	})
	p2, s2 := newTestProvider(t, failWrites)
	_, err := p2.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "w2.example.test", Content: "192.0.2.2"})
	if err == nil || !strings.Contains(err.Error(), "server error (500)") {
		t.Fatalf("CreateRecord = %v, want a 500", err)
	}
	if len(s2.list()) != 0 {
		t.Errorf("write was retried: waits %v", s2.list())
	}
	if _, writes := f.Requests(); writes != writesBefore {
		t.Errorf("failed write reached the store")
	}
}

func TestMinimumTTL(t *testing.T) {
	cases := []struct {
		name   string
		minTTL int
		ttl    int
		want   int
	}{
		{"short TTL raised to the domain minimum", 3600, 60, 3600},
		{"provider default is 3600", 3600, 0, 3600},
		{"longer TTL kept", 3600, 7200, 7200},
		{"lower domain minimum granted by support", 60, 60, 60},
		{"capped at one day", 3600, 100000, 86400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := desectest.New(testToken)
			f.AddDomain("example.test", c.minTTL)
			p, _ := newTestProvider(t, f)
			if _, err := p.CreateRecord(context.Background(), cfg("example.test"), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.1", TTL: c.ttl}); err != nil {
				t.Fatalf("CreateRecord: %v", err)
			}
			if got := f.RRset("example.test", "a", "A").TTL; got != c.want {
				t.Errorf("TTL = %d, want %d", got, c.want)
			}
		})
	}
}

func TestPatchTTLKeepsValues(t *testing.T) {
	f := desectest.New(testToken)
	f.AddDomain("example.test", 60)
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	id, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.1", TTL: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	ttl := 60
	if err := p.PatchRecord(ctx, cfg("example.test"), id, provider.RecordPatch{TTL: &ttl}); err != nil {
		t.Fatalf("PatchRecord: %v", err)
	}
	set := f.RRset("example.test", "a", "A")
	if set.TTL != 60 || len(set.Records) != 2 {
		t.Errorf("set = %+v, want TTL 60 and both values", set)
	}
	proxied := true
	if err := p.PatchRecord(ctx, cfg("example.test"), id, provider.RecordPatch{Proxied: &proxied}); err != nil {
		t.Errorf("PatchRecord with only proxied: %v", err)
	}
}

func TestPatchMissingRecordIsNotFound(t *testing.T) {
	p, _ := newTestProvider(t, newFake())
	id := rrset.ID{Type: "A", Name: "gone.example.test", Content: "192.0.2.9"}.String()
	content := "192.0.2.10"
	err := p.PatchRecord(context.Background(), cfg("example.test"), id, provider.RecordPatch{Content: &content})
	if !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("PatchRecord on a missing record = %v, want ErrRecordNotFound", err)
	}
	if _, err := p.GetRecord(context.Background(), cfg("example.test"), id); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("GetRecord on a missing record = %v, want ErrRecordNotFound", err)
	}
}

func TestUpdateMovesToAnotherName(t *testing.T) {
	f := newFake()
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	id, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "CNAME", Name: "old.example.test", Content: "edge.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.UpdateRecord(ctx, cfg("example.test"), id, provider.Record{Type: "CNAME", Name: "new.example.test", Content: "edge.example.test"}); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if f.RRset("example.test", "old", "CNAME") != nil {
		t.Error("old name still has the CNAME")
	}
	if set := f.RRset("example.test", "new", "CNAME"); set == nil || set.Records[0] != "edge.example.test." {
		t.Errorf("new set = %+v", set)
	}
}

func TestRecordFormats(t *testing.T) {
	f := newFake()
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	long := strings.Repeat("x", 300)
	cases := []struct {
		rec    provider.Record
		sub    string
		stored []string
		read   string
	}{
		{provider.Record{Type: "CNAME", Name: "www.example.test", Content: "Edge1.Example.test"}, "www", []string{"edge1.example.test."}, "edge1.example.test"},
		{provider.Record{Type: "AAAA", Name: "v6.example.test", Content: "2001:0db8:0000::0001"}, "v6", []string{"2001:db8::1"}, "2001:db8::1"},
		{provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: `a "quoted" \ value`}, "_acme-challenge", []string{`"a \"quoted\" \\ value"`}, `a "quoted" \ value`},
		{provider.Record{Type: "TXT", Name: "long.example.test", Content: long}, "long", []string{`"` + long[:255] + `" "` + long[255:] + `"`}, long},
		{provider.Record{Type: "A", Name: "example.test", Content: "192.0.2.7"}, "", []string{"192.0.2.7"}, "192.0.2.7"},
	}
	for _, c := range cases {
		id, err := p.CreateRecord(ctx, cfg("example.test"), c.rec)
		if err != nil {
			t.Fatalf("CreateRecord %+v: %v", c.rec, err)
		}
		set := f.RRset("example.test", c.sub, c.rec.Type)
		if set == nil || strings.Join(set.Records, "|") != strings.Join(c.stored, "|") {
			t.Errorf("%s stored %+v, want %q", c.rec.Name, set, c.stored)
		}
		recs, err := p.ListRecords(ctx, cfg("example.test"), c.rec.Name, c.rec.Type)
		if err != nil || len(recs) != 1 {
			t.Fatalf("ListRecords %s: %v %+v", c.rec.Name, err, recs)
		}
		if recs[0].Content != c.read || recs[0].ID != id {
			t.Errorf("read back %+v, want content %q and ID %q", recs[0], c.read, id)
		}
	}
	if _, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "bad.example.test", Content: "2001:db8::1"}); err == nil {
		t.Error("an IPv6 address was accepted for an A record")
	}
	if _, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "A", Name: "elsewhere.example.net", Content: "192.0.2.1"}); err == nil {
		t.Error("a name outside the domain was accepted")
	}
}

func TestUnquoteTXT(t *testing.T) {
	cases := map[string]string{
		`"abc"`:           "abc",
		`"ab" "cd"`:       "abcd",
		`"a\"b"`:          `a"b`,
		`"a\\b"`:          `a\b`,
		`"\065BC"`:        "ABC",
		`unquoted`:        "unquoted",
		`""`:              "",
		`"v=spf1 -all" `:  "v=spf1 -all",
		`"x"   "y"   "z"`: "xyz",
	}
	for in, want := range cases {
		if got := unquoteTXT(in); got != want {
			t.Errorf("unquoteTXT(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWritesOnOneDomainAreSpaced(t *testing.T) {
	f := newFake()
	p, s := newTestProvider(t, f)
	gap := writeGap
	p.gap = &gap
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: fmt.Sprintf("v%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	waits := s.list()
	if len(waits) != 2 {
		t.Fatalf("waits = %v, want two spacing waits", waits)
	}
	// The fake sleep does not advance the clock, so each write reserves the
	// slot one gap after the previous one.
	for i, w := range waits {
		if limit := time.Duration(i+1) * writeGap; w <= 0 || w > limit {
			t.Errorf("wait %d = %s, outside (0, %s]", i, w, limit)
		}
	}
}

func TestConcurrentTXTValuesBothSurvive(t *testing.T) {
	f := newFake()
	p, _ := newTestProvider(t, f)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := p.CreateRecord(ctx, cfg("example.test"), provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: fmt.Sprintf("token-%d", i)})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := len(f.RRset("example.test", "_acme-challenge", "TXT").Records); n != 8 {
		t.Errorf("%d TXT values stored, want 8", n)
	}
}

func TestUnknownDomain(t *testing.T) {
	p, _ := newTestProvider(t, newFake())
	_, err := p.CreateRecord(context.Background(), cfg("other.test"), provider.Record{Type: "A", Name: "a.other.test", Content: "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "not in this token's account") {
		t.Errorf("err = %v, want a clear unknown-domain error", err)
	}
}

// Only a 429 tells the caller to leave the account alone, for as long as
// deSEC says.
func TestRetryIn(t *testing.T) {
	limited := fmt.Errorf("desec: reading: %w", &APIError{Status: http.StatusTooManyRequests, RetryAfter: time.Hour})
	if wait, ok := provider.RetryIn(limited); !ok || wait != time.Hour {
		t.Fatalf("429: %s, %t", wait, ok)
	}
	if _, ok := provider.RetryIn(&APIError{Status: http.StatusBadGateway}); ok {
		t.Fatal("502 counted as a limit")
	}
}
