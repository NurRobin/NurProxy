package powerdns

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
	"github.com/NurRobin/NurProxy/internal/provider/powerdns/pdnsfake"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

const testKey = "pdns-test-key-not-real"

type env struct {
	p    *Provider
	fake *pdnsfake.Fake
	url  string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	f := pdnsfake.New(testKey)
	f.AddZone("example.test", "Native")
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &env{p: &Provider{client: srv.Client()}, fake: f, url: srv.URL}
}

func (e *env) cfg(zone string) json.RawMessage {
	return e.cfgWith(map[string]string{"zone_id": zone})
}

func (e *env) cfgWith(extra map[string]string) json.RawMessage {
	m := map[string]string{"api_url": e.url, "api_key": testKey}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func TestContract(t *testing.T) {
	e := newEnv(t)
	providertest.Run(t, e.p, providertest.Options{
		Config:        e.cfg("example.test."),
		Zone:          "example.test",
		CNAMEConflict: true,
	})
}

// A server older than the rrset_name/rrset_type filters answers with the
// whole zone; the provider must filter itself.
func TestContractWithoutServerFilters(t *testing.T) {
	e := newEnv(t)
	e.fake.IgnoreFilters = true
	providertest.Run(t, e.p, providertest.Options{
		Config:        e.cfg("example.test."),
		Zone:          "example.test",
		CNAMEConflict: true,
	})
}

func TestInfo(t *testing.T) {
	info := (&Provider{}).Info()
	if info.ID != "powerdns" || !info.ListsZones || info.ApexCNAME || info.SupportsProxied {
		t.Errorf("Info = %+v", info)
	}
	if info.PropagationTimeout < 2*time.Minute || info.PropagationTimeout > 5*time.Minute {
		t.Errorf("PropagationTimeout = %s, want 2 to 5 minutes", info.PropagationTimeout)
	}
	if info.HelpPage != "powerdns" {
		t.Errorf("HelpPage = %q", info.HelpPage)
	}
	fields := map[string]provider.ConfigField{}
	for _, f := range info.ConfigFields {
		fields[f.Key] = f
	}
	if f := fields["api_url"]; !f.Required || f.Secret {
		t.Errorf("api_url = %+v, want required and not secret", f)
	}
	if f := fields["api_key"]; !f.Required || !f.Secret {
		t.Errorf("api_key = %+v, want required and secret", f)
	}
	if f, ok := fields["server_id"]; !ok || f.Required || f.Secret {
		t.Errorf("server_id = %+v, want optional", f)
	}
	if p, err := provider.Get("powerdns"); err != nil || p.Info().ID != "powerdns" {
		t.Errorf("not registered: %v", err)
	}
}

func TestAPIRoot(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  string
	}{
		{in: "http://127.0.0.1:8081", want: "http://127.0.0.1:8081/api/v1"},
		{in: "http://10.0.0.53:8081/", want: "http://10.0.0.53:8081/api/v1"},
		{in: " https://ns1.internal/api/v1/ ", want: "https://ns1.internal/api/v1"},
		{in: "https://dns.example.test/pdns", want: "https://dns.example.test/pdns/api/v1"},
		{in: "http://[::1]:8081/api/v1", want: "http://[::1]:8081/api/v1"},
		{in: "", wantErr: "api_url is required"},
		{in: "ns1.internal:8081", wantErr: "http:// or https://"},
		{in: "ftp://ns1.internal", wantErr: "http:// or https://"},
		{in: "http://", wantErr: "no host"},
		{in: "http://admin:pw@ns1.internal:8081", wantErr: "user or password"},
		{in: "http://ns1.internal:8081/?x=1", wantErr: "query"},
	}
	for _, c := range cases {
		got, err := apiRoot(c.in)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("apiRoot(%q) = %q, %v; want error with %q", c.in, got, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("apiRoot(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestValidateConfig(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.p.ValidateConfig(ctx, e.cfgWith(nil)); err != nil {
		t.Fatalf("ValidateConfig: %v", err)
	}
	if err := e.p.ValidateConfig(ctx, e.cfgWith(map[string]string{"api_url": e.url + "/api/v1/"})); err != nil {
		t.Errorf("ValidateConfig with /api/v1 in the URL: %v", err)
	}

	const wrong = "wrong-key-must-not-appear"
	err := e.p.ValidateConfig(ctx, e.cfgWith(map[string]string{"api_key": wrong}))
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), wrong) {
		t.Errorf("wrong key: %v", err)
	}

	err = e.p.ValidateConfig(ctx, e.cfgWith(map[string]string{"server_id": "ns2"}))
	if err == nil || !strings.Contains(err.Error(), `"ns2"`) || !strings.Contains(err.Error(), "localhost") {
		t.Errorf("unknown server ID: %v", err)
	}

	for _, missing := range []string{"api_url", "api_key"} {
		if err := e.p.ValidateConfig(ctx, e.cfgWith(map[string]string{missing: ""})); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("without %s: %v", missing, err)
		}
	}

	e.fake.SetServer("localhost", "recursor")
	if err := e.p.ValidateConfig(ctx, e.cfgWith(nil)); err == nil || !strings.Contains(err.Error(), "recursor") {
		t.Errorf("recursor accepted: %v", err)
	}
}

func TestUnreachableAPINamesTheSettings(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	p := &Provider{}
	raw, _ := json.Marshal(map[string]string{"api_url": url, "api_key": testKey})
	err := p.ValidateConfig(context.Background(), raw)
	if err == nil || !strings.Contains(err.Error(), "webserver-allow-from") || strings.Contains(err.Error(), testKey) {
		t.Errorf("err = %v", err)
	}
}

func TestListZones(t *testing.T) {
	e := newEnv(t)
	e.fake.SetServer("ns-a", "authoritative")
	e.fake.AddZone("master.test", "Master")
	e.fake.AddZone("transfer.test", "Slave")
	e.fake.AddZone("Upper.Test.", "Native")
	zones, err := e.p.ListZones(context.Background(), e.cfgWith(map[string]string{"server_id": "ns-a"}))
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	got := map[string]string{}
	for _, z := range zones {
		got[z.ID] = z.Name
	}
	want := map[string]string{"example.test.": "example.test", "master.test.": "master.test", "upper.test.": "upper.test"}
	if len(got) != len(want) {
		t.Fatalf("zones = %+v, want %v (no secondary zone)", zones, want)
	}
	for id, name := range want {
		if got[id] != name {
			t.Errorf("zone %s = %q, want %q", id, got[id], name)
		}
	}
}

func TestMissingZoneExplainsZoneCache(t *testing.T) {
	e := newEnv(t)
	_, err := e.p.CreateRecord(context.Background(), e.cfg("new.test."), provider.Record{Type: "A", Name: "a.new.test", Content: "192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), "no zone new.test") || !strings.Contains(err.Error(), "zone-cache-refresh-interval") {
		t.Errorf("err = %v, want a missing-zone error that names the zone cache", err)
	}
}

func TestZoneIDWithoutDotWorks(t *testing.T) {
	e := newEnv(t)
	if _, err := e.p.CreateRecord(context.Background(), e.cfg("example.test"), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if e.fake.RRset("example.test", "a.example.test", "A") == nil {
		t.Error("record not written")
	}
}

func TestRecordFormats(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	long := strings.Repeat("x", 300)
	cases := []struct {
		rec    provider.Record
		stored []string
		read   string
	}{
		{provider.Record{Type: "CNAME", Name: "WWW.example.test.", Content: "Edge1.Example.test"}, []string{"edge1.example.test."}, "edge1.example.test"},
		{provider.Record{Type: "AAAA", Name: "v6.example.test", Content: "2001:0db8:0000::0001"}, []string{"2001:db8::1"}, "2001:db8::1"},
		{provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: `a "quoted" \ value`}, []string{`"a \"quoted\" \\ value"`}, `a "quoted" \ value`},
		{provider.Record{Type: "TXT", Name: "long.example.test", Content: long}, []string{`"` + long[:255] + `" "` + long[255:] + `"`}, long},
		{provider.Record{Type: "A", Name: "example.test", Content: "192.0.2.7", TTL: 120}, []string{"192.0.2.7"}, "192.0.2.7"},
	}
	for _, c := range cases {
		id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), c.rec)
		if err != nil {
			t.Fatalf("CreateRecord %+v: %v", c.rec, err)
		}
		set := e.fake.RRset("example.test", c.rec.Name, c.rec.Type)
		if set == nil || len(set.Records) != len(c.stored) {
			t.Fatalf("%s stored %+v, want %q", c.rec.Name, set, c.stored)
		}
		for i, r := range set.Records {
			if r.Content != c.stored[i] {
				t.Errorf("%s stored %q, want %q", c.rec.Name, r.Content, c.stored[i])
			}
		}
		if !strings.HasSuffix(set.Name, ".") {
			t.Errorf("name %q is not absolute", set.Name)
		}
		recs, err := e.p.ListRecords(ctx, e.cfg("example.test."), c.rec.Name, c.rec.Type)
		if err != nil || len(recs) != 1 {
			t.Fatalf("ListRecords %s: %v %+v", c.rec.Name, err, recs)
		}
		if recs[0].Content != c.read || recs[0].ID != id {
			t.Errorf("read back %+v, want content %q and ID %q", recs[0], c.read, id)
		}
	}
	if set := e.fake.RRset("example.test", "example.test", "A"); set.TTL != 120 {
		t.Errorf("TTL = %d, want 120", set.TTL)
	}
	if set := e.fake.RRset("example.test", "v6.example.test", "AAAA"); set.TTL != defaultTTL {
		t.Errorf("default TTL = %d, want %d", set.TTL, defaultTTL)
	}
	if _, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "bad.example.test", Content: "2001:db8::1"}); err == nil {
		t.Error("an IPv6 address was accepted for an A record")
	}
	if _, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "elsewhere.example.net", Content: "192.0.2.1"}); err == nil {
		t.Error("a name outside the zone was accepted")
	}
}

func TestApexCNAMERefusedWithoutWriting(t *testing.T) {
	e := newEnv(t)
	_, err := e.p.CreateRecord(context.Background(), e.cfg("example.test."), provider.Record{Type: "CNAME", Name: "example.test", Content: "edge.example.net"})
	if err == nil || !strings.Contains(err.Error(), "apex") {
		t.Fatalf("err = %v, want an apex error", err)
	}
	if _, patches := e.fake.Requests(); patches != 0 {
		t.Errorf("%d PATCH requests sent", patches)
	}
}

// REPLACE overwrites the whole set: values an operator put there must be
// written back unchanged, and removing NurProxy's value must keep them.
func TestOtherValuesOfASetSurvive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.fake.SetRRset("example.test", pdnsfake.RRset{Name: "mail.example.test", Type: "TXT", TTL: 7200, Records: []pdnsfake.Record{
		{Content: `"v=spf1 -all"`}, {Content: `"parked"`, Disabled: true},
	}})
	id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "TXT", Name: "mail.example.test", Content: "token", TTL: 120})
	if err != nil {
		t.Fatal(err)
	}
	set := e.fake.RRset("example.test", "mail.example.test", "TXT")
	if set.TTL != 7200 || len(set.Records) != 3 || set.Records[0].Content != `"v=spf1 -all"` || !set.Records[1].Disabled {
		t.Errorf("after create: %+v", set)
	}
	recs, err := e.p.ListRecords(ctx, e.cfg("example.test."), "mail.example.test", "TXT")
	if err != nil || len(recs) != 2 {
		t.Errorf("ListRecords = %+v, %v; want the two enabled values", recs, err)
	}
	if err := e.p.DeleteRecord(ctx, e.cfg("example.test."), id); err != nil {
		t.Fatal(err)
	}
	set = e.fake.RRset("example.test", "mail.example.test", "TXT")
	if set == nil || set.TTL != 7200 || len(set.Records) != 2 || set.Records[0].Content != `"v=spf1 -all"` || !set.Records[1].Disabled {
		t.Errorf("after delete: %+v", set)
	}
}

func TestDisabledValueIsReenabled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.fake.SetRRset("example.test", pdnsfake.RRset{Name: "app.example.test", Type: "A", TTL: 300, Records: []pdnsfake.Record{
		{Content: "192.0.2.5", Disabled: true},
	}})
	if recs, _ := e.p.ListRecords(ctx, e.cfg("example.test."), "app.example.test", ""); len(recs) != 0 {
		t.Errorf("disabled value listed: %+v", recs)
	}
	id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "app.example.test", Content: "192.0.2.5"})
	if err != nil {
		t.Fatal(err)
	}
	set := e.fake.RRset("example.test", "app.example.test", "A")
	if len(set.Records) != 1 || set.Records[0].Disabled {
		t.Errorf("set = %+v, want the value enabled once", set)
	}
	if _, err := e.p.GetRecord(ctx, e.cfg("example.test."), id); err != nil {
		t.Errorf("GetRecord: %v", err)
	}
}

func TestPatchTTLKeepsValues(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.1", TTL: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	ttl := 60
	if err := e.p.PatchRecord(ctx, e.cfg("example.test."), id, provider.RecordPatch{TTL: &ttl}); err != nil {
		t.Fatalf("PatchRecord: %v", err)
	}
	set := e.fake.RRset("example.test", "a.example.test", "A")
	if set.TTL != 60 || len(set.Records) != 2 {
		t.Errorf("set = %+v, want TTL 60 and both values", set)
	}
	_, before := e.fake.Requests()
	proxied := true
	if err := e.p.PatchRecord(ctx, e.cfg("example.test."), id, provider.RecordPatch{Proxied: &proxied}); err != nil {
		t.Errorf("PatchRecord with only proxied: %v", err)
	}
	if err := e.p.PatchRecord(ctx, e.cfg("example.test."), id, provider.RecordPatch{TTL: &ttl}); err != nil {
		t.Errorf("PatchRecord with the same TTL: %v", err)
	}
	if _, after := e.fake.Requests(); after != before {
		t.Errorf("a patch that changes nothing was written")
	}
}

func TestUpdateToAValueAlreadyInTheSet(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	if err := e.p.UpdateRecord(ctx, e.cfg("example.test."), id, provider.Record{Type: "A", Name: "a.example.test", Content: "192.0.2.2"}); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	set := e.fake.RRset("example.test", "a.example.test", "A")
	if len(set.Records) != 1 || set.Records[0].Content != "192.0.2.2" {
		t.Errorf("set = %+v, want only 192.0.2.2", set)
	}
}

func TestMissingRecordIsNotFound(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id := rrset.ID{Type: "A", Name: "gone.example.test", Content: "192.0.2.9"}.String()
	content := "192.0.2.10"
	if err := e.p.PatchRecord(ctx, e.cfg("example.test."), id, provider.RecordPatch{Content: &content}); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("PatchRecord = %v, want ErrRecordNotFound", err)
	}
	if _, err := e.p.GetRecord(ctx, e.cfg("example.test."), id); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("GetRecord = %v, want ErrRecordNotFound", err)
	}
	if err := e.p.DeleteRecord(ctx, e.cfg("example.test."), id); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("DeleteRecord = %v, want ErrRecordNotFound", err)
	}
	// A missing zone is not a missing record.
	if err := e.p.DeleteRecord(ctx, e.cfg("other.test."), rrset.ID{Type: "A", Name: "a.other.test", Content: "192.0.2.1"}.String()); err == nil || errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("DeleteRecord in a missing zone = %v, want a real error", err)
	}
}

func TestUpdateMovesToAnotherName(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "CNAME", Name: "old.example.test", Content: "edge.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.p.UpdateRecord(ctx, e.cfg("example.test."), id, provider.Record{Type: "CNAME", Name: "new.example.test", Content: "edge.example.test"}); err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if e.fake.RRset("example.test", "old.example.test", "CNAME") != nil {
		t.Error("old name still has the CNAME")
	}
	if set := e.fake.RRset("example.test", "new.example.test", "CNAME"); set == nil || set.Records[0].Content != "edge.example.test." {
		t.Errorf("new set = %+v", set)
	}
}

func TestConcurrentTXTValuesBothSurvive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := e.p.CreateRecord(ctx, e.cfg("example.test."), provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: fmt.Sprintf("token-%d", i), TTL: 120})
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
	if n := len(e.fake.RRset("example.test", "_acme-challenge.example.test", "TXT").Records); n != 8 {
		t.Errorf("%d TXT values stored, want 8", n)
	}
}

func TestErrorsAreReadableAndKeepTheKeyOut(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"validation", http.StatusUnprocessableEntity, `{"error":"RRset x.example.test. IN A: bad","errors":["first","second"]}`, "refused the change (422): RRset x.example.test. IN A: bad; first; second"},
		{"server error", http.StatusInternalServerError, `{"error":"backend down"}`, "server error (500): backend down"},
		{"key echoed", http.StatusBadRequest, `{"error":"bad key ` + testKey + `"}`, "[api key]"},
		{"plain text", http.StatusForbidden, "denied", "access denied (403): denied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			t.Cleanup(srv.Close)
			p := &Provider{client: srv.Client()}
			raw, _ := json.Marshal(map[string]string{"api_url": srv.URL, "api_key": testKey, "zone_id": "example.test."})
			_, err := p.CreateRecord(context.Background(), raw, provider.Record{Type: "A", Name: "x.example.test", Content: "192.0.2.1"})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Errorf("error contains the key: %v", err)
			}
		})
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
		`"x"   "y"   "z"`: "xyz",
	}
	for in, want := range cases {
		if got := unquoteTXT(in); got != want {
			t.Errorf("unquoteTXT(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var reached sync.Map
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(r.Method+" "+r.Header.Get("X-API-Key"), true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(target.Close)
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+r.URL.Path+"?token=secret-query", status)
			}))
			t.Cleanup(front.Close)
			p := &Provider{client: front.Client()}
			raw, _ := json.Marshal(map[string]string{"api_url": front.URL, "api_key": testKey, "zone_id": "example.test."})
			ctx := context.Background()

			err := p.ValidateConfig(ctx, raw)
			if err == nil || !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), target.URL) {
				t.Errorf("ValidateConfig err = %v", err)
			}
			_, err = p.CreateRecord(ctx, raw, provider.Record{Type: "TXT", Name: "_acme-challenge.example.test", Content: "token"})
			if err == nil || !strings.Contains(err.Error(), "redirect") {
				t.Fatalf("CreateRecord err = %v", err)
			}
			if strings.Contains(err.Error(), "secret-query") || strings.Contains(err.Error(), testKey) {
				t.Errorf("error leaks query or key: %v", err)
			}
			if (&Provider{}).httpClient().CheckRedirect == nil {
				t.Error("default client follows redirects")
			}
		})
	}
	reached.Range(func(k, _ any) bool {
		t.Errorf("redirect target was reached: %v", k)
		return true
	})
}

// The address a redirect error suggests must work when pasted into api_url:
// it ends before /api/v1, so apiRoot does not stack a second API path on it.
func TestRedirectErrorSuggestsUsableAPIURL(t *testing.T) {
	cases := []struct{ location, want string }{
		{"https://ns1.example.test:8081/api/v1/servers/localhost", "https://ns1.example.test:8081"},
		{"https://ns1.example.test/pdns/api/v1/servers/localhost/zones/example.test.?x=1", "https://ns1.example.test/pdns"},
		{"https://ns1.example.test/pdns/api/v1", "https://ns1.example.test/pdns"},
		{"https://ns1.example.test/login", "https://ns1.example.test"},
		{"https://ns1.example.test/apiv1/x", "https://ns1.example.test"},
	}
	for _, tc := range cases {
		t.Run(tc.location, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: http.StatusMovedPermanently,
				Header:     http.Header{"Location": {tc.location}},
				Request:    httptest.NewRequest(http.MethodGet, "http://ns1.example.test:8081/api/v1/servers/localhost", nil),
			}
			msg := redirectError(resp, "http://ns1.example.test:8081").Error()
			if !strings.Contains(msg, " to "+tc.want+";") {
				t.Fatalf("error = %q, want suggested address %q", msg, tc.want)
			}
			if strings.Contains(msg, "/servers/") || strings.Contains(msg, "x=1") {
				t.Errorf("suggestion keeps API path or query: %q", msg)
			}
			root, err := apiRoot(tc.want)
			if err != nil || strings.Count(root, "/api/v1") != 1 {
				t.Errorf("apiRoot(%q) = %q, %v", tc.want, root, err)
			}
		})
	}
}

// TestForeignRecordsCanBeListedAndDeleted: a takeover has to see and remove
// what the operator wrote, also a TXT value split differently.
func TestForeignRecordsCanBeListedAndDeleted(t *testing.T) {
	e := newEnv(t)
	ctx, c := context.Background(), e.cfg("example.test.")
	values := map[string]string{"MX": "10 mx.example.test.", "CAA": `0 issue "ca.example.net"`, "TXT": `"v=DKIM1; " "p=abc"`}
	for typ, v := range values {
		e.fake.SetRRset("example.test", pdnsfake.RRset{Name: "mail.example.test", Type: typ, TTL: 300, Records: []pdnsfake.Record{{Content: v}}})
	}
	recs, err := e.p.ListRecords(ctx, c, "mail.example.test", "")
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListRecords = %+v, %v, want 3 records", recs, err)
	}
	for _, rec := range recs {
		if err := e.p.DeleteRecord(ctx, c, rec.ID); err != nil {
			t.Errorf("DeleteRecord %s: %v", rec.Type, err)
		}
	}
	for typ := range values {
		if left := e.fake.RRset("example.test", "mail.example.test", typ); left != nil {
			t.Errorf("%s left at the server: %+v", typ, left)
		}
	}
}
