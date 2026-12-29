package rfc2136

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
	"github.com/NurRobin/NurProxy/internal/provider/rfc2136/rfc2136test"
)

const zone = "example.test"

type fixture struct {
	srv    *rfc2136test.Server
	secret string
}

// newFixture starts a server for zone with a writing key "nurproxy" and a
// read-only key "reader".
func newFixture(t *testing.T) *fixture {
	t.Helper()
	srv := rfc2136test.New(zone)
	f := &fixture{srv: srv, secret: rfc2136test.NewSecret()}
	srv.AddKey("nurproxy", f.secret, false)
	srv.AddKey("reader", f.secret, true)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return f
}

func (f *fixture) config(t *testing.T, override map[string]any) json.RawMessage {
	t.Helper()
	cfg := map[string]any{
		"server":        f.srv.Addr(),
		"tsig_key_name": "nurproxy",
		"tsig_secret":   f.secret,
		"zone_id":       zone,
	}
	for k, v := range override {
		if v == nil {
			delete(cfg, k)
			continue
		}
		cfg[k] = v
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestContract(t *testing.T) {
	f := newFixture(t)
	providertest.Run(t, New(), providertest.Options{
		Config:        f.config(t, nil),
		Zone:          zone,
		CNAMEConflict: true,
	})
}

func TestRegistered(t *testing.T) {
	p, err := provider.Get(ID)
	if err != nil {
		t.Fatal(err)
	}
	info := p.Info()
	if info.ListsZones || info.ApexCNAME || info.SupportsProxied {
		t.Errorf("Info = %+v, want no zone listing, no apex CNAME, no proxy", info)
	}
	if info.PropagationTimeout < 2*time.Minute {
		t.Errorf("PropagationTimeout = %v, too short for a hidden primary", info.PropagationTimeout)
	}
	for _, f := range info.ConfigFields {
		if f.Key == "tsig_secret" && !f.Secret {
			t.Error("tsig_secret is not marked secret")
		}
	}
}

func TestParseConfig(t *testing.T) {
	secret := rfc2136test.NewSecret()
	tests := []struct {
		name    string
		cfg     map[string]any
		wantErr string
		check   func(t *testing.T, c *config)
	}{
		{"defaults", map[string]any{"server": "ns1.example.net", "tsig_key_name": "NurProxy", "tsig_secret": secret}, "", func(t *testing.T, c *config) {
			if c.server != "ns1.example.net:53" || c.keyName != "nurproxy." || c.algorithm != "hmac-sha256." || c.defaultTTL != defaultTTL {
				t.Errorf("config = %+v", c)
			}
		}},
		{"IPv6 server without port", map[string]any{"server": "[2001:db8::53]", "tsig_key_name": "k", "tsig_secret": secret}, "", func(t *testing.T, c *config) {
			if c.server != "[2001:db8::53]:53" {
				t.Errorf("server = %q", c.server)
			}
		}},
		{"short algorithm name and TTL as string", map[string]any{"server": "127.0.0.1:5353", "tsig_key_name": "k", "tsig_secret": secret, "tsig_algorithm": "SHA512", "default_ttl": "60"}, "", func(t *testing.T, c *config) {
			if c.algorithm != "hmac-sha512." || c.defaultTTL != 60 {
				t.Errorf("config = %+v", c)
			}
		}},
		{"zone is normalised", map[string]any{"server": "h:53", "tsig_key_name": "k", "tsig_secret": secret, "zone_id": "Example.Test"}, "", func(t *testing.T, c *config) {
			if c.zone != "example.test." {
				t.Errorf("zone = %q", c.zone)
			}
		}},
		{"missing server", map[string]any{"tsig_key_name": "k", "tsig_secret": secret}, "server is required", nil},
		{"bad port", map[string]any{"server": "h:99999", "tsig_key_name": "k", "tsig_secret": secret}, "invalid port", nil},
		{"unknown algorithm", map[string]any{"server": "h", "tsig_key_name": "k", "tsig_secret": secret, "tsig_algorithm": "hmac-md5"}, "unsupported TSIG algorithm", nil},
		{"secret not base64", map[string]any{"server": "h", "tsig_key_name": "k", "tsig_secret": "not*base64*secret"}, "not valid base64", nil},
		{"TTL out of range", map[string]any{"server": "h", "tsig_key_name": "k", "tsig_secret": secret, "default_ttl": 0}, "default TTL", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, _ := json.Marshal(tt.cfg)
			c, err := parseConfig(raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if s, _ := tt.cfg["tsig_secret"].(string); s != "" && strings.Contains(err.Error(), s) {
					t.Errorf("error contains the secret: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, c)
		})
	}
}

// TestErrorsAreClearAndSecretFree checks that every way a key can fail gives
// a message naming the cause, and that no message carries a secret.
func TestErrorsAreClearAndSecretFree(t *testing.T) {
	f := newFixture(t)
	wrong := rfc2136test.NewSecret()
	rec := provider.Record{Type: "A", Name: "app." + zone, Content: "192.0.2.1"}
	tests := []struct {
		name     string
		override map[string]any
		clock    time.Duration
		want     string
	}{
		{"wrong secret", map[string]any{"tsig_secret": wrong}, 0, "BADSIG"},
		{"unknown key", map[string]any{"tsig_key_name": "nobody"}, 0, "BADKEY"},
		{"clock off by an hour", nil, -time.Hour, "BADTIME"},
		{"key without update rights", map[string]any{"tsig_key_name": "reader"}, 0, "may update the zone"},
		{"zone the server does not serve", map[string]any{"zone_id": "other.test"}, 0, "NOTAUTH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := New()
			if tt.clock != 0 {
				p.now = func() time.Time { return time.Now().Add(tt.clock) }
			}
			cfg := f.config(t, tt.override)
			r := rec
			if z, ok := tt.override["zone_id"].(string); ok {
				r.Name = "app." + z
			}
			_, err := p.CreateRecord(context.Background(), cfg, r)
			if err == nil {
				t.Fatal("CreateRecord succeeded")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %s", err, tt.want)
			}
			for _, s := range []string{f.secret, wrong} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error contains a secret: %v", err)
				}
			}
			if len(f.srv.Lookup(r.Name, "A")) != 0 {
				t.Error("a failed create left a record behind")
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	f := newFixture(t)
	p := New()
	ctx := context.Background()

	if err := p.ValidateConfig(ctx, f.config(t, map[string]any{"zone_id": nil})); err != nil {
		t.Errorf("without zone: %v", err)
	}
	if err := p.ValidateConfig(ctx, f.config(t, map[string]any{"zone_id": nil, "tsig_secret": rfc2136test.NewSecret()})); err == nil || !strings.Contains(err.Error(), "BADSIG") {
		t.Errorf("wrong secret without zone: err = %v, want BADSIG", err)
	}

	if err := p.ValidateConfig(ctx, f.config(t, nil)); err != nil {
		t.Fatalf("with zone: %v", err)
	}
	h := f.srv.History()
	if len(h) != 2 || h[0].Op != "add" || h[1].Op != "del" || !strings.HasPrefix(h[0].RR, checkLabel+"."+zone+" TXT") {
		t.Errorf("history = %+v, want the check record added and removed", h)
	}
	if got := f.srv.Lookup(checkLabel+"."+zone, "TXT"); len(got) != 0 {
		t.Errorf("check record left behind: %v", got)
	}
	if err := p.ValidateConfig(ctx, f.config(t, map[string]any{"tsig_key_name": "reader"})); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Errorf("read-only key: err = %v, want a refusal", err)
	}
}

// TestValidateConfigRemovesCheckRecordWhenTheWriteFails covers a write
// whose answer is lost: the server has the check record, the client sees an
// error, and the record must not stay in the zone.
func TestValidateConfigRemovesCheckRecordWhenTheWriteFails(t *testing.T) {
	f := newFixture(t)
	f.srv.DropUpdateReplies(1)
	if err := New().ValidateConfig(context.Background(), f.config(t, nil)); err == nil {
		t.Fatal("ValidateConfig succeeded although the write was not answered")
	}
	if got := f.srv.Lookup(checkLabel+"."+zone, "TXT"); len(got) != 0 {
		t.Errorf("check record left behind: %v", got)
	}
	h := f.srv.History()
	if len(h) != 2 || h[0].Op != "add" || h[1].Op != "del" {
		t.Errorf("history = %+v, want the check record added and removed", h)
	}
}

func TestRecords(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		run  func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server)
	}{
		{"A next to a CNAME is refused", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			if _, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "CNAME", Name: "www." + zone, Content: "edge." + zone}); err != nil {
				t.Fatal(err)
			}
			_, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "A", Name: "www." + zone, Content: "192.0.2.1"})
			if err == nil || !strings.Contains(err.Error(), "YXRRSET") {
				t.Fatalf("err = %v, want YXRRSET", err)
			}
		}},
		{"CNAME at the apex is refused before anything is sent", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			_, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "CNAME", Name: zone, Content: "edge.example.net"})
			if err == nil || !strings.Contains(err.Error(), "apex") {
				t.Fatalf("err = %v, want an apex refusal", err)
			}
			if len(srv.History()) != 0 {
				t.Errorf("history = %v, want nothing sent", srv.History())
			}
		}},
		{"list without type finds every type once", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			for _, r := range []provider.Record{
				{Type: "A", Name: "dual." + zone, Content: "192.0.2.5"},
				{Type: "AAAA", Name: "dual." + zone, Content: "2001:db8:0::5"},
				{Type: "CNAME", Name: "alias." + zone, Content: "Dual." + zone + "."},
			} {
				if _, err := p.CreateRecord(ctx, cfg, r); err != nil {
					t.Fatal(err)
				}
			}
			recs, err := p.ListRecords(ctx, cfg, "dual."+zone, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 2 || recs[0].Type != "A" || recs[1].Type != "AAAA" || recs[1].Content != "2001:db8::5" {
				t.Errorf("dual = %+v", recs)
			}
			recs, err = p.ListRecords(ctx, cfg, "alias."+zone, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 1 || recs[0].Type != "CNAME" || recs[0].Content != "dual."+zone {
				t.Errorf("alias = %+v", recs)
			}
			// A query for A at a CNAME must not report the CNAME as an A.
			if recs, _ := p.ListRecords(ctx, cfg, "alias."+zone, "A"); len(recs) != 0 {
				t.Errorf("A at alias = %+v", recs)
			}
			if recs, _ := p.ListRecords(ctx, cfg, "missing."+zone, ""); len(recs) != 0 {
				t.Errorf("missing = %+v", recs)
			}
		}},
		{"create returns the ID list reports, also for odd spellings", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			id, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "aaaa", Name: "V6." + zone + ".", Content: "2001:DB8:0:0::7"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.GetRecord(ctx, cfg, id)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID != id || got.Content != "2001:db8::7" || got.Name != "v6."+zone {
				t.Errorf("GetRecord = %+v, id %q", got, id)
			}
		}},
		{"long TXT round-trips", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			long := strings.Repeat("x", 300) + "-end"
			id, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "TXT", Name: "long." + zone, Content: long})
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.GetRecord(ctx, cfg, id)
			if err != nil {
				t.Fatal(err)
			}
			if got.Content != long {
				t.Errorf("content length %d, want %d", len(got.Content), len(long))
			}
			if err := p.DeleteRecord(ctx, cfg, id); err != nil {
				t.Fatal(err)
			}
			if _, err := p.GetRecord(ctx, cfg, id); !errors.Is(err, provider.ErrRecordNotFound) {
				t.Errorf("after delete GetRecord err = %v, want ErrRecordNotFound", err)
			}
		}},
		{"update changes one value and keeps the rest of the set", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			name := "_acme-challenge." + zone
			a, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "TXT", Name: name, Content: "one", TTL: 120})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "TXT", Name: name, Content: "two", TTL: 120}); err != nil {
				t.Fatal(err)
			}
			if err := p.UpdateRecord(ctx, cfg, a, provider.Record{Type: "TXT", Name: name, Content: "three", TTL: 120}); err != nil {
				t.Fatal(err)
			}
			if got := srv.Lookup(name, "TXT"); strings.Join(got, ",") != "three,two" {
				t.Errorf("TXT values = %v", got)
			}
		}},
		{"invalid content is refused locally", func(t *testing.T, p *Provider, cfg json.RawMessage, srv *rfc2136test.Server) {
			for _, r := range []provider.Record{
				{Type: "A", Name: "x." + zone, Content: "2001:db8::1"},
				{Type: "AAAA", Name: "x." + zone, Content: "192.0.2.1"},
				{Type: "MX", Name: "x." + zone, Content: "mail." + zone},
				{Type: "A", Name: "x.elsewhere.test", Content: "192.0.2.1"},
			} {
				if _, err := p.CreateRecord(ctx, cfg, r); err == nil {
					t.Errorf("CreateRecord(%+v) succeeded", r)
				}
			}
			if len(srv.History()) != 0 {
				t.Errorf("history = %v, want nothing sent", srv.History())
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			tt.run(t, New(), f.config(t, nil), f.srv)
		})
	}
}

// TestWildcardAnswersAreNotRecords: a server answers from a wildcard for every
// name that does not exist. Only records at the name itself count.
func TestWildcardAnswersAreNotRecords(t *testing.T) {
	f := newFixture(t)
	p, cfg, ctx := New(), f.config(t, nil), context.Background()
	for _, r := range []string{
		"*." + zone + ". 300 IN CNAME edge1." + zone + ".",
		"*.dev." + zone + ". 300 IN A 192.0.2.1",
		"*.dev." + zone + ". 300 IN MX 10 mx." + zone + ".",
		"real." + zone + ". 300 IN CNAME edge1." + zone + ".",
	} {
		if err := f.srv.Seed(r); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name, typ string
		want      int
	}{
		{"app." + zone, "", 0},
		{"app." + zone, "CNAME", 0},
		{"a.b.dev." + zone, "", 0},
		{"a.dev." + zone, "A", 0},
		{"real." + zone, "", 1},
		{"real." + zone, "CNAME", 1},
		{"*." + zone, "", 1},
		{"*.dev." + zone, "", 2},
	} {
		recs, err := p.ListRecords(ctx, cfg, tt.name, tt.typ)
		if err != nil || len(recs) != tt.want {
			t.Errorf("ListRecords(%s, %q) = %+v, %v, want %d records", tt.name, tt.typ, recs, err, tt.want)
		}
	}
	id := recordID("CNAME", "app."+zone, "edge1."+zone)
	if rec, err := p.GetRecord(ctx, cfg, id); !errors.Is(err, provider.ErrRecordNotFound) {
		t.Errorf("GetRecord of a synthesized record = %+v, %v, want ErrRecordNotFound", rec, err)
	}
}

// TestForeignRecordsCanBeListedAndDeleted covers what an operator may have at
// a name that a takeover clears: other types, and TXT values split otherwise
// than NurProxy splits them.
func TestForeignRecordsCanBeListedAndDeleted(t *testing.T) {
	for _, data := range []string{
		"MX 10 Mail." + zone + ".",
		"SRV 1 2 443 host." + zone + ".",
		`CAA 0 issue "ca.example.net"`,
		"NS ns1.example.net.",
		`HTTPS 1 . alpn="h2,h3"`,
		"SSHFP 4 2 123456789abcdef67890123456789abcdef67890123456789abcdef123456789",
		"TYPE65401 \\# 3 016100",
		`TXT "v=DKIM1; " "p=a;b\"c"`,
	} {
		t.Run(strings.Fields(data)[0], func(t *testing.T) {
			f := newFixture(t)
			p, cfg, ctx := New(), f.config(t, nil), context.Background()
			if err := f.srv.Seed("x." + zone + ". 300 IN " + data); err != nil {
				t.Fatal(err)
			}
			recs, err := p.ListRecords(ctx, cfg, "x."+zone, "")
			if err != nil || len(recs) != 1 {
				t.Fatalf("ListRecords = %+v, %v, want one record", recs, err)
			}
			if want := strings.Fields(data)[0]; recs[0].Type != want || recs[0].Content == "" {
				t.Errorf("record = %+v, want type %s with content", recs[0], want)
			}
			if err := p.DeleteRecord(ctx, cfg, recs[0].ID); err != nil {
				t.Fatal(err)
			}
			if _, err := p.CreateRecord(ctx, cfg, provider.Record{Type: "CNAME", Name: "x." + zone, Content: "edge." + zone}); err != nil {
				t.Errorf("the name is not free after the delete: %v", err)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	c := &config{secret: rfc2136test.NewSecret()}
	err := c.redact(errors.New("dial: " + c.secret + " broke"))
	if strings.Contains(err.Error(), c.secret) || !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("redact = %v", err)
	}
	plain := errors.New("plain")
	if c.redact(plain) != plain {
		t.Error("redact changed an error without the secret")
	}
}
