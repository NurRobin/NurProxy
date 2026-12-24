package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// zoneCheckStub is a DNS provider whose validation answers by zone name, so
// the write test on zone creation can be driven without a DNS server. It
// records the zone_id of every ValidateConfig call.
type zoneCheckStub struct {
	id         string
	listsZones bool

	mu    sync.Mutex
	zones []string
	// listed is what ListZones answers; nil makes it fail.
	listed []provider.Zone
	// slow, when set, holds every write test of slow.example until it is
	// done, so concurrent creates overlap the way a slow server makes them.
	slow *sync.WaitGroup
}

func (p *zoneCheckStub) Info() provider.ProviderInfo {
	// Fields and permissions keep TestProviderTypes, which sees every
	// registered type, satisfied.
	return provider.ProviderInfo{
		ID: p.id, Name: p.id, ListsZones: p.listsZones,
		ConfigFields: []provider.ConfigField{{Key: "server", Label: "Server", Required: true}},
		Permissions:  []string{"update the zone"},
	}
}
func (p *zoneCheckStub) ConfigSchema() json.RawMessage { return json.RawMessage(`{}`) }

func (p *zoneCheckStub) ValidateConfig(_ context.Context, raw json.RawMessage) error {
	var cfg struct {
		Server string `json:"server"`
		ZoneID string `json:"zone_id"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	p.mu.Lock()
	p.zones = append(p.zones, cfg.ZoneID)
	slow := p.slow
	p.mu.Unlock()
	if cfg.ZoneID == "slow.example" && slow != nil {
		slow.Done()
		done := make(chan struct{})
		go func() { slow.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return errors.New("stub: the other write test never came")
		}
	}
	if cfg.Server != "dns.invalid" {
		return errors.New("stub: stored config was not passed on")
	}
	switch cfg.ZoneID {
	case "refused.example":
		return errors.New("stub: dns.invalid refused the update of _nurproxy-check.refused.example (REFUSED)")
	case "broken.example":
		return errors.New("stub: dns.invalid is not authoritative for zone broken.example (NOTAUTH)")
	}
	return nil
}

func (p *zoneCheckStub) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.zones...)
}

func (p *zoneCheckStub) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.zones = nil
	p.slow = nil
	p.listed = nil
}

func (p *zoneCheckStub) ListZones(context.Context, json.RawMessage) ([]provider.Zone, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listed == nil {
		return nil, errors.New("stub: no zone listing")
	}
	return p.listed, nil
}
func (p *zoneCheckStub) CreateRecord(context.Context, json.RawMessage, provider.Record) (string, error) {
	return "", errors.New("stub: no records")
}
func (p *zoneCheckStub) UpdateRecord(context.Context, json.RawMessage, string, provider.Record) error {
	return errors.New("stub: no records")
}
func (p *zoneCheckStub) DeleteRecord(context.Context, json.RawMessage, string) error {
	return errors.New("stub: no records")
}
func (p *zoneCheckStub) GetRecord(context.Context, json.RawMessage, string) (*provider.Record, error) {
	return nil, errors.New("stub: no records")
}
func (p *zoneCheckStub) ListRecords(context.Context, json.RawMessage, string, string) ([]provider.Record, error) {
	return nil, errors.New("stub: no records")
}

var (
	manualStub  = &zoneCheckStub{id: "test-manual-zones"}
	listingStub = &zoneCheckStub{id: "test-listing-zones", listsZones: true}
)

func init() {
	provider.Register(manualStub)
	provider.Register(listingStub)
}

// TestCreateZone_manualZoneWriteTest checks that a zone typed in for a
// provider that cannot list zones is only stored once the provider's write
// test passes for that zone, and that the refusal reaches the operator.
func TestCreateZone_manualZoneWriteTest(t *testing.T) {
	tests := []struct {
		name       string
		provider   *zoneCheckStub
		dryRun     bool
		batch      []string // zones of a batch request; empty for a single create
		zone       string
		wantCode   int
		wantMsg    []string
		notMsg     []string
		wantChecks []string
	}{
		{name: "write test passes", provider: manualStub, zone: "ok.example",
			wantCode: http.StatusCreated, wantChecks: []string{"ok.example"}},
		{name: "refused gets the zone cache hint", provider: manualStub, zone: "Refused.Example.",
			wantCode: http.StatusBadRequest, wantMsg: []string{"refused.example", "REFUSED", "zone-cache-refresh-interval", "300 seconds"},
			notMsg:     []string{"TSIG"},
			wantChecks: []string{"refused.example"}},
		{name: "other failure has no REFUSED hint", provider: manualStub, zone: "broken.example",
			wantCode: http.StatusBadRequest, wantMsg: []string{"broken.example", "NOTAUTH"}, notMsg: []string{"zone-cache-refresh-interval"},
			wantChecks: []string{"broken.example"}},
		{name: "batch stores nothing when one zone is refused", provider: manualStub, batch: []string{"ok.example", "refused.example"},
			wantCode: http.StatusBadRequest, wantMsg: []string{"refused.example", "REFUSED"},
			wantChecks: []string{"ok.example", "refused.example"}},
		{name: "batch write test passes", provider: manualStub, batch: []string{"ok.example", "other.example"},
			wantCode: http.StatusCreated, wantChecks: []string{"ok.example", "other.example"}},
		{name: "DNS dry-run does not reach the provider", provider: manualStub, dryRun: true, zone: "refused.example",
			wantCode: http.StatusCreated},
		{name: "provider that lists zones is not write-tested", provider: listingStub, zone: "refused.example",
			wantCode: http.StatusCreated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			srv.dnsDryRun = tc.dryRun
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			if err := database.CreateProvider(&models.Provider{ID: "prov", Type: tc.provider.id, Name: "dns", Config: `{"server":"dns.invalid"}`}); err != nil {
				t.Fatal(err)
			}
			manualStub.reset()
			listingStub.reset()
			listingStub.listed = []provider.Zone{{ID: "id-1", Name: "refused.example"}}

			var code int
			var body string
			if len(tc.batch) > 0 {
				zones := []map[string]string{}
				for _, z := range tc.batch {
					zones = append(zones, map[string]string{"name": z})
				}
				w := doRequest(t, handler, http.MethodPost, "/api/v1/zones/batch", map[string]any{"provider_id": "prov", "zones": zones}, cookie)
				code, body = w.Code, w.Body.String()
			} else {
				w := doRequest(t, handler, http.MethodPost, "/api/v1/zones", map[string]any{"provider_id": "prov", "name": tc.zone}, cookie)
				code, body = w.Code, w.Body.String()
			}
			if code != tc.wantCode {
				t.Fatalf("status = %d %s, want %d", code, body, tc.wantCode)
			}
			for _, m := range tc.wantMsg {
				if !strings.Contains(body, m) {
					t.Errorf("answer %s does not contain %q", body, m)
				}
			}
			for _, m := range tc.notMsg {
				if strings.Contains(body, m) {
					t.Errorf("answer %s contains %q", body, m)
				}
			}
			if got := tc.provider.calls(); strings.Join(got, ",") != strings.Join(tc.wantChecks, ",") {
				t.Errorf("write tests for zones %v, want %v", got, tc.wantChecks)
			}
			zones, err := database.ListZones()
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantCode != http.StatusCreated && len(zones) != 0 {
				t.Errorf("a refused create stored zones: %+v", zones)
			}
			if tc.wantCode == http.StatusCreated && len(zones) == 0 {
				t.Error("no zone stored")
			}
		})
	}
}

// TestCreateZone_existingManualZoneIsNotRetested checks that asking for a
// zone that is already there answers "existing" without a new write test.
func TestCreateZone_existingManualZoneIsNotRetested(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	if err := database.CreateProvider(&models.Provider{ID: "prov", Type: manualStub.id, Name: "dns", Config: `{"server":"dns.invalid"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "z1", ProviderID: "prov", ExternalID: "refused.example", Name: "refused.example"}); err != nil {
		t.Fatal(err)
	}
	manualStub.reset()
	w := doRequest(t, handler, http.MethodPost, "/api/v1/zones", map[string]any{"provider_id": "prov", "name": "refused.example"}, cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"existing":true`) {
		t.Fatalf("status = %d %s, want the existing zone", w.Code, w.Body.String())
	}
	if got := manualStub.calls(); len(got) != 0 {
		t.Errorf("write tests for %v, want none", got)
	}
}

// TestCreateZone_concurrentManualCreatesStoreOneZone checks that two creates
// of the same new zone whose write tests overlap store it once: the second
// one to finish finds the first one's row and answers "existing".
func TestCreateZone_concurrentManualCreatesStoreOneZone(t *testing.T) {
	for _, path := range []string{"/api/v1/zones", "/api/v1/zones/batch"} {
		t.Run(path, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			if err := database.CreateProvider(&models.Provider{ID: "prov", Type: manualStub.id, Name: "dns", Config: `{"server":"dns.invalid"}`}); err != nil {
				t.Fatal(err)
			}
			manualStub.reset()
			var slow sync.WaitGroup
			slow.Add(2)
			manualStub.mu.Lock()
			manualStub.slow = &slow
			manualStub.mu.Unlock()
			defer manualStub.reset()

			body := map[string]any{"provider_id": "prov", "name": "slow.example"}
			if strings.HasSuffix(path, "/batch") {
				body = map[string]any{"provider_id": "prov", "zones": []map[string]string{{"name": "slow.example"}}}
			}
			codes := make([]int, 2)
			var wg sync.WaitGroup
			for i := range codes {
				wg.Add(1)
				go func() {
					defer wg.Done()
					codes[i] = doRequest(t, handler, http.MethodPost, path, body, cookie).Code
				}()
			}
			wg.Wait()
			for _, c := range codes {
				if c >= 300 {
					t.Fatalf("status codes %v, want both to succeed", codes)
				}
			}
			zones, err := database.ListZones()
			if err != nil {
				t.Fatal(err)
			}
			if len(zones) != 1 {
				t.Errorf("stored %d zones, want 1: %+v", len(zones), zones)
			}
		})
	}
}
