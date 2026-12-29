// Package fakedns is an in-memory DNS provider with the capabilities of a
// plain authoritative server: no zone listing, no proxy mode, no CNAME at the
// zone apex, record sets instead of record IDs. Tests use it, and the
// orchestrator registers it in DNS dry-run so the dashboard can be tried with
// a provider that is not Cloudflare. It is never registered otherwise.
package fakedns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

// ID is the provider type the fake registers under.
const ID = "fakedns"

// RejectedSecret is the secret ValidateConfig turns down, so a failing
// "Test connection" can be tried in the sandbox.
const RejectedSecret = "wrong"

type config struct {
	Server  string `json:"server"`
	KeyName string `json:"key_name"`
	Secret  string `json:"secret"`
	ZoneID  string `json:"zone_id"`
}

type value struct {
	content string
	ttl     int
}

// Provider keeps its records per zone, as record sets keyed by type and name.
type Provider struct {
	mu    sync.Mutex
	zones map[string]map[string][]value // zone -> "TYPE|name" -> values
}

// New returns an empty fake.
func New() *Provider { return &Provider{zones: map[string]map[string][]value{}} }

var registerOnce sync.Once

// Register adds the fake to the provider registry. Calling it again does
// nothing.
func Register() {
	registerOnce.Do(func() { provider.Register(New()) })
}

func (p *Provider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{
		ID:          ID,
		Name:        "Fake DNS (sandbox)",
		Description: "In-memory DNS server with limited capabilities, only available in dry-run",
		RecordTypes: []string{"A", "AAAA", "CNAME", "TXT"},
		ConfigFields: []provider.ConfigField{
			{Key: "server", Label: "Server", Required: true, Help: "Host and port of the primary name server", Placeholder: "ns1.example.net:53"},
			{Key: "key_name", Label: "Key name", Required: true, Placeholder: "nurproxy."},
			{Key: "secret", Label: "Key secret", Secret: true, Required: true, Help: `Any value works except "` + RejectedSecret + `"`},
		},
		Permissions: []string{
			"Update rights for every zone NurProxy should manage",
			"A, AAAA, CNAME and TXT records below the zone apex, A and AAAA also on it",
		},
		PropagationTimeout: 2 * time.Minute,
	}
}

// Offline tells the dry-run wrapper that this provider makes no network
// calls, so its ValidateConfig runs there too.
func (p *Provider) Offline() {}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"server": {"type": "string", "description": "Host and port of the primary name server"},
			"key_name": {"type": "string", "description": "Name of the update key"},
			"secret": {"type": "string", "description": "Secret of the update key"},
			"zone_id": {"type": "string", "description": "Zone name, set per zone"}
		},
		"required": ["server", "key_name", "secret"]
	}`)
}

func parse(raw json.RawMessage) (config, error) {
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("fakedns: invalid config: %w", err)
	}
	return c, nil
}

func (p *Provider) ValidateConfig(_ context.Context, raw json.RawMessage) error {
	if err := provider.CheckRequiredConfig(p.Info(), raw); err != nil {
		return fmt.Errorf("fakedns: %w", err)
	}
	c, err := parse(raw)
	if err != nil {
		return err
	}
	if c.Secret == RejectedSecret {
		return errors.New("fakedns: the server rejected the key")
	}
	return nil
}

// ListZones is not supported: zones are entered by hand.
func (p *Provider) ListZones(context.Context, json.RawMessage) ([]provider.Zone, error) {
	return nil, errors.New("fakedns: zones cannot be listed, enter them by hand")
}

func (p *Provider) zone(raw json.RawMessage) (string, map[string][]value, error) {
	c, err := parse(raw)
	if err != nil {
		return "", nil, err
	}
	if c.ZoneID == "" {
		return "", nil, errors.New("fakedns: zone_id is required")
	}
	zone := rrset.CanonicalName(c.ZoneID)
	if p.zones[zone] == nil {
		p.zones[zone] = map[string][]value{}
	}
	return zone, p.zones[zone], nil
}

func setKey(typ, name string) string { return strings.ToUpper(typ) + "|" + rrset.CanonicalName(name) }

func (p *Provider) CreateRecord(_ context.Context, raw json.RawMessage, r provider.Record) (string, error) {
	if r.Proxied {
		return "", errors.New("fakedns: records cannot be proxied")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	zone, sets, err := p.zone(raw)
	if err != nil {
		return "", err
	}
	name := rrset.CanonicalName(r.Name)
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		return "", fmt.Errorf("fakedns: %s is not in zone %s", name, zone)
	}
	typ := strings.ToUpper(r.Type)
	if typ == "CNAME" && name == zone {
		return "", fmt.Errorf("fakedns: a CNAME is not allowed at the zone apex %s", zone)
	}
	for k, vals := range sets {
		other, otherName, _ := strings.Cut(k, "|")
		if otherName != name || len(vals) == 0 || other == typ {
			continue
		}
		if typ == "CNAME" || other == "CNAME" {
			return "", fmt.Errorf("fakedns: %s already has a %s record, a CNAME cannot share the name", name, other)
		}
	}
	key := setKey(typ, name)
	if typ == "CNAME" && len(sets[key]) > 0 {
		return "", fmt.Errorf("fakedns: %s already has a CNAME", name)
	}
	id := rrset.ID{Type: typ, Name: name, Content: r.Content}
	for _, v := range sets[key] {
		if v.content == r.Content {
			return id.String(), nil
		}
	}
	sets[key] = append(sets[key], value{content: r.Content, ttl: r.TTL})
	return id.String(), nil
}

// find returns the zone's sets and the index of the value id names.
func (p *Provider) find(raw json.RawMessage, recordID string) (map[string][]value, rrset.ID, int, error) {
	id, err := rrset.Parse(recordID)
	if err != nil {
		return nil, id, -1, fmt.Errorf("%w: %v", provider.ErrRecordNotFound, err)
	}
	_, sets, err := p.zone(raw)
	if err != nil {
		return nil, id, -1, err
	}
	for i, v := range sets[setKey(id.Type, id.Name)] {
		if v.content == id.Content {
			return sets, id, i, nil
		}
	}
	return sets, id, -1, fmt.Errorf("%w: fakedns: %s", provider.ErrRecordNotFound, recordID)
}

func (p *Provider) UpdateRecord(ctx context.Context, raw json.RawMessage, recordID string, r provider.Record) error {
	p.mu.Lock()
	sets, id, i, err := p.find(raw, recordID)
	var old value
	key := setKey(id.Type, id.Name)
	if err == nil {
		old = sets[key][i]
		sets[key] = append(sets[key][:i], sets[key][i+1:]...)
	}
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if _, err := p.CreateRecord(ctx, raw, r); err != nil {
		p.mu.Lock()
		sets[key] = append(sets[key], old)
		p.mu.Unlock()
		return err
	}
	return nil
}

func (p *Provider) DeleteRecord(_ context.Context, raw json.RawMessage, recordID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	sets, id, i, err := p.find(raw, recordID)
	if err != nil {
		return err
	}
	key := setKey(id.Type, id.Name)
	sets[key] = append(sets[key][:i], sets[key][i+1:]...)
	return nil
}

func (p *Provider) GetRecord(_ context.Context, raw json.RawMessage, recordID string) (*provider.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sets, id, i, err := p.find(raw, recordID)
	if err != nil {
		return nil, err
	}
	v := sets[setKey(id.Type, id.Name)][i]
	return &provider.Record{ID: recordID, Type: id.Type, Name: id.Name, Content: v.content, TTL: v.ttl}, nil
}

func (p *Provider) ListRecords(_ context.Context, raw json.RawMessage, name, recordType string) ([]provider.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, sets, err := p.zone(raw)
	if err != nil {
		return nil, err
	}
	want := rrset.CanonicalName(name)
	var out []provider.Record
	for k, vals := range sets {
		typ, n, _ := strings.Cut(k, "|")
		if (want != "" && n != want) || (recordType != "" && !strings.EqualFold(typ, recordType)) {
			continue
		}
		for _, v := range vals {
			out = append(out, provider.Record{
				ID: rrset.ID{Type: typ, Name: n, Content: v.content}.String(), Type: typ, Name: n, Content: v.content, TTL: v.ttl,
			})
		}
	}
	return out, nil
}
