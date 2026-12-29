// Package desec is the DNS provider for deSEC (desec.io), API v1.
//
// deSEC stores record sets (RRsets): one name and type with a list of values
// and one TTL. Records are addressed with rrset IDs, and creating or deleting
// one changes only that value of its set. The API throttles strictly per
// account and per domain; a 429 is waited out when deSEC asks for a short
// pause and otherwise returned as a readable error.
package desec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

const (
	// ID is the provider type.
	ID = "desec"

	defaultBaseURL = "https://desec.io/api/v1"
	// BaseURLEnv points the provider at another API base, for tests against a
	// fake. The token goes there too, so it is only read from the
	// environment and logged as a warning at startup.
	BaseURLEnv = "NP_DNS_API_BASE_DESEC"

	// DefaultMinTTL is deSEC's minimum TTL for a domain unless support has
	// granted a lower one. The domain's own value is read from the API.
	DefaultMinTTL = 3600
	maxTTL        = 86400
	minTTLCache   = time.Hour

	// idleReadsPerDay is half of the 2000 requests per day deSEC allows one
	// account (rate limit "user"); the rest is for changes and DNS-01.
	idleReadsPerDay = 1000

	// writeGap keeps RRset writes on one domain below deSEC's 2/s limit.
	writeGap = 550 * time.Millisecond
	// maxRetryWait is the longest Retry-After the provider waits out itself;
	// longer throttling is returned to the caller as an error.
	maxRetryWait = 20 * time.Second
	maxAttempts  = 4
)

func init() {
	if base := os.Getenv(BaseURLEnv); base != "" {
		log.Printf("WARNING: %s is set: the deSEC provider sends its API token to %s instead of %s. Use this only for tests.", BaseURLEnv, base, defaultBaseURL)
	}
	provider.Register(&Provider{})
}

// Provider implements provider.Provider for deSEC. The zero value talks to
// the real API.
type Provider struct {
	// baseURL, client, sleep and gap are replaced by tests.
	baseURL  string
	client   *http.Client
	sleep    func(context.Context, time.Duration) error
	gap      *time.Duration
	retries  int
	waitCap  time.Duration
	initOnce sync.Once

	mu        sync.Mutex
	minTTL    map[string]cachedTTL   // zone -> minimum TTL
	setLocks  map[string]*sync.Mutex // "zone|sub|TYPE" -> lock around read-modify-write
	lastWrite map[string]time.Time   // zone -> time of the last write
}

type cachedTTL struct {
	ttl     int
	fetched time.Time
}

type config struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
}

// apiRRset is an RRset as the API returns and accepts it.
type apiRRset struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     int      `json:"ttl,omitempty"`
}

type apiDomain struct {
	Name       string `json:"name"`
	MinimumTTL int    `json:"minimum_ttl"`
}

func (p *Provider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{
		ID:          ID,
		Name:        "deSEC",
		Description: "deSEC (desec.io) DNS hosting with DNSSEC, via API v1",
		Website:     "https://desec.io",
		RecordTypes: []string{"A", "AAAA", "CNAME", "TXT"},
		ConfigFields: []provider.ConfigField{
			{Key: "api_token", Label: "API token", Secret: true, Required: true,
				Help: "Create it under Token Management in the deSEC web interface. Stored encrypted."},
		},
		Permissions: []string{
			"A token of the deSEC account that holds the domains; every token can read all domains of its account",
			"Write access to the records of each domain NurProxy manages: either no scoping policy, or a default policy without write access plus one policy per domain with perm_write",
			"No other permission: perm_create_domain, perm_delete_domain and perm_manage_tokens stay off",
		},
		SetupURL:   "https://desec.io/tokens",
		HelpPage:   "desec-token",
		ListsZones: true,
		// deSEC refuses a CNAME at the apex, next to the zone's NS and SOA.
		ApexCNAME: false,
		// Every change is DNSSEC-signed before deSEC publishes it, and DNS-01
		// checks every authoritative server; lego's 60 s is not always enough.
		PropagationTimeout: 5 * time.Minute,
		MinTTL:             DefaultMinTTL,
		IdleReadsPerDay:    idleReadsPerDay,
		FewWrites:          true, // 300 per day and domain
	}
}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"api_token": {
				"type": "string",
				"description": "deSEC API token with write access to the managed domains"
			},
			"zone_id": {
				"type": "string",
				"description": "deSEC domain name, set after zone selection"
			}
		},
		"required": ["api_token"]
	}`)
}

func (p *Provider) ValidateConfig(ctx context.Context, cfg json.RawMessage) error {
	c, err := parseConfig(cfg)
	if err != nil {
		return err
	}
	// Listing domains works for restricted tokens too and proves the token.
	if _, err := p.listDomains(ctx, c.APIToken); err != nil {
		return fmt.Errorf("desec: token check failed: %w", err)
	}
	return nil
}

func (p *Provider) ListZones(ctx context.Context, cfg json.RawMessage) ([]provider.Zone, error) {
	c, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	domains, err := p.listDomains(ctx, c.APIToken)
	if err != nil {
		return nil, err
	}
	zones := make([]provider.Zone, 0, len(domains))
	for _, d := range domains {
		zones = append(zones, provider.Zone{ID: d.Name, Name: d.Name})
		p.rememberMinTTL(d.Name, d.MinimumTTL)
	}
	return zones, nil
}

func (p *Provider) listDomains(ctx context.Context, token string) ([]apiDomain, error) {
	items, err := p.getAll(ctx, token, "/domains/", nil)
	if err != nil {
		return nil, err
	}
	out := make([]apiDomain, 0, len(items))
	for _, raw := range items {
		var d apiDomain
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, fmt.Errorf("desec: decoding domain: %w", err)
		}
		out = append(out, d)
	}
	return out, nil
}

func (p *Provider) CreateRecord(ctx context.Context, cfg json.RawMessage, record provider.Record) (string, error) {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return "", err
	}
	t, err := target(c.ZoneID, record.Type, record.Name)
	if err != nil {
		return "", err
	}
	if t.typ == "CNAME" && t.sub == "" {
		return "", fmt.Errorf("desec: %s is the zone apex, and deSEC cannot put a CNAME there", t.zone)
	}
	value, err := toAPI(t.typ, record.Content)
	if err != nil {
		return "", err
	}
	unlock := p.lockSet(t)
	defer unlock()

	ttl, err := p.effectiveTTL(ctx, c, record.TTL)
	if err != nil {
		return "", err
	}
	set, err := p.getSet(ctx, c.APIToken, t)
	if err != nil {
		return "", err
	}
	// The ID is built from the value as deSEC stores it, so ListRecords
	// gives the same ID back.
	id := t.record(value, ttl).ID
	switch {
	case set == nil:
		err = p.write(ctx, c.APIToken, t, request{method: http.MethodPost, path: t.listPath(),
			body: apiRRset{Subname: t.sub, Type: t.typ, Records: []string{value}, TTL: ttl}})
	case slices.Contains(set.Records, value):
		return id, nil
	default:
		err = p.write(ctx, c.APIToken, t, request{method: http.MethodPatch, path: t.setPath(),
			body: map[string]any{"records": append(slices.Clone(set.Records), value)}})
	}
	if err != nil {
		return "", fmt.Errorf("desec: creating %s %s: %w", t.typ, t.fqdn(), err)
	}
	return id, nil
}

func (p *Provider) UpdateRecord(ctx context.Context, cfg json.RawMessage, recordID string, record provider.Record) error {
	ttl := record.TTL
	return p.replace(ctx, cfg, recordID, &record, &ttl)
}

// PatchRecord changes the value and/or the TTL of one record. The TTL belongs
// to the whole set, as deSEC has no per-value TTL. Proxied has no meaning here.
func (p *Provider) PatchRecord(ctx context.Context, cfg json.RawMessage, recordID string, patch provider.RecordPatch) error {
	if patch.Content == nil && patch.TTL == nil {
		return nil
	}
	old, err := rrset.Parse(recordID)
	if err != nil {
		return fmt.Errorf("desec: %w", err)
	}
	var next *provider.Record
	if patch.Content != nil {
		next = &provider.Record{Type: old.Type, Name: old.Name, Content: *patch.Content}
	}
	return p.replace(ctx, cfg, recordID, next, patch.TTL)
}

// replace swaps the value recordID names for next (nil keeps it) and sets the
// set's TTL to ttl (nil keeps it). A new name or type moves the value to
// another set: the new one is created before the old one is removed.
func (p *Provider) replace(ctx context.Context, cfg json.RawMessage, recordID string, next *provider.Record, ttl *int) error {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return err
	}
	old, err := rrset.Parse(recordID)
	if err != nil {
		return fmt.Errorf("desec: %w", err)
	}
	if next != nil && (!strings.EqualFold(next.Type, old.Type) || rrset.CanonicalName(next.Name) != old.Name) {
		moved := *next
		if ttl != nil {
			moved.TTL = *ttl
		}
		if _, err := p.CreateRecord(ctx, cfg, moved); err != nil {
			return err
		}
		if err := p.DeleteRecord(ctx, cfg, recordID); err != nil && !errors.Is(err, provider.ErrRecordNotFound) {
			return err
		}
		return nil
	}

	t, err := target(c.ZoneID, old.Type, old.Name)
	if err != nil {
		return err
	}
	oldValue, err := toAPI(t.typ, old.Content)
	if err != nil {
		return err
	}
	unlock := p.lockSet(t)
	defer unlock()

	set, err := p.getSet(ctx, c.APIToken, t)
	if err != nil {
		return err
	}
	if set == nil || !slices.Contains(set.Records, oldValue) {
		return fmt.Errorf("%w: desec: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn(), old.Content)
	}
	body := map[string]any{}
	if ttl != nil {
		eff, err := p.effectiveTTL(ctx, c, *ttl)
		if err != nil {
			return err
		}
		if set.TTL != eff {
			body["ttl"] = eff
		}
	}
	if next != nil {
		newValue, err := toAPI(t.typ, next.Content)
		if err != nil {
			return err
		}
		updated := make([]string, 0, len(set.Records))
		for _, v := range set.Records {
			if v != oldValue && v != newValue {
				updated = append(updated, v)
			}
		}
		updated = append(updated, newValue)
		if !sameValues(updated, set.Records) {
			body["records"] = updated
		}
	}
	if len(body) == 0 {
		return nil
	}
	if err := p.write(ctx, c.APIToken, t, request{method: http.MethodPatch, path: t.setPath(), body: body}); err != nil {
		return fmt.Errorf("desec: updating %s %s: %w", t.typ, t.fqdn(), err)
	}
	return nil
}

func (p *Provider) DeleteRecord(ctx context.Context, cfg json.RawMessage, recordID string) error {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return err
	}
	id, err := rrset.Parse(recordID)
	if err != nil {
		return fmt.Errorf("desec: %w", err)
	}
	t, err := target(c.ZoneID, id.Type, id.Name)
	if err != nil {
		return err
	}
	value, err := toAPI(t.typ, id.Content)
	if err != nil {
		return err
	}
	unlock := p.lockSet(t)
	defer unlock()

	set, err := p.getSet(ctx, c.APIToken, t)
	if err != nil {
		return err
	}
	// Compared by meaning: a TXT value NurProxy did not write may be split
	// into other strings than toAPI makes.
	same := func(v string) bool { return v == value || fromAPI(t.typ, v) == fromAPI(t.typ, value) }
	if set == nil || !slices.ContainsFunc(set.Records, same) {
		return fmt.Errorf("%w: desec: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn(), id.Content)
	}
	rest := slices.DeleteFunc(slices.Clone(set.Records), same)
	if len(rest) == 0 {
		err = p.write(ctx, c.APIToken, t, request{method: http.MethodDelete, path: t.setPath()})
	} else {
		err = p.write(ctx, c.APIToken, t, request{method: http.MethodPatch, path: t.setPath(), body: map[string]any{"records": rest}})
	}
	if err != nil {
		return fmt.Errorf("desec: deleting %s %s: %w", t.typ, t.fqdn(), err)
	}
	return nil
}

func (p *Provider) GetRecord(ctx context.Context, cfg json.RawMessage, recordID string) (*provider.Record, error) {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return nil, err
	}
	id, err := rrset.Parse(recordID)
	if err != nil {
		return nil, fmt.Errorf("desec: %w", err)
	}
	t, err := target(c.ZoneID, id.Type, id.Name)
	if err != nil {
		return nil, err
	}
	value, err := toAPI(t.typ, id.Content)
	if err != nil {
		return nil, err
	}
	set, err := p.getSet(ctx, c.APIToken, t)
	if err != nil {
		return nil, err
	}
	if set == nil || !slices.Contains(set.Records, value) {
		return nil, fmt.Errorf("%w: desec: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn(), id.Content)
	}
	rec := t.record(value, set.TTL)
	return &rec, nil
}

func (p *Provider) ListRecords(ctx context.Context, cfg json.RawMessage, name, recordType string) ([]provider.Record, error) {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return nil, err
	}
	var sets []apiRRset
	if recordType != "" {
		t, err := target(c.ZoneID, recordType, name)
		if err != nil {
			return nil, err
		}
		set, err := p.getSet(ctx, c.APIToken, t)
		if err != nil {
			return nil, err
		}
		if set != nil {
			sets = append(sets, *set)
		}
	} else {
		t, err := target(c.ZoneID, "A", name)
		if err != nil {
			return nil, err
		}
		items, err := p.getAll(ctx, c.APIToken, t.listPath(), url.Values{"subname": {t.sub}})
		if err != nil {
			return nil, fmt.Errorf("desec: listing records of %s: %w", t.fqdn(), err)
		}
		for _, raw := range items {
			var s apiRRset
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("desec: decoding RRset: %w", err)
			}
			sets = append(sets, s)
		}
	}
	var out []provider.Record
	for _, s := range sets {
		t, err := target(c.ZoneID, s.Type, name)
		if err != nil {
			return nil, err
		}
		for _, v := range s.Records {
			out = append(out, t.record(v, s.TTL))
		}
	}
	return out, nil
}

// getSet reads one RRset; a missing set is nil, not an error.
func (p *Provider) getSet(ctx context.Context, token string, t setTarget) (*apiRRset, error) {
	var set apiRRset
	err := p.getJSON(ctx, token, t.setPath(), nil, &set)
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("desec: reading %s %s: %w", t.typ, t.fqdn(), err)
	}
	return &set, nil
}

// write sends one RRset write, spaced from the previous write on the same
// domain so a burst (a DNS-01 order for several names) stays under deSEC's
// per-domain limit instead of running into 429s.
func (p *Provider) write(ctx context.Context, token string, t setTarget, req request) error {
	if err := p.spaceWrite(ctx, t.zone); err != nil {
		return err
	}
	_, err := p.do(ctx, token, req)
	return err
}

func (p *Provider) spaceWrite(ctx context.Context, zone string) error {
	gap := writeGap
	if p.gap != nil {
		gap = *p.gap
	}
	p.mu.Lock()
	p.init()
	now := time.Now()
	next := p.lastWrite[zone].Add(gap)
	if next.Before(now) {
		next = now
	}
	p.lastWrite[zone] = next
	p.mu.Unlock()
	if d := time.Until(next); d > 0 {
		return p.wait(ctx, d)
	}
	return nil
}

// effectiveTTL is the TTL to write: the provider default for 0, raised to
// the domain's minimum TTL and capped at deSEC's maximum.
func (p *Provider) effectiveTTL(ctx context.Context, c *config, ttl int) (int, error) {
	if ttl <= 0 {
		ttl = DefaultMinTTL
	}
	minTTL, err := p.domainMinTTL(ctx, c)
	if err != nil {
		return 0, err
	}
	return min(max(ttl, minTTL), maxTTL), nil
}

func (p *Provider) domainMinTTL(ctx context.Context, c *config) (int, error) {
	p.mu.Lock()
	p.init()
	cached, ok := p.minTTL[c.ZoneID]
	p.mu.Unlock()
	if ok && time.Since(cached.fetched) < minTTLCache {
		return cached.ttl, nil
	}
	var d apiDomain
	err := p.getJSON(ctx, c.APIToken, "/domains/"+url.PathEscape(c.ZoneID)+"/", nil, &d)
	if isNotFound(err) {
		return 0, fmt.Errorf("desec: domain %s is not in this token's account", c.ZoneID)
	}
	if err != nil {
		return 0, fmt.Errorf("desec: reading domain %s: %w", c.ZoneID, err)
	}
	p.rememberMinTTL(c.ZoneID, d.MinimumTTL)
	if d.MinimumTTL <= 0 {
		return DefaultMinTTL, nil
	}
	return d.MinimumTTL, nil
}

func (p *Provider) rememberMinTTL(zone string, ttl int) {
	if ttl <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.init()
	p.minTTL[strings.ToLower(zone)] = cachedTTL{ttl: ttl, fetched: time.Now()}
}

// lockSet serializes read-modify-write on one RRset, so two values written at
// once (the TXT values of a wildcard and its apex) do not overwrite each other.
func (p *Provider) lockSet(t setTarget) func() {
	key := t.zone + "|" + t.sub + "|" + t.typ
	p.mu.Lock()
	p.init()
	l, ok := p.setLocks[key]
	if !ok {
		l = &sync.Mutex{}
		p.setLocks[key] = l
	}
	p.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// init allocates the maps; callers hold p.mu.
func (p *Provider) init() {
	p.initOnce.Do(func() {
		p.minTTL = map[string]cachedTTL{}
		p.setLocks = map[string]*sync.Mutex{}
		p.lastWrite = map[string]time.Time{}
	})
}

func (p *Provider) apiBase() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	if base := os.Getenv(BaseURLEnv); base != "" {
		return strings.TrimSuffix(base, "/")
	}
	return defaultBaseURL
}

func (p *Provider) httpClient() *http.Client {
	if p.client != nil {
		return p.client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p *Provider) attempts() int {
	if p.retries > 0 {
		return p.retries
	}
	return maxAttempts
}

func (p *Provider) maxWait() time.Duration {
	if p.waitCap > 0 {
		return p.waitCap
	}
	return maxRetryWait
}

func parseConfig(raw json.RawMessage) (*config, error) {
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("desec: invalid config: %w", err)
	}
	if strings.TrimSpace(c.APIToken) == "" {
		return nil, errors.New("desec: api_token is required")
	}
	c.APIToken = strings.TrimSpace(c.APIToken)
	c.ZoneID = rrset.CanonicalName(strings.TrimSpace(c.ZoneID))
	return &c, nil
}

func parseZoneConfig(raw json.RawMessage) (*config, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	if c.ZoneID == "" {
		return nil, errors.New("desec: zone_id (the domain name) is required")
	}
	return c, nil
}

// setTarget is one RRset: a domain, a subname in it ("" is the apex) and a type.
type setTarget struct {
	zone, sub, typ string
}

func target(zone, typ, name string) (setTarget, error) {
	fqdn := rrset.CanonicalName(name)
	typ = strings.ToUpper(strings.TrimSpace(typ))
	t := setTarget{zone: zone, typ: typ}
	switch {
	case fqdn == zone:
	case strings.HasSuffix(fqdn, "."+zone):
		t.sub = strings.TrimSuffix(fqdn, "."+zone)
	default:
		return setTarget{}, fmt.Errorf("desec: %s is not inside domain %s", name, zone)
	}
	if typ == "" {
		return setTarget{}, errors.New("desec: record type is required")
	}
	return t, nil
}

func (t setTarget) fqdn() string {
	if t.sub == "" {
		return t.zone
	}
	return t.sub + "." + t.zone
}

func (t setTarget) listPath() string {
	return "/domains/" + url.PathEscape(t.zone) + "/rrsets/"
}

func (t setTarget) setPath() string {
	sub := t.sub
	if sub == "" {
		sub = "@"
	}
	return t.listPath() + url.PathEscape(sub) + "/" + url.PathEscape(t.typ) + "/"
}

func (t setTarget) record(apiValue string, ttl int) provider.Record {
	content := fromAPI(t.typ, apiValue)
	return provider.Record{
		ID:      rrset.ID{Type: t.typ, Name: t.fqdn(), Content: content}.String(),
		Type:    t.typ,
		Name:    t.fqdn(),
		Content: content,
		TTL:     ttl,
	}
}

// toAPI turns record content into deSEC's presentation format: addresses in
// canonical form (the API canonicalises them, so the value would not match
// otherwise), CNAME targets with a trailing dot, TXT quoted.
func toAPI(typ, content string) (string, error) {
	switch typ {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(strings.TrimSpace(content))
		if err != nil || (typ == "A") != addr.Is4() {
			return "", fmt.Errorf("desec: %q is not an %s address", content, typ)
		}
		return addr.String(), nil
	case "CNAME":
		name := rrset.CanonicalName(strings.TrimSpace(content))
		if name == "" {
			return "", errors.New("desec: CNAME target is empty")
		}
		return name + ".", nil
	case "TXT":
		return quoteTXT(content), nil
	default:
		return content, nil
	}
}

// fromAPI is the inverse of toAPI, giving content as NurProxy writes it.
func fromAPI(typ, value string) string {
	switch typ {
	case "CNAME":
		return rrset.CanonicalName(value)
	case "TXT":
		return unquoteTXT(value)
	default:
		return value
	}
}

// quoteTXT writes s as one or more quoted character-strings of at most 255
// bytes each, escaping quotes and backslashes.
func quoteTXT(s string) string {
	if s == "" {
		return `""`
	}
	var parts []string
	for len(s) > 0 {
		n := min(255, len(s))
		chunk := s[:n]
		s = s[n:]
		chunk = strings.ReplaceAll(chunk, `\`, `\\`)
		chunk = strings.ReplaceAll(chunk, `"`, `\"`)
		parts = append(parts, `"`+chunk+`"`)
	}
	return strings.Join(parts, " ")
}

// unquoteTXT joins the character-strings of a TXT value in presentation
// format. A value without quotes is returned as it is.
func unquoteTXT(v string) string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, `"`) {
		return v
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(v); i++ {
		ch := v[i]
		switch {
		case !in && ch == '"':
			in = true
		case !in:
			// whitespace between strings
		case ch == '\\' && i+1 < len(v):
			i++
			if d, ok := decimalEscape(v[i:]); ok {
				b.WriteByte(d)
				i += 2
				continue
			}
			b.WriteByte(v[i])
		case ch == '"':
			in = false
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// decimalEscape reads a \DDD escape (the part after the backslash).
func decimalEscape(s string) (byte, bool) {
	if len(s) < 3 {
		return 0, false
	}
	n := 0
	for _, c := range s[:3] {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if n > 255 {
		return 0, false
	}
	return byte(n), true
}

func sameValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}
