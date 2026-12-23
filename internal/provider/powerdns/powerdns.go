// Package powerdns is the DNS provider for PowerDNS Authoritative, written
// through its HTTP API (/api/v1, X-API-Key).
//
// PowerDNS stores record sets (RRsets): one name and type with a list of
// values and one TTL. A PATCH with changetype REPLACE overwrites the whole
// set and DELETE removes it, so every write here reads the set, changes the
// one value NurProxy owns and writes the set back, under a lock per name and
// type. Records are addressed with rrset IDs; two DNS-01 TXT values on one
// _acme-challenge name stay independent.
package powerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

const (
	// ID is the provider type.
	ID = "powerdns"

	defaultServerID = "localhost"
	// defaultTTL is used for a new set when the record asks for the
	// provider default; it matches PowerDNS's own default-ttl.
	defaultTTL = 3600
	// zoneCacheHint explains why a zone that exists may still be missing
	// or not answered yet (PowerDNS 4.5+ caches its zone list).
	zoneCacheHint = "if it was created a moment ago, PowerDNS serves it only after its zone cache refreshes (zone-cache-refresh-interval, 300 s by default)"
)

func init() {
	provider.Register(&Provider{})
}

// Provider implements provider.Provider for PowerDNS. The zero value is ready
// to use.
type Provider struct {
	// client is replaced by tests.
	client *http.Client

	mu       sync.Mutex
	setLocks map[string]*sync.Mutex // "server|zone|name|TYPE" -> lock around read-modify-write
}

type config struct {
	APIURL   string `json:"api_url"`
	APIKey   string `json:"api_key"`
	ServerID string `json:"server_id"`
	ZoneID   string `json:"zone_id"`

	// base is the server's API URL, .../api/v1/servers/<id>.
	base string
	// zone is the zone name in lower case without the trailing dot.
	zone string
}

type apiRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type apiRRset struct {
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	TTL     int         `json:"ttl"`
	Records []apiRecord `json:"records"`
}

// patchRRset is one entry of a PATCH. Comments are left out on purpose:
// PowerDNS keeps the comments of a set when the request does not name them.
type patchRRset struct {
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	TTL        int         `json:"ttl,omitempty"`
	ChangeType string      `json:"changetype"`
	Records    []apiRecord `json:"records,omitempty"`
}

func (p *Provider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{
		ID:          ID,
		Name:        "PowerDNS",
		Description: "PowerDNS Authoritative Server, via its HTTP API",
		Website:     "https://www.powerdns.com/powerdns-authoritative-server",
		RecordTypes: []string{"A", "AAAA", "CNAME", "TXT"},
		ConfigFields: []provider.ConfigField{
			{Key: "api_url", Label: "API URL", Required: true,
				Help:        "Address of the PowerDNS web server, e.g. http://ns1.internal:8081. A trailing /api/v1 is optional.",
				Placeholder: "http://ns1.internal:8081"},
			{Key: "api_key", Label: "API key", Secret: true, Required: true,
				Help: "The api-key from the PowerDNS configuration, sent as X-API-Key. Stored encrypted."},
			{Key: "server_id", Label: "Server ID",
				Help:        "Empty means localhost, which is what a single PowerDNS server calls itself.",
				Placeholder: defaultServerID},
		},
		Permissions: []string{
			"PowerDNS Authoritative with api=yes, webserver=yes and an api-key set",
			"The web server reachable from the orchestrator: webserver-address listens on an address the orchestrator can reach, and webserver-allow-from includes the orchestrator's address",
			"The API key has no finer permissions: it can change every zone of the server, so keep the API port off the internet",
			"Each zone NurProxy manages is a primary (Native or Master) zone on this server",
		},
		HelpPage:   "powerdns",
		ListsZones: true,
		// PowerDNS refuses a CNAME next to the SOA and NS at the apex.
		ApexCNAME: false,
		// A change is live on this server at once, but DNS-01 checks every
		// authoritative server and secondaries pick it up by NOTIFY and AXFR.
		PropagationTimeout: 3 * time.Minute,
	}
}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"api_url": {
				"type": "string",
				"description": "URL of the PowerDNS web server (http or https)"
			},
			"api_key": {
				"type": "string",
				"description": "PowerDNS api-key, sent as X-API-Key"
			},
			"server_id": {
				"type": "string",
				"description": "PowerDNS server ID, localhost by default"
			},
			"zone_id": {
				"type": "string",
				"description": "Zone name with the trailing dot, set after zone selection"
			}
		},
		"required": ["api_url", "api_key"]
	}`)
}

func (p *Provider) ValidateConfig(ctx context.Context, cfg json.RawMessage) error {
	c, err := parseConfig(cfg)
	if err != nil {
		return err
	}
	var srv struct {
		ID         string `json:"id"`
		DaemonType string `json:"daemon_type"`
	}
	err = p.getJSON(ctx, c, "", nil, &srv)
	if isStatus(err, http.StatusNotFound) {
		return fmt.Errorf("powerdns: the server answers, but has no server %q; a single PowerDNS server is called localhost", c.ServerID)
	}
	if err != nil {
		return fmt.Errorf("powerdns: API check failed: %w", err)
	}
	if srv.DaemonType != "" && srv.DaemonType != "authoritative" {
		return fmt.Errorf("powerdns: %s is a PowerDNS %s, not an Authoritative Server", c.APIURL, srv.DaemonType)
	}
	return nil
}

func (p *Provider) ListZones(ctx context.Context, cfg json.RawMessage) ([]provider.Zone, error) {
	c, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	var list []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if err := p.getJSON(ctx, c, "/zones", nil, &list); err != nil {
		return nil, fmt.Errorf("powerdns: listing zones: %w", err)
	}
	zones := make([]provider.Zone, 0, len(list))
	for _, z := range list {
		if !writableKind(z.Kind) {
			continue
		}
		name := rrset.CanonicalName(z.Name)
		zones = append(zones, provider.Zone{ID: name + ".", Name: name})
	}
	return zones, nil
}

// writableKind reports whether records of a zone of this kind can be changed
// on this server. Secondary and consumer zones are filled by transfers.
func writableKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "slave", "secondary", "consumer":
		return false
	}
	return true
}

func (p *Provider) CreateRecord(ctx context.Context, cfg json.RawMessage, record provider.Record) (string, error) {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return "", err
	}
	t, err := target(c.zone, record.Type, record.Name)
	if err != nil {
		return "", err
	}
	if t.typ == "CNAME" && t.fqdn == t.zone {
		return "", fmt.Errorf("powerdns: %s is the zone apex, and PowerDNS cannot put a CNAME next to its SOA and NS", t.zone)
	}
	value, err := toAPI(t.typ, record.Content)
	if err != nil {
		return "", err
	}
	unlock := p.lockSet(c, t)
	defer unlock()

	set, err := p.getSet(ctx, c, t)
	if err != nil {
		return "", err
	}
	id := t.record(value, 0).ID
	ttl := record.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	var records []apiRecord
	if set != nil {
		// A value added to an existing set keeps the set's TTL.
		ttl = set.TTL
		records = slices.Clone(set.Records)
		if i := t.find(records, value); i >= 0 {
			if !records[i].Disabled {
				return id, nil
			}
			records[i].Disabled = false
		} else {
			records = append(records, apiRecord{Content: value})
		}
	} else {
		records = []apiRecord{{Content: value}}
	}
	if err := p.replaceSet(ctx, c, t, ttl, records); err != nil {
		return "", fmt.Errorf("powerdns: creating %s %s: %w", t.typ, t.fqdn, err)
	}
	return id, nil
}

func (p *Provider) UpdateRecord(ctx context.Context, cfg json.RawMessage, recordID string, record provider.Record) error {
	var ttl *int
	if record.TTL > 0 {
		ttl = &record.TTL
	}
	return p.replace(ctx, cfg, recordID, &record, ttl)
}

// PatchRecord changes the value and/or the TTL of one record. The TTL belongs
// to the whole set, as PowerDNS has no per-value TTL. Proxied has no meaning
// here.
func (p *Provider) PatchRecord(ctx context.Context, cfg json.RawMessage, recordID string, patch provider.RecordPatch) error {
	if patch.Content == nil && patch.TTL == nil {
		return nil
	}
	old, err := rrset.Parse(recordID)
	if err != nil {
		return fmt.Errorf("powerdns: %w", err)
	}
	var next *provider.Record
	if patch.Content != nil {
		next = &provider.Record{Type: old.Type, Name: old.Name, Content: *patch.Content}
	}
	return p.replace(ctx, cfg, recordID, next, patch.TTL)
}

// replace swaps the value recordID names for next (nil keeps it) and sets the
// set's TTL to ttl (nil or 0 keeps it). A new name or type moves the value to
// another set: the new one is created before the old one is removed.
func (p *Provider) replace(ctx context.Context, cfg json.RawMessage, recordID string, next *provider.Record, ttl *int) error {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return err
	}
	old, err := rrset.Parse(recordID)
	if err != nil {
		return fmt.Errorf("powerdns: %w", err)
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

	t, err := target(c.zone, old.Type, old.Name)
	if err != nil {
		return err
	}
	oldValue, err := toAPI(t.typ, old.Content)
	if err != nil {
		return err
	}
	unlock := p.lockSet(c, t)
	defer unlock()

	set, err := p.getSet(ctx, c, t)
	if err != nil {
		return err
	}
	i := -1
	if set != nil {
		i = t.find(set.Records, oldValue)
	}
	if i < 0 {
		return fmt.Errorf("%w: powerdns: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn, old.Content)
	}
	newTTL := set.TTL
	if ttl != nil && *ttl > 0 {
		newTTL = *ttl
	}
	records := slices.Clone(set.Records)
	if next != nil {
		newValue, err := toAPI(t.typ, next.Content)
		if err != nil {
			return err
		}
		records = make([]apiRecord, 0, len(set.Records))
		for j, r := range set.Records {
			switch {
			case j == i:
				records = append(records, apiRecord{Content: newValue, Disabled: r.Disabled})
			case t.same(r.Content, newValue):
				// The new value is already in the set; keep it once.
			default:
				records = append(records, r)
			}
		}
	}
	if newTTL == set.TTL && slices.Equal(records, set.Records) {
		return nil
	}
	if err := p.replaceSet(ctx, c, t, newTTL, records); err != nil {
		return fmt.Errorf("powerdns: updating %s %s: %w", t.typ, t.fqdn, err)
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
		return fmt.Errorf("powerdns: %w", err)
	}
	t, err := target(c.zone, id.Type, id.Name)
	if err != nil {
		return err
	}
	value, err := toAPI(t.typ, id.Content)
	if err != nil {
		return err
	}
	unlock := p.lockSet(c, t)
	defer unlock()

	set, err := p.getSet(ctx, c, t)
	if err != nil {
		return err
	}
	if set == nil || t.find(set.Records, value) < 0 {
		return fmt.Errorf("%w: powerdns: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn, id.Content)
	}
	rest := slices.DeleteFunc(slices.Clone(set.Records), func(r apiRecord) bool { return t.same(r.Content, value) })
	if len(rest) == 0 {
		err = p.patch(ctx, c, patchRRset{Name: t.absolute(), Type: t.typ, ChangeType: "DELETE"})
	} else {
		err = p.replaceSet(ctx, c, t, set.TTL, rest)
	}
	if err != nil {
		return fmt.Errorf("powerdns: deleting %s %s: %w", t.typ, t.fqdn, err)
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
		return nil, fmt.Errorf("powerdns: %w", err)
	}
	t, err := target(c.zone, id.Type, id.Name)
	if err != nil {
		return nil, err
	}
	value, err := toAPI(t.typ, id.Content)
	if err != nil {
		return nil, err
	}
	set, err := p.getSet(ctx, c, t)
	if err != nil {
		return nil, err
	}
	i := -1
	if set != nil {
		i = t.find(set.Records, value)
	}
	if i < 0 || set.Records[i].Disabled {
		return nil, fmt.Errorf("%w: powerdns: %s %s has no value %q", provider.ErrRecordNotFound, t.typ, t.fqdn, id.Content)
	}
	rec := t.record(set.Records[i].Content, set.TTL)
	return &rec, nil
}

// ListRecords returns the enabled values of name; disabled ones are not
// served, so they do not count as existing.
func (p *Provider) ListRecords(ctx context.Context, cfg json.RawMessage, name, recordType string) ([]provider.Record, error) {
	c, err := parseZoneConfig(cfg)
	if err != nil {
		return nil, err
	}
	typ := recordType
	if typ == "" {
		typ = "A" // target needs a type; the query below leaves it out
	}
	t, err := target(c.zone, typ, name)
	if err != nil {
		return nil, err
	}
	sets, err := p.readSets(ctx, c, t, recordType != "")
	if err != nil {
		return nil, err
	}
	var out []provider.Record
	for _, s := range sets {
		st := setTarget{zone: t.zone, fqdn: t.fqdn, typ: strings.ToUpper(s.Type)}
		for _, r := range s.Records {
			if !r.Disabled {
				out = append(out, st.record(r.Content, s.TTL))
			}
		}
	}
	return out, nil
}

// getSet reads one RRset; a missing set is nil, not an error.
func (p *Provider) getSet(ctx context.Context, c *config, t setTarget) (*apiRRset, error) {
	sets, err := p.readSets(ctx, c, t, true)
	if err != nil || len(sets) == 0 {
		return nil, err
	}
	return &sets[0], nil
}

// readSets reads the RRsets of t's name, only of t's type when withType is
// set. The filters are sent to the server, and applied here again because a
// server before they existed answers with the whole zone.
func (p *Provider) readSets(ctx context.Context, c *config, t setTarget, withType bool) ([]apiRRset, error) {
	q := url.Values{"rrset_name": {t.absolute()}}
	if withType {
		q.Set("rrset_type", t.typ)
	}
	var zone struct {
		RRsets []apiRRset `json:"rrsets"`
	}
	if err := p.getJSON(ctx, c, c.zonePath(), q, &zone); err != nil {
		return nil, p.zoneError(c, fmt.Sprintf("reading %s", t.fqdn), err)
	}
	var out []apiRRset
	for _, s := range zone.RRsets {
		if rrset.CanonicalName(s.Name) != t.fqdn || (withType && !strings.EqualFold(s.Type, t.typ)) {
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (p *Provider) replaceSet(ctx context.Context, c *config, t setTarget, ttl int, records []apiRecord) error {
	return p.patch(ctx, c, patchRRset{Name: t.absolute(), Type: t.typ, TTL: ttl, ChangeType: "REPLACE", Records: records})
}

func (p *Provider) patch(ctx context.Context, c *config, set patchRRset) error {
	body := map[string]any{"rrsets": []patchRRset{set}}
	if _, err := p.do(ctx, c, http.MethodPatch, c.zonePath(), nil, body); err != nil {
		return p.zoneError(c, "writing", err)
	}
	return nil
}

// zoneError turns a 404 on the zone into a message that names the zone and
// the zone cache.
func (p *Provider) zoneError(c *config, what string, err error) error {
	if isStatus(err, http.StatusNotFound) {
		return fmt.Errorf("powerdns: server %q has no zone %s (%w); create it first, and %s", c.ServerID, c.zone, err, zoneCacheHint)
	}
	return fmt.Errorf("powerdns: %s: %w", what, err)
}

// lockSet serializes read-modify-write on one RRset, so two values written at
// once (the TXT values of a wildcard and its apex) do not overwrite each other.
func (p *Provider) lockSet(c *config, t setTarget) func() {
	key := c.base + "|" + t.zone + "|" + t.fqdn + "|" + t.typ
	p.mu.Lock()
	if p.setLocks == nil {
		p.setLocks = map[string]*sync.Mutex{}
	}
	l, ok := p.setLocks[key]
	if !ok {
		l = &sync.Mutex{}
		p.setLocks[key] = l
	}
	p.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// defaultClient never follows redirects: Go would turn a redirected PATCH
// into a body-less GET (which PowerDNS answers 200, so a write would
// "succeed" without writing) and would send X-API-Key to the Location host.
var defaultClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (p *Provider) httpClient() *http.Client {
	if p.client == nil {
		return defaultClient
	}
	c := *p.client
	c.CheckRedirect = noRedirect
	return &c
}

/* ---------- config ---------- */

func parseConfig(raw json.RawMessage) (*config, error) {
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("powerdns: invalid config: %w", err)
	}
	c.APIKey = strings.TrimSpace(c.APIKey)
	if c.APIKey == "" {
		return nil, errors.New("powerdns: api_key is required")
	}
	c.ServerID = strings.TrimSpace(c.ServerID)
	if c.ServerID == "" {
		c.ServerID = defaultServerID
	}
	api, err := apiRoot(c.APIURL)
	if err != nil {
		return nil, err
	}
	c.APIURL = api
	c.base = api + "/servers/" + url.PathEscape(c.ServerID)
	c.zone = rrset.CanonicalName(strings.TrimSpace(c.ZoneID))
	return &c, nil
}

// apiRoot checks the API URL and returns it ending in /api/v1. Only the
// scheme is checked: the API usually listens on a private or loopback
// address, which is fine.
func apiRoot(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("powerdns: api_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("powerdns: api_url is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("powerdns: api_url must start with http:// or https://, not %q", u.Scheme+":")
	}
	if u.Host == "" {
		return "", errors.New("powerdns: api_url has no host")
	}
	if u.User != nil {
		return "", errors.New("powerdns: api_url must not contain a user or password; the API key goes in its own field")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("powerdns: api_url must not have a query or fragment")
	}
	path := strings.TrimRight(u.Path, "/")
	path = strings.TrimSuffix(path, "/api/v1")
	path = strings.TrimRight(path, "/")
	u.Path, u.RawPath = path+"/api/v1", ""
	return u.String(), nil
}

func parseZoneConfig(raw json.RawMessage) (*config, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	if c.zone == "" {
		return nil, errors.New("powerdns: zone_id (the zone name) is required")
	}
	return c, nil
}

func (c *config) zonePath() string {
	return "/zones/" + url.PathEscape(c.zone+".")
}

/* ---------- names and values ---------- */

// setTarget is one RRset: a zone, a name in it (both lower case, without the
// trailing dot) and a type.
type setTarget struct {
	zone, fqdn, typ string
}

func target(zone, typ, name string) (setTarget, error) {
	fqdn := rrset.CanonicalName(strings.TrimSpace(name))
	typ = strings.ToUpper(strings.TrimSpace(typ))
	if fqdn != zone && !strings.HasSuffix(fqdn, "."+zone) {
		return setTarget{}, fmt.Errorf("powerdns: %s is not inside zone %s", name, zone)
	}
	if typ == "" {
		return setTarget{}, errors.New("powerdns: record type is required")
	}
	return setTarget{zone: zone, fqdn: fqdn, typ: typ}, nil
}

// absolute is the name as the API wants it, with the trailing dot.
func (t setTarget) absolute() string { return t.fqdn + "." }

func (t setTarget) record(apiValue string, ttl int) provider.Record {
	content := fromAPI(t.typ, apiValue)
	return provider.Record{
		ID:      rrset.ID{Type: t.typ, Name: t.fqdn, Content: content}.String(),
		Type:    t.typ,
		Name:    t.fqdn,
		Content: content,
		TTL:     ttl,
	}
}

// same reports whether two values in presentation format are the same
// record, however the server or an operator spelled them.
func (t setTarget) same(a, b string) bool {
	return fromAPI(t.typ, a) == fromAPI(t.typ, b)
}

func (t setTarget) find(records []apiRecord, value string) int {
	return slices.IndexFunc(records, func(r apiRecord) bool { return t.same(r.Content, value) })
}

// toAPI turns record content into PowerDNS's presentation format: addresses
// in canonical form, CNAME targets with a trailing dot, TXT quoted.
func toAPI(typ, content string) (string, error) {
	switch typ {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(strings.TrimSpace(content))
		if err != nil || (typ == "A") != addr.Is4() {
			return "", fmt.Errorf("powerdns: %q is not an %s address", content, typ)
		}
		return addr.String(), nil
	case "CNAME":
		name := rrset.CanonicalName(strings.TrimSpace(content))
		if name == "" {
			return "", errors.New("powerdns: CNAME target is empty")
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
	case "A", "AAAA":
		if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			return addr.String()
		}
		return value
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

/* ---------- HTTP ---------- */

// APIError is a response the PowerDNS API answered with an error status. Its
// message is built from the status and the API's error text only, never from
// the request, so it cannot carry the API key.
type APIError struct {
	Status int
	Detail string
}

func (e *APIError) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized:
		return "the API key was rejected (401); check that it matches api-key in the PowerDNS configuration"
	case e.Status == http.StatusForbidden:
		return "access denied (403)" + e.detailSuffix()
	case e.Status == http.StatusUnprocessableEntity:
		return "PowerDNS refused the change (422)" + e.detailSuffix()
	case e.Status >= 500:
		return fmt.Sprintf("server error (%d)%s", e.Status, e.detailSuffix())
	default:
		return fmt.Sprintf("request refused (%d)%s", e.Status, e.detailSuffix())
	}
}

func (e *APIError) detailSuffix() string {
	if e.Detail == "" {
		return ""
	}
	return ": " + e.Detail
}

func isStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

func (p *Provider) getJSON(ctx context.Context, c *config, path string, query url.Values, out any) error {
	data, err := p.do(ctx, c, http.MethodGet, path, query, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding the response of %s: %w", c.base+path, err)
	}
	return nil
}

// do sends one request with the API key and returns the body of a 2xx
// answer. Every other status becomes an *APIError.
func (p *Provider) do(ctx context.Context, c *config, method, path string, query url.Values, body any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encoding request: %w", err)
		}
		payload = bytes.NewReader(raw)
	}
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, payload)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("X-API-Key", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.httpClient().Do(req)
	if err != nil {
		// *url.Error names the URL, never the header, so the key stays out.
		return nil, fmt.Errorf("cannot reach the API at %s: %w; check api_url, that PowerDNS runs with webserver=yes and api=yes, and that webserver-allow-from includes the orchestrator", c.APIURL, unwrapURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, redirectError(resp, c.APIURL)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Detail: scrub(errorDetail(data), c.APIKey)}
	}
	return data, nil
}

// redirectError reports a 3xx answer. The suggested address is the Location's
// scheme and host plus the path before /api/v1, so it can be pasted into
// api_url as is (apiRoot appends /api/v1 again). A query or credentials in the
// Location stay out of the error.
func redirectError(resp *http.Response, apiURL string) error {
	loc, err := resp.Location()
	if err != nil || loc.Host == "" {
		return fmt.Errorf("the API at %s answered with a redirect (%d) without a usable Location; set api_url to the address PowerDNS answers on directly", apiURL, resp.StatusCode)
	}
	target := (&url.URL{Scheme: loc.Scheme, Host: loc.Host, Path: apiBasePath(loc.Path)}).String()
	return fmt.Errorf("the API at %s answered with a redirect (%d) to %s; redirects are not followed, set api_url to that address", apiURL, resp.StatusCode, target)
}

// apiBasePath returns the part of a redirect path before its /api/v1 segment.
// A path without that segment does not tell where the API lives, so none is
// kept.
func apiBasePath(p string) string {
	i := strings.Index(p+"/", "/api/v1/")
	if i < 0 {
		return ""
	}
	return strings.TrimRight(p[:i], "/")
}

func unwrapURLError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}

// errorDetail extracts a short message from an error body: PowerDNS answers
// {"error": "...", "errors": [...]}.
func errorDetail(body []byte) string {
	var obj struct {
		Error  string   `json:"error"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &obj) == nil && (obj.Error != "" || len(obj.Errors) > 0) {
		msg := obj.Error
		for _, e := range obj.Errors {
			if e != "" && e != msg {
				msg = strings.TrimPrefix(msg+"; "+e, "; ")
			}
		}
		return truncate(msg)
	}
	return truncate(strings.TrimSpace(string(body)))
}

func truncate(s string) string {
	const limit = 300
	if len(s) > limit {
		return s[:limit] + "…"
	}
	return s
}

// scrub removes the API key from text that came back from the server.
func scrub(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "[api key]")
}
