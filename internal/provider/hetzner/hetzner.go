// Package hetzner is the DNS provider for zones in the Hetzner Console, written
// through the Hetzner Cloud API (api.hetzner.cloud/v1, /zones and RRSets). The
// old DNS Console API on dns.hetzner.com was shut down in May 2026 and is not
// supported.
//
// The API stores RRSets (one name and type, several values) and changes them
// through actions that add, remove or replace values. Record IDs are therefore
// rrset IDs, and every write touches only the value NurProxy owns, so two
// DNS-01 TXT values on one _acme-challenge name stay independent.
package hetzner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

// ID is the provider type.
const ID = "hetzner"

const (
	defaultBaseURL = "https://api.hetzner.cloud/v1"
	// BaseURLEnv redirects every API call, token included, to another URL.
	// It exists for the sandbox tests, which point it at a local fake.
	BaseURLEnv = "NP_DNS_API_BASE_HETZNER"
	// minTTL is the shortest RRSet TTL the API accepts.
	minTTL = 60
	// idleReadsPerDay is half of the 3600 requests per hour Hetzner allows one
	// project; the rest is for changes, DNS-01 and the project's other tools.
	idleReadsPerDay = 24 * 3600 / 2
	// maxRetryIn is the longest wait after a 429. RateLimit-Reset names the
	// time the whole allowance is back, but it refills by one request a second.
	maxRetryIn = time.Minute
	// perPage is the largest page the API serves.
	perPage = 50
	// maxPages bounds a listing, so a misbehaving server cannot loop us.
	maxPages = 200
)

// Provider implements provider.Provider for Hetzner DNS.
type Provider struct {
	// baseURL is fixed at construction; tests set it to a fake.
	baseURL string
	client  *http.Client
	// actionPoll is the interval between polls of a running action.
	actionPoll time.Duration
	// actionWait bounds how long a write waits for its action to finish.
	actionWait time.Duration
	// retryWait is the pause before retrying a 409/502/503/504 answer.
	retryWait time.Duration

	warnOnce sync.Once

	mu sync.Mutex
	// nameLocks serialize read-modify-write per "zone|name" (see lockName).
	nameLocks map[string]*sync.Mutex
}

// New returns a provider that talks to baseURL ("" for the real API).
func New(baseURL string) *Provider {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &Provider{
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		client:     &http.Client{Timeout: 30 * time.Second},
		actionPoll: 500 * time.Millisecond,
		actionWait: 60 * time.Second,
		retryWait:  time.Second,
	}
}

func init() {
	provider.Register(New(os.Getenv(BaseURLEnv)))
}

type config struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
}

func (p *Provider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{
		ID:          ID,
		Name:        "Hetzner DNS",
		Description: "DNS zones in the Hetzner Console, through the Hetzner Cloud API",
		Website:     "https://www.hetzner.com/dns",
		RecordTypes: []string{"A", "AAAA", "CNAME", "TXT"},
		ConfigFields: []provider.ConfigField{
			{Key: "api_token", Label: "API token", Secret: true, Required: true,
				Help: "A Read & Write token of the Hetzner Console project that holds your zones (Security → API tokens)"},
		},
		Permissions: []string{
			"API token of the project that holds the zones, with \"Read & Write\" permission",
			"Hetzner has no finer permissions: the token can change every resource of that project, not only DNS",
		},
		SetupURL:   "https://console.hetzner.com/projects",
		HelpPage:   "hetzner-token",
		ListsZones: true,
		// Hetzner refuses a CNAME at the zone apex and has no ALIAS record.
		ApexCNAME: false,
		// Hetzner publishes a change to its name servers within seconds to a
		// minute; leave room for slow secondaries.
		PropagationTimeout: 3 * time.Minute,
		MinTTL:             minTTL,
		IdleReadsPerDay:    idleReadsPerDay,
	}
}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"api_token": {
				"type": "string",
				"description": "Hetzner Cloud API token (Read & Write) of the project that holds the zones"
			},
			"zone_id": {
				"type": "string",
				"description": "Zone name, set after zone selection"
			}
		},
		"required": ["api_token"]
	}`)
}

func parseConfig(raw json.RawMessage) (config, error) {
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("hetzner: invalid config: %w", err)
	}
	c.APIToken = strings.TrimSpace(c.APIToken)
	if c.APIToken == "" {
		return c, errors.New("hetzner: api_token is required")
	}
	return c, nil
}

func (p *Provider) ValidateConfig(ctx context.Context, raw json.RawMessage) error {
	cfg, err := parseConfig(raw)
	if err != nil {
		return err
	}
	// Reading the zones proves the token is valid and belongs to a project.
	// Whether it may write shows only on the first write: a read-only token
	// then fails with 403, and the error says so.
	if _, err := p.do(ctx, cfg, http.MethodGet, "/zones?per_page=1", nil); err != nil {
		return fmt.Errorf("hetzner: token check failed: %w", err)
	}
	return nil
}

type apiZone struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}

type pagination struct {
	NextPage *int `json:"next_page"`
}

// ListZones returns the primary zones of the token's project. Secondary
// zones are filled from another name server by zone transfer and cannot be
// written, so they are left out. The zone ID NurProxy keeps is the zone name,
// which the API accepts wherever it takes an ID.
func (p *Provider) ListZones(ctx context.Context, raw json.RawMessage) ([]provider.Zone, error) {
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	var zones []provider.Zone
	for page := 1; page <= maxPages; page++ {
		var resp struct {
			Zones []apiZone `json:"zones"`
			Meta  struct {
				Pagination pagination `json:"pagination"`
			} `json:"meta"`
		}
		if err := p.getJSON(ctx, cfg, fmt.Sprintf("/zones?per_page=%d&page=%d", perPage, page), &resp); err != nil {
			return nil, fmt.Errorf("hetzner: list zones: %w", err)
		}
		for _, z := range resp.Zones {
			if z.Mode != "" && z.Mode != "primary" {
				continue
			}
			zones = append(zones, provider.Zone{ID: z.Name, Name: z.Name})
		}
		if resp.Meta.Pagination.NextPage == nil {
			return zones, nil
		}
	}
	return nil, fmt.Errorf("hetzner: list zones: more than %d pages", maxPages)
}

// apiRRSet is an RRSet as the API returns it.
type apiRRSet struct {
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	TTL     *int        `json:"ttl"`
	Records []apiRecord `json:"records"`
}

type apiRecord struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

// target is the zone and relative name one record lives at.
type target struct {
	cfg  config
	zone string // zone name
	name string // relative name, "@" for the apex
	typ  string
}

func (t target) path() string {
	return "/zones/" + url.PathEscape(t.zone) + "/rrsets/" + url.PathEscape(t.name) + "/" + url.PathEscape(t.typ)
}

func (t target) fqdn() string {
	if t.name == "@" {
		return t.zone
	}
	return t.name + "." + t.zone
}

// zoneName returns the zone the config points at. NurProxy stores the zone
// name; a numeric ID (set by hand) is looked up once per call.
func (p *Provider) zoneName(ctx context.Context, cfg config) (string, error) {
	z := rrset.CanonicalName(strings.TrimSpace(cfg.ZoneID))
	if z == "" {
		return "", errors.New("hetzner: zone_id is not set")
	}
	if _, err := strconv.ParseInt(z, 10, 64); err != nil {
		return z, nil
	}
	var resp struct {
		Zone apiZone `json:"zone"`
	}
	if err := p.getJSON(ctx, cfg, "/zones/"+url.PathEscape(z), &resp); err != nil {
		return "", fmt.Errorf("hetzner: look up zone %s: %w", z, err)
	}
	return resp.Zone.Name, nil
}

// locate turns an FQDN into the zone-relative name the API wants.
func (p *Provider) locate(ctx context.Context, raw json.RawMessage, fqdn, typ string) (target, error) {
	cfg, err := parseConfig(raw)
	if err != nil {
		return target{}, err
	}
	zone, err := p.zoneName(ctx, cfg)
	if err != nil {
		return target{}, err
	}
	name := rrset.CanonicalName(fqdn)
	var rel string
	switch {
	case name == zone:
		rel = "@"
	case strings.HasSuffix(name, "."+zone):
		rel = strings.TrimSuffix(name, "."+zone)
	default:
		return target{}, fmt.Errorf("hetzner: %s is not in zone %s", fqdn, zone)
	}
	return target{cfg: cfg, zone: zone, name: rel, typ: strings.ToUpper(typ)}, nil
}

// lockName serializes the writes to one name. patch reads an RRSet and
// writes the whole value list back with set_records, so a value added or
// removed in between (the TXT values of a wildcard and its apex, written at
// once) would be undone. The lock covers every type at the name, because
// CreateRecord's CNAME check looks at all of them.
func (p *Provider) lockName(t target) func() {
	key := t.zone + "|" + t.name
	p.mu.Lock()
	if p.nameLocks == nil {
		p.nameLocks = map[string]*sync.Mutex{}
	}
	l, ok := p.nameLocks[key]
	if !ok {
		l = &sync.Mutex{}
		p.nameLocks[key] = l
	}
	p.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func supportedType(typ string) error {
	switch strings.ToUpper(typ) {
	case "A", "AAAA", "CNAME", "TXT":
		return nil
	}
	return fmt.Errorf("hetzner: record type %q is not supported", typ)
}

// toAPI turns NurProxy's record content into the API's value: TXT values are
// quoted, CNAME targets become absolute names with a trailing dot (without it
// Hetzner appends the zone).
func toAPI(typ, content string) string {
	switch strings.ToUpper(typ) {
	case "TXT":
		return formatTXT(content)
	case "CNAME":
		return strings.TrimSuffix(content, ".") + "."
	}
	return content
}

// fromAPI is the reverse of toAPI.
func fromAPI(typ, value string) string {
	switch strings.ToUpper(typ) {
	case "TXT":
		return parseTXT(value)
	case "CNAME":
		return strings.TrimSuffix(value, ".")
	}
	return value
}

// formatTXT quotes a TXT value as the API wants it: one or more quoted
// strings of at most 255 bytes, with quotes and backslashes escaped.
func formatTXT(s string) string {
	if s == "" {
		return `""`
	}
	var b strings.Builder
	for len(s) > 0 {
		n := 255
		if len(s) < n {
			n = len(s)
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		for _, c := range []byte(s[:n]) {
			if c == '"' || c == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(c)
		}
		b.WriteByte('"')
		s = s[n:]
	}
	return b.String()
}

// parseTXT joins the quoted strings of a TXT value. A value that is not
// quoted is returned as it is.
func parseTXT(v string) string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, `"`) {
		return v
	}
	var b strings.Builder
	in, esc := false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case esc:
			b.WriteByte(c)
			esc = false
		case in && c == '\\':
			esc = true
		case c == '"':
			in = !in
		case in:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ttlFor returns the TTL to send: nil keeps the zone default, anything else
// is raised to the API's minimum.
func ttlFor(ttl int) *int {
	if ttl <= 0 {
		return nil
	}
	if ttl < minTTL {
		ttl = minTTL
	}
	return &ttl
}

// getRRSet returns the RRSet at t, or nil when it does not exist.
func (p *Provider) getRRSet(ctx context.Context, t target) (*apiRRSet, error) {
	var resp struct {
		RRSet apiRRSet `json:"rrset"`
	}
	err := p.getJSON(ctx, t.cfg, t.path(), &resp)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &resp.RRSet, nil
}

// listRRSets returns the RRSets named t.name, of type typ when it is set.
func (p *Provider) listRRSets(ctx context.Context, t target, typ string) ([]apiRRSet, error) {
	var sets []apiRRSet
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		q.Set("name", t.name)
		if typ != "" {
			q.Set("type", typ)
		}
		q.Set("per_page", strconv.Itoa(perPage))
		q.Set("page", strconv.Itoa(page))
		var resp struct {
			RRSets []apiRRSet `json:"rrsets"`
			Meta   struct {
				Pagination pagination `json:"pagination"`
			} `json:"meta"`
		}
		if err := p.getJSON(ctx, t.cfg, "/zones/"+url.PathEscape(t.zone)+"/rrsets?"+q.Encode(), &resp); err != nil {
			return nil, err
		}
		sets = append(sets, resp.RRSets...)
		if resp.Meta.Pagination.NextPage == nil {
			return sets, nil
		}
	}
	return nil, fmt.Errorf("more than %d pages of record sets", maxPages)
}

func (t target) record(set *apiRRSet, value string) provider.Record {
	content := fromAPI(t.typ, value)
	rec := provider.Record{
		ID:      rrset.ID{Type: t.typ, Name: t.fqdn(), Content: content}.String(),
		Type:    t.typ,
		Name:    t.fqdn(),
		Content: content,
	}
	if set.TTL != nil {
		rec.TTL = *set.TTL
	}
	return rec
}

func hasValue(set *apiRRSet, value string) bool {
	for _, r := range set.Records {
		if r.Value == value {
			return true
		}
	}
	return false
}

// CreateRecord adds one value to the RRSet of the record's name and type,
// creating the set if needed and leaving its other values alone. A value that
// is already there is not added twice; its ID is returned.
func (p *Provider) CreateRecord(ctx context.Context, raw json.RawMessage, record provider.Record) (string, error) {
	if err := supportedType(record.Type); err != nil {
		return "", err
	}
	t, err := p.locate(ctx, raw, record.Name, record.Type)
	if err != nil {
		return "", err
	}
	if t.typ == "CNAME" && t.name == "@" {
		return "", fmt.Errorf("hetzner: a CNAME is not allowed at the zone apex %s (Hetzner has no CNAME flattening)", t.zone)
	}
	value := toAPI(t.typ, record.Content)
	id := rrset.ID{Type: t.typ, Name: t.fqdn(), Content: record.Content}.String()
	unlock := p.lockName(t)
	defer unlock()

	// Check the name first: a CNAME may not share its name with anything,
	// and the TTL of an existing set must not be contradicted.
	sets, err := p.listRRSets(ctx, t, "")
	if err != nil {
		return "", fmt.Errorf("hetzner: create %s %s: %w", t.typ, t.fqdn(), err)
	}
	var same *apiRRSet
	for i := range sets {
		s := &sets[i]
		if strings.EqualFold(s.Type, t.typ) {
			same = s
			continue
		}
		if len(s.Records) > 0 && (t.typ == "CNAME" || strings.EqualFold(s.Type, "CNAME")) {
			return "", fmt.Errorf("hetzner: create %s %s: the name already has a %s record, and a CNAME cannot share its name with other records", t.typ, t.fqdn(), s.Type)
		}
	}
	ttl := ttlFor(record.TTL)
	if same != nil {
		if hasValue(same, value) {
			return id, nil
		}
		if t.typ == "CNAME" && len(same.Records) > 0 {
			return "", fmt.Errorf("hetzner: create CNAME %s: the name already has a CNAME to %s", t.fqdn(), fromAPI("CNAME", same.Records[0].Value))
		}
		// All values of a set share one TTL; adding a value keeps the set's.
		if same.TTL != nil {
			ttl = nil
		}
	}
	body := map[string]any{"records": []apiRecord{{Value: value}}}
	if ttl != nil {
		body["ttl"] = *ttl
	}
	if err := p.action(ctx, t.cfg, t.path()+"/actions/add_records", body); err != nil {
		return "", fmt.Errorf("hetzner: create %s %s: %w", t.typ, t.fqdn(), err)
	}
	return id, nil
}

// fromID parses a record ID and locates its RRSet.
func (p *Provider) fromID(ctx context.Context, raw json.RawMessage, recordID string) (target, rrset.ID, error) {
	id, err := rrset.Parse(recordID)
	if err != nil {
		return target{}, id, fmt.Errorf("hetzner: %w", err)
	}
	t, err := p.locate(ctx, raw, id.Name, id.Type)
	return t, id, err
}

func (p *Provider) GetRecord(ctx context.Context, raw json.RawMessage, recordID string) (*provider.Record, error) {
	t, id, err := p.fromID(ctx, raw, recordID)
	if err != nil {
		return nil, err
	}
	set, err := p.getRRSet(ctx, t)
	if err != nil {
		return nil, fmt.Errorf("hetzner: get %s %s: %w", t.typ, t.fqdn(), err)
	}
	value := toAPI(t.typ, id.Content)
	if set == nil || !hasValue(set, value) {
		return nil, fmt.Errorf("hetzner: %s %s %q: %w", t.typ, t.fqdn(), id.Content, provider.ErrRecordNotFound)
	}
	rec := t.record(set, value)
	return &rec, nil
}

// UpdateRecord replaces one value with record's content. A TTL above 0 is
// set on the RRSet; 0 leaves the set's TTL as it is.
func (p *Provider) UpdateRecord(ctx context.Context, raw json.RawMessage, recordID string, record provider.Record) error {
	patch := provider.RecordPatch{Content: &record.Content}
	if record.TTL > 0 {
		patch.TTL = &record.TTL
	}
	return p.patch(ctx, raw, recordID, patch)
}

// PatchRecord changes the value and/or the TTL of one record. The other
// values of its RRSet and their comments stay as they are. Proxied means
// nothing to Hetzner and is ignored.
func (p *Provider) PatchRecord(ctx context.Context, raw json.RawMessage, recordID string, patch provider.RecordPatch) error {
	return p.patch(ctx, raw, recordID, patch)
}

func (p *Provider) patch(ctx context.Context, raw json.RawMessage, recordID string, patch provider.RecordPatch) error {
	t, id, err := p.fromID(ctx, raw, recordID)
	if err != nil {
		return err
	}
	unlock := p.lockName(t)
	defer unlock()
	set, err := p.getRRSet(ctx, t)
	if err != nil {
		return fmt.Errorf("hetzner: update %s %s: %w", t.typ, t.fqdn(), err)
	}
	old := toAPI(t.typ, id.Content)
	if set == nil || !hasValue(set, old) {
		return fmt.Errorf("hetzner: update %s %s %q: %w", t.typ, t.fqdn(), id.Content, provider.ErrRecordNotFound)
	}
	if patch.Content != nil && *patch.Content != id.Content {
		value := toAPI(t.typ, *patch.Content)
		// Replace the one value in a single action, so the name never
		// resolves to nothing in between.
		records := make([]apiRecord, 0, len(set.Records))
		for _, r := range set.Records {
			switch r.Value {
			case old:
				records = append(records, apiRecord{Value: value, Comment: r.Comment})
			case value:
				// Already there: replacing old drops it from the set.
			default:
				records = append(records, r)
			}
		}
		if err := p.action(ctx, t.cfg, t.path()+"/actions/set_records", map[string]any{"records": records}); err != nil {
			return fmt.Errorf("hetzner: update %s %s: %w", t.typ, t.fqdn(), err)
		}
	}
	if patch.TTL != nil {
		want := ttlFor(*patch.TTL)
		if !sameTTL(set.TTL, want) {
			if err := p.action(ctx, t.cfg, t.path()+"/actions/change_ttl", map[string]any{"ttl": want}); err != nil {
				return fmt.Errorf("hetzner: change TTL of %s %s: %w", t.typ, t.fqdn(), err)
			}
		}
	}
	return nil
}

func sameTTL(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// DeleteRecord removes one value from its RRSet. The API deletes the set
// when its last value goes. A value that is not there gives ErrRecordNotFound.
func (p *Provider) DeleteRecord(ctx context.Context, raw json.RawMessage, recordID string) error {
	t, id, err := p.fromID(ctx, raw, recordID)
	if err != nil {
		return err
	}
	unlock := p.lockName(t)
	defer unlock()
	set, err := p.getRRSet(ctx, t)
	if err != nil {
		return fmt.Errorf("hetzner: delete %s %s: %w", t.typ, t.fqdn(), err)
	}
	value := toAPI(t.typ, id.Content)
	var remove []apiRecord
	if set != nil {
		for _, r := range set.Records {
			// Compared by meaning: a TXT value NurProxy did not write may be
			// split into other strings than toAPI makes.
			if r.Value == value || fromAPI(t.typ, r.Value) == fromAPI(t.typ, value) {
				remove = append(remove, apiRecord{Value: r.Value})
			}
		}
	}
	if len(remove) == 0 {
		return fmt.Errorf("hetzner: delete %s %s %q: %w", t.typ, t.fqdn(), id.Content, provider.ErrRecordNotFound)
	}
	err = p.action(ctx, t.cfg, t.path()+"/actions/remove_records", map[string]any{"records": remove})
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return fmt.Errorf("hetzner: delete %s %s: %w", t.typ, t.fqdn(), provider.ErrRecordNotFound)
	}
	if err != nil {
		return fmt.Errorf("hetzner: delete %s %s: %w", t.typ, t.fqdn(), err)
	}
	return nil
}

// ListRecords returns every value at name (of recordType when it is set) as
// its own record.
func (p *Provider) ListRecords(ctx context.Context, raw json.RawMessage, name, recordType string) ([]provider.Record, error) {
	t, err := p.locate(ctx, raw, name, recordType)
	if err != nil {
		return nil, err
	}
	sets, err := p.listRRSets(ctx, t, t.typ)
	if err != nil {
		return nil, fmt.Errorf("hetzner: list records of %s: %w", t.fqdn(), err)
	}
	var out []provider.Record
	for i := range sets {
		s := &sets[i]
		if s.Name != t.name || (t.typ != "" && !strings.EqualFold(s.Type, t.typ)) {
			continue
		}
		st := t
		st.typ = strings.ToUpper(s.Type)
		for _, r := range s.Records {
			out = append(out, st.record(s, r.Value))
		}
	}
	return out, nil
}

// --- HTTP -------------------------------------------------------------------

// APIError is an error answer of the Hetzner API. It never holds the token.
type APIError struct {
	Status  int
	Code    string
	Message string
	// RetryAt is when a rate-limited project may send again (429 only).
	RetryAt time.Time
}

func (e *APIError) Error() string {
	var hint string
	switch e.Status {
	case http.StatusUnauthorized:
		hint = " (the API token is wrong, expired or was deleted)"
	case http.StatusForbidden:
		if e.Code == "forbidden" {
			hint = " (the API token is read-only or belongs to another project; NurProxy needs a Read & Write token)"
		}
	case http.StatusTooManyRequests:
		hint = " (Hetzner allows 3600 requests per hour and project"
		if !e.RetryAt.IsZero() {
			hint += ", next request possible at " + e.RetryAt.UTC().Format(time.RFC3339)
		}
		hint += ")"
	}
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d %s: %s%s", e.Status, e.Code, msg, hint)
	}
	return fmt.Sprintf("HTTP %d: %s%s", e.Status, msg, hint)
}

// RetryIn implements provider.RateLimitError.
func (e *APIError) RetryIn() (time.Duration, bool) {
	if e.Status != http.StatusTooManyRequests {
		return 0, false
	}
	if e.RetryAt.IsZero() {
		return maxRetryIn, true
	}
	return min(max(time.Until(e.RetryAt), 0), maxRetryIn), true
}

// Unavailable tells a server error, a reached limit or a set another change
// still locks (409) from a refused request (provider.IsUnavailable).
func (e *APIError) Unavailable() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500 || retryable(e.Status)
}

func retryable(status int) bool {
	switch status {
	case http.StatusConflict, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (p *Provider) warnRedirect() {
	if p.baseURL == defaultBaseURL {
		return
	}
	p.warnOnce.Do(func() {
		slog.Warn("hetzner: API calls go to a test endpoint instead of Hetzner", "env", BaseURLEnv, "base_url", p.baseURL)
	})
}

// do sends one request and returns the body of a 2xx answer. 409 and
// 502/503/504 are retried twice; 429 is not, its error says when to retry.
func (p *Provider) do(ctx context.Context, cfg config, method, path string, body any) ([]byte, error) {
	p.warnRedirect()
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		data, err := p.once(ctx, cfg, method, path, payload)
		var ae *APIError
		if attempt < 2 && errors.As(err, &ae) && retryable(ae.Status) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(p.retryWait * time.Duration(attempt+1)):
			}
			continue
		}
		return data, err
	}
}

func (p *Provider) once(ctx context.Context, cfg config, method, path string, payload []byte) ([]byte, error) {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		// net/http errors name the URL, never the headers.
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("%s %s: read answer: %w", method, path, &provider.UnavailableError{Err: err})
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return data, nil
	}
	ae := &APIError{Status: resp.StatusCode}
	var eb struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &eb) == nil {
		ae.Code, ae.Message = eb.Error.Code, eb.Error.Message
	}
	// A server never should, but must not get the token into a log line.
	ae.Message = redact(ae.Message, cfg.APIToken)
	if resp.StatusCode == http.StatusTooManyRequests {
		if sec, err := strconv.ParseInt(resp.Header.Get("RateLimit-Reset"), 10, 64); err == nil && sec > 0 {
			ae.RetryAt = time.Unix(sec, 0)
		}
	}
	return nil, ae
}

func redact(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[redacted]")
}

func (p *Provider) getJSON(ctx context.Context, cfg config, path string, out any) error {
	data, err := p.do(ctx, cfg, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("GET %s: unexpected answer: %w", path, &provider.UnavailableError{Err: err})
	}
	return nil
}

type apiAction struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// action starts an RRSet action and waits until Hetzner reports it done.
func (p *Provider) action(ctx context.Context, cfg config, path string, body any) error {
	data, err := p.do(ctx, cfg, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	var resp struct {
		Action apiAction `json:"action"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return fmt.Errorf("POST %s: unexpected answer: %w", path, &provider.UnavailableError{Err: err})
	}
	return p.waitAction(ctx, cfg, resp.Action)
}

func (p *Provider) waitAction(ctx context.Context, cfg config, a apiAction) error {
	deadline := time.Now().Add(p.actionWait)
	for {
		switch a.Status {
		case "success":
			return nil
		case "error":
			if a.Error != nil {
				return fmt.Errorf("action %d failed: %s: %s", a.ID, a.Error.Code, redact(a.Error.Message, cfg.APIToken))
			}
			return fmt.Errorf("action %d failed", a.ID)
		}
		if a.ID == 0 {
			return errors.New("answer holds no action")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("action %d still %s after %s", a.ID, a.Status, p.actionWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.actionPoll):
		}
		var resp struct {
			Action apiAction `json:"action"`
		}
		if err := p.getJSON(ctx, cfg, fmt.Sprintf("/actions/%d", a.ID), &resp); err != nil {
			return fmt.Errorf("wait for action %d: %w", a.ID, err)
		}
		a = resp.Action
	}
}
