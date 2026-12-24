// Package rfc2136 writes records with DNS UPDATE (RFC 2136) signed with a
// TSIG key (RFC 8945). It works with any authoritative server that accepts
// signed updates: BIND, PowerDNS, Knot, Technitium and others.
//
// Records are read with direct, non-recursive queries to the configured
// server, one query per record type. No zone transfer is needed. A record has
// no ID of its own on such a server, so record IDs are rrset IDs (type, name,
// value) and every write adds or removes exactly one value.
package rfc2136

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/rrset"
)

// ID is the provider type.
const ID = "rfc2136"

const (
	defaultTTL = 300
	// tsigFudge is the clock difference a TSIG signature tolerates, in
	// seconds. 300 is what every server uses.
	tsigFudge = 300
	// exchangeTimeout bounds one request to the server.
	exchangeTimeout = 10 * time.Second
	// checkLabel is the name ValidateConfig writes and removes again when it
	// knows the zone.
	checkLabel = "_nurproxy-check"
	// checkCleanupTimeout bounds the removal of the check record after its
	// write failed.
	checkCleanupTimeout = 5 * time.Second
	// txtChunk is the longest character-string a TXT record holds.
	txtChunk = 255
)

// algorithms maps the accepted spellings to the TSIG algorithm names.
var algorithms = map[string]string{
	"hmac-sha256": dns.HmacSHA256,
	"hmac-sha512": dns.HmacSHA512,
	"hmac-sha384": dns.HmacSHA384,
	"hmac-sha224": dns.HmacSHA224,
	"hmac-sha1":   dns.HmacSHA1,
}

func init() {
	provider.Register(New())
}

// Provider talks DNS UPDATE to one primary server per config.
type Provider struct {
	// now signs requests; tests move it to provoke a clock error.
	now func() time.Time
}

// New returns the provider.
func New() *Provider { return &Provider{now: time.Now} }

func (p *Provider) Info() provider.ProviderInfo {
	return provider.ProviderInfo{
		ID:          ID,
		Name:        "RFC 2136 (BIND, PowerDNS, Knot, …)",
		Description: "Any authoritative DNS server that accepts dynamic updates signed with a TSIG key",
		Website:     "https://www.rfc-editor.org/rfc/rfc2136",
		RecordTypes: []string{"A", "AAAA", "CNAME", "TXT"},
		ConfigFields: []provider.ConfigField{
			{Key: "server", Label: "Server", Required: true, Placeholder: "ns1.example.net:53",
				Help: "Host and port of the primary server that takes the updates. Port 53 if left out."},
			{Key: "tsig_key_name", Label: "TSIG key name", Required: true, Placeholder: "nurproxy",
				Help: "The key name exactly as the server knows it."},
			{Key: "tsig_algorithm", Label: "TSIG algorithm", Placeholder: "hmac-sha256",
				Help: "hmac-sha256 if left empty. hmac-sha512 also works; use hmac-sha1 only for servers that know nothing newer."},
			{Key: "tsig_secret", Label: "TSIG secret", Secret: true, Required: true,
				Help: "The base64 secret of the key."},
			{Key: "default_ttl", Label: "Default TTL", Placeholder: "300",
				Help: "TTL in seconds for records written without one."},
		},
		Permissions: []string{
			"Dynamic updates with this key for every zone NurProxy should manage: A, AAAA, CNAME and TXT below the zone apex, A and AAAA also on it",
			"Queries from NurProxy's address answered for those zones (no zone transfer needed)",
			"BIND: update-policy { grant <key> zonesub ANY; }; in each zone",
			"PowerDNS: dnsupdate=yes, the key imported with pdnsutil, TSIG-ALLOW-DNSUPDATE set to the key and ALLOW-DNSUPDATE-FROM to NurProxy's address in each zone",
			"Knot: an ACL with the key, action update, assigned to each zone",
			"Technitium: the key under Settings → TSIG, zone option Dynamic Updates allowed with that key",
		},
		HelpPage:   "rfc2136",
		ListsZones: false,
		ApexCNAME:  false,
		// A hidden primary has to notify its secondaries and they have to
		// transfer the change before an ACME server sees the TXT record.
		PropagationTimeout: 5 * time.Minute,
	}
}

func (p *Provider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{
		"type": "object",
		"properties": {
			"server": {"type": "string", "description": "Primary server as host:port"},
			"tsig_key_name": {"type": "string", "description": "TSIG key name"},
			"tsig_algorithm": {"type": "string", "description": "TSIG algorithm, hmac-sha256 by default"},
			"tsig_secret": {"type": "string", "description": "TSIG secret, base64"},
			"default_ttl": {"type": ["integer", "string"], "description": "TTL in seconds for records without one"},
			"zone_id": {"type": "string", "description": "Zone name, set by NurProxy"}
		},
		"required": ["server", "tsig_key_name", "tsig_secret"]
	}`)
}

// rawConfig is the stored config. default_ttl may come as a number or as the
// string a form field produces.
type rawConfig struct {
	Server     string          `json:"server"`
	KeyName    string          `json:"tsig_key_name"`
	Algorithm  string          `json:"tsig_algorithm"`
	Secret     string          `json:"tsig_secret"`
	DefaultTTL json.RawMessage `json:"default_ttl"`
	ZoneID     string          `json:"zone_id"`
}

// config is a checked config, ready for the wire.
type config struct {
	server     string
	keyName    string // FQDN, lower case
	algorithm  string // dns.Hmac* name
	secret     string // base64, as the server has it
	defaultTTL uint32
	zone       string // FQDN, lower case; empty when no zone is merged in
}

func parseConfig(raw json.RawMessage) (*config, error) {
	var rc rawConfig
	if err := json.Unmarshal(raw, &rc); err != nil {
		return nil, fmt.Errorf("rfc2136: config is not a JSON object: %w", err)
	}
	c := &config{}
	server := strings.TrimSpace(rc.Server)
	if server == "" {
		return nil, errors.New("rfc2136: server is required")
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil || host == "" {
		return nil, fmt.Errorf("rfc2136: server %q is not host:port", rc.Server)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("rfc2136: server %q has an invalid port", rc.Server)
	}
	c.server = server

	name := strings.ToLower(strings.TrimSpace(rc.KeyName))
	if name == "" {
		return nil, errors.New("rfc2136: TSIG key name is required")
	}
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, fmt.Errorf("rfc2136: TSIG key name %q is not a valid DNS name", rc.KeyName)
	}
	c.keyName = dns.Fqdn(name)

	alg := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rc.Algorithm), "."))
	if alg == "" {
		alg = "hmac-sha256"
	}
	if !strings.HasPrefix(alg, "hmac-") {
		alg = "hmac-" + alg
	}
	var ok bool
	if c.algorithm, ok = algorithms[alg]; !ok {
		return nil, fmt.Errorf("rfc2136: unsupported TSIG algorithm %q, use hmac-sha256 or hmac-sha512", rc.Algorithm)
	}

	secret := strings.Join(strings.Fields(rc.Secret), "")
	if secret == "" {
		return nil, errors.New("rfc2136: TSIG secret is required")
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		// The decoder's error names the offending byte offset only; the
		// secret itself must not end up in a message.
		return nil, errors.New("rfc2136: TSIG secret is not valid base64")
	}
	c.secret = secret

	c.defaultTTL = defaultTTL
	if s := strings.Trim(strings.TrimSpace(string(rc.DefaultTTL)), `"`); s != "" && s != "null" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 604800 {
			return nil, fmt.Errorf("rfc2136: default TTL %q must be between 1 and 604800 seconds", s)
		}
		c.defaultTTL = uint32(n)
	}

	if z := strings.TrimSpace(rc.ZoneID); z != "" {
		c.zone = dns.Fqdn(strings.ToLower(z))
	}
	return c, nil
}

// withZone parses raw and insists on a zone, which every record call needs.
func withZone(raw json.RawMessage) (*config, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	if c.zone == "" {
		return nil, errors.New("rfc2136: no zone in config")
	}
	return c, nil
}

// inZone returns name as a lower-case FQDN, or an error when it lies outside
// the zone.
func (c *config) inZone(name string) (string, error) {
	fqdn := dns.Fqdn(strings.ToLower(strings.TrimSpace(name)))
	if !dns.IsSubDomain(c.zone, fqdn) {
		return "", fmt.Errorf("rfc2136: %s is not in zone %s", strings.TrimSuffix(fqdn, "."), strings.TrimSuffix(c.zone, "."))
	}
	return fqdn, nil
}

// ValidateConfig checks the settings and asks the server. Without a zone it
// sends a signed query, which catches an unreachable server and, on servers
// that check signatures on queries (BIND, Knot, the test server), a wrong
// key. With a zone it writes and removes a TXT record, because only a real
// update proves the key may write; an empty UPDATE message checks nothing.
func (p *Provider) ValidateConfig(ctx context.Context, raw json.RawMessage) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if c.zone == "" {
		m := new(dns.Msg)
		m.SetQuestion(".", dns.TypeSOA)
		m.RecursionDesired = false
		_, err := p.exchange(ctx, c, m, kindProbe)
		return err
	}
	rr := &dns.TXT{
		Hdr: dns.RR_Header{Name: checkLabel + "." + c.zone, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{"nurproxy-check-" + randomHex()},
	}
	add := c.update()
	add.Insert([]dns.RR{dns.Copy(rr)})
	if _, err := p.exchange(ctx, c, add, kindUpdate); err != nil {
		// Without an answer the server may still have written the record
		// (a lost reply, a timeout), so try to remove it before giving up.
		// A refused write left nothing behind and refuses this one too.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), checkCleanupTimeout)
		defer cancel()
		del := c.update()
		del.Remove([]dns.RR{dns.Copy(rr)})
		_, _ = p.exchange(cleanup, c, del, kindUpdate)
		return err
	}
	del := c.update()
	del.Remove([]dns.RR{dns.Copy(rr)})
	if _, err := p.exchange(ctx, c, del, kindUpdate); err != nil {
		return fmt.Errorf("rfc2136: the check record %s was written but could not be removed: %w", strings.TrimSuffix(rr.Hdr.Name, "."), err)
	}
	return nil
}

// ListZones is not supported: zones are entered by hand.
func (p *Provider) ListZones(context.Context, json.RawMessage) ([]provider.Zone, error) {
	return nil, errors.New("rfc2136: the server cannot list zones, add them by name")
}

func (p *Provider) CreateRecord(ctx context.Context, raw json.RawMessage, rec provider.Record) (string, error) {
	c, err := withZone(raw)
	if err != nil {
		return "", err
	}
	rrs, fqdn, err := c.toRRs(rec)
	if err != nil {
		return "", err
	}
	m := c.update()
	if rrs[0].Header().Rrtype == dns.TypeCNAME {
		if fqdn == c.zone {
			return "", fmt.Errorf("rfc2136: a CNAME at the zone apex %s is not possible on a plain DNS server", strings.TrimSuffix(fqdn, "."))
		}
		// A CNAME must be the only record at its name.
		m.NameNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: fqdn}}})
	} else {
		// Servers silently drop other data next to a CNAME; the
		// prerequisite turns that into an error.
		m.RRsetNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeCNAME}}})
	}
	m.Insert(rrs)
	if _, err := p.exchange(ctx, c, m, kindUpdate); err != nil {
		return "", err
	}
	return recordID(rec.Type, fqdn, rec.Content), nil
}

func (p *Provider) UpdateRecord(ctx context.Context, raw json.RawMessage, recordID string, rec provider.Record) error {
	c, err := withZone(raw)
	if err != nil {
		return err
	}
	old, err := c.parseID(recordID)
	if err != nil {
		return err
	}
	oldRRs, _, err := c.toRRs(old)
	if err != nil {
		return err
	}
	newRRs, fqdn, err := c.toRRs(rec)
	if err != nil {
		return err
	}
	if newRRs[0].Header().Rrtype == dns.TypeCNAME && fqdn == c.zone {
		return fmt.Errorf("rfc2136: a CNAME at the zone apex %s is not possible on a plain DNS server", strings.TrimSuffix(fqdn, "."))
	}
	// Removal and insert travel in one message, so the server applies both
	// or neither.
	m := c.update()
	m.Remove(oldRRs)
	m.Insert(newRRs)
	_, err = p.exchange(ctx, c, m, kindUpdate)
	return err
}

// DeleteRecord removes the one value the ID names. Removing a value that is
// not there is not an error in DNS UPDATE, so a second delete returns nil.
func (p *Provider) DeleteRecord(ctx context.Context, raw json.RawMessage, recordID string) error {
	c, err := withZone(raw)
	if err != nil {
		return err
	}
	rec, err := c.parseID(recordID)
	if err != nil {
		return err
	}
	rrs, _, err := c.toRRs(rec)
	if err != nil {
		return err
	}
	m := c.update()
	m.Remove(rrs)
	_, err = p.exchange(ctx, c, m, kindUpdate)
	return err
}

func (p *Provider) GetRecord(ctx context.Context, raw json.RawMessage, recordID string) (*provider.Record, error) {
	c, err := withZone(raw)
	if err != nil {
		return nil, err
	}
	want, err := c.parseID(recordID)
	if err != nil {
		return nil, err
	}
	recs, err := p.ListRecords(ctx, raw, want.Name, want.Type)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if r.ID == recordID {
			return &r, nil
		}
	}
	return nil, fmt.Errorf("rfc2136: %s %s %q: %w", want.Type, want.Name, want.Content, provider.ErrRecordNotFound)
}

// queryTypes are the types ListRecords asks for when no type is given. ANY
// is not used: servers may answer it with a minimal reply (RFC 8482).
var queryTypes = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT}

func (p *Provider) ListRecords(ctx context.Context, raw json.RawMessage, name, recordType string) ([]provider.Record, error) {
	c, err := withZone(raw)
	if err != nil {
		return nil, err
	}
	fqdn, err := c.inZone(name)
	if err != nil {
		return nil, err
	}
	types := queryTypes
	if recordType != "" {
		t, ok := dns.StringToType[strings.ToUpper(recordType)]
		if !ok {
			return nil, fmt.Errorf("rfc2136: unknown record type %q", recordType)
		}
		types = []uint16{t}
	}
	var out []provider.Record
	for _, t := range types {
		m := new(dns.Msg)
		m.SetQuestion(fqdn, t)
		m.RecursionDesired = false
		r, err := p.exchange(ctx, c, m, kindQuery)
		if err != nil {
			return nil, err
		}
		for _, rr := range r.Answer {
			h := rr.Header()
			// A query for A at a CNAME answers with the CNAME (and maybe its
			// target); only the asked type at the asked name counts.
			if h.Rrtype != t || !strings.EqualFold(h.Name, fqdn) {
				continue
			}
			rec, ok := fromRR(rr)
			if !ok {
				continue
			}
			rec.ID = recordID(rec.Type, rec.Name, rec.Content)
			out = append(out, rec)
		}
	}
	return out, nil
}

// update starts an UPDATE message for the config's zone.
func (c *config) update() *dns.Msg {
	m := new(dns.Msg)
	m.SetUpdate(c.zone)
	return m
}

func (c *config) parseID(id string) (provider.Record, error) {
	parsed, err := rrset.Parse(id)
	if err != nil {
		return provider.Record{}, fmt.Errorf("rfc2136: %w", err)
	}
	return provider.Record{Type: parsed.Type, Name: parsed.Name, Content: parsed.Content}, nil
}

// toRRs turns a record into the resource records that carry it (TXT values
// longer than 255 bytes are split into several strings of one record).
func (c *config) toRRs(rec provider.Record) ([]dns.RR, string, error) {
	fqdn, err := c.inZone(rec.Name)
	if err != nil {
		return nil, "", err
	}
	ttl := c.defaultTTL
	if rec.TTL > 0 {
		ttl = uint32(rec.TTL)
	}
	typ := strings.ToUpper(rec.Type)
	hdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: fqdn, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
	}
	content := strings.TrimSpace(rec.Content)
	switch typ {
	case "A":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() == nil {
			return nil, "", fmt.Errorf("rfc2136: %q is not an IPv4 address", rec.Content)
		}
		return []dns.RR{&dns.A{Hdr: hdr(dns.TypeA), A: ip.To4()}}, fqdn, nil
	case "AAAA":
		ip := net.ParseIP(content)
		if ip == nil || ip.To4() != nil {
			return nil, "", fmt.Errorf("rfc2136: %q is not an IPv6 address", rec.Content)
		}
		return []dns.RR{&dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: ip}}, fqdn, nil
	case "CNAME":
		target := strings.ToLower(content)
		if _, ok := dns.IsDomainName(target); !ok || target == "" {
			return nil, "", fmt.Errorf("rfc2136: %q is not a host name", rec.Content)
		}
		return []dns.RR{&dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: dns.Fqdn(target)}}, fqdn, nil
	case "TXT":
		return []dns.RR{&dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: splitTXT(rec.Content)}}, fqdn, nil
	}
	return nil, "", fmt.Errorf("rfc2136: record type %q is not supported", rec.Type)
}

// fromRR turns an answer record into a provider record with the content in
// the form toRRs reads, so IDs from ListRecords and CreateRecord agree.
func fromRR(rr dns.RR) (provider.Record, bool) {
	h := rr.Header()
	rec := provider.Record{Name: strings.TrimSuffix(strings.ToLower(h.Name), "."), TTL: int(h.Ttl)}
	switch v := rr.(type) {
	case *dns.A:
		rec.Type, rec.Content = "A", v.A.String()
	case *dns.AAAA:
		rec.Type, rec.Content = "AAAA", v.AAAA.String()
	case *dns.CNAME:
		rec.Type, rec.Content = "CNAME", strings.TrimSuffix(strings.ToLower(v.Target), ".")
	case *dns.TXT:
		rec.Type, rec.Content = "TXT", strings.Join(v.Txt, "")
	default:
		return provider.Record{}, false
	}
	return rec, true
}

// recordID builds the rrset ID with the content normalised the way fromRR
// reports it.
func recordID(typ, name, content string) string {
	typ = strings.ToUpper(typ)
	content = strings.TrimSpace(content)
	switch typ {
	case "A", "AAAA":
		if ip := net.ParseIP(content); ip != nil {
			content = ip.String()
		}
	case "CNAME":
		content = strings.TrimSuffix(strings.ToLower(content), ".")
	case "TXT":
		content = strings.Join(splitTXT(content), "")
	}
	return rrset.ID{Type: typ, Name: name, Content: content}.String()
}

func splitTXT(s string) []string {
	if s == "" {
		return []string{""}
	}
	var out []string
	for len(s) > txtChunk {
		out = append(out, s[:txtChunk])
		s = s[txtChunk:]
	}
	return append(out, s)
}

func randomHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
