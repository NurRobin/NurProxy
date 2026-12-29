// Package rfc2136 writes records with DNS UPDATE (RFC 2136) signed with a
// TSIG key (RFC 8945). It works with any authoritative server that accepts
// signed updates: BIND, PowerDNS, Knot, Technitium and others.
//
// Records are read with direct, non-recursive queries to the configured
// server, one query per record type. No zone transfer is needed. A server
// answers for a name covered by a wildcard as if the name had records, so an
// answer only counts after an UPDATE message with nothing but a prerequisite
// (RFC 2136 section 2.4) confirmed that the name exists. A record has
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
	"slices"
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
// that check signatures on queries (BIND, the test server), a wrong key. With a zone it writes and removes a TXT record, because only a real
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
	oldRRs, err := p.storedRRs(ctx, c, old)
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
	rrs, err := p.storedRRs(ctx, c, rec)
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

// queryTypes are the types NurProxy writes itself. ANY is not used: servers
// may answer it with a minimal reply (RFC 8482). CNAME comes first: with one
// at the name there is nothing else to ask for, and asking would make the
// server follow it.
var queryTypes = []uint16{dns.TypeCNAME, dns.TypeA, dns.TypeAAAA, dns.TypeTXT}

// otherTypes are the remaining types that keep a CNAME off a name. DNSSEC
// types are left out: they may stand next to one.
var otherTypes = []uint16{
	dns.TypeMX, dns.TypeSRV, dns.TypeCAA, dns.TypeNS, dns.TypeHTTPS, dns.TypeSVCB,
	dns.TypeTLSA, dns.TypeSSHFP, dns.TypePTR, dns.TypeDNAME, dns.TypeDS, dns.TypeNAPTR,
	dns.TypeURI, dns.TypeLOC, dns.TypeSMIMEA, dns.TypeOPENPGPKEY, dns.TypeCERT,
	dns.TypeHINFO, dns.TypeRP, dns.TypeSPF, dns.TypeAFSDB, dns.TypeKX, dns.TypeAPL,
	dns.TypeHIP, dns.TypeDHCID, dns.TypeEUI48, dns.TypeEUI64,
	65280, 65282, // Technitium's ANAME and APP
	65401, 65402, // PowerDNS's ALIAS and LUA
}

// ListRecords returns the records at name. Without a type it covers every
// type that keeps a CNAME off the name, because a takeover deletes what is
// listed here before it creates one. When the name also has records it can
// detect but not read, the rest comes with provider.ErrUnreadableRecords. At the zone apex, where no CNAME can go, only the types NurProxy
// writes are listed.
func (p *Provider) ListRecords(ctx context.Context, raw json.RawMessage, name, recordType string) ([]provider.Record, error) {
	c, err := withZone(raw)
	if err != nil {
		return nil, err
	}
	fqdn, err := c.inZone(name)
	if err != nil {
		return nil, err
	}
	if recordType != "" {
		t, ok := dns.StringToType[strings.ToUpper(recordType)]
		if !ok {
			return nil, fmt.Errorf("rfc2136: unknown record type %q", recordType)
		}
		rrs, err := p.query(ctx, c, fqdn, t)
		if err != nil || len(rrs) == 0 {
			return nil, err
		}
		if exists, err := p.nameExists(ctx, c, fqdn); err != nil || !exists {
			return nil, err
		}
		return toRecords(rrs), nil
	}

	if exists, err := p.nameExists(ctx, c, fqdn); err != nil || !exists {
		return nil, err
	}
	var rrs []dns.RR
	var unread []uint16
	for _, t := range queryTypes {
		found, err := p.query(ctx, c, fqdn, t)
		if err != nil {
			return nil, err
		}
		if t == dns.TypeCNAME && len(found) > 0 {
			return toRecords(found), nil
		}
		if len(found) == 0 {
			unread = append(unread, t)
		}
		rrs = append(rrs, found...)
	}
	if fqdn == c.zone {
		return toRecords(rrs), nil
	}
	others, err := p.queryOthers(ctx, c, fqdn, unread)
	if err != nil && !errors.Is(err, provider.ErrUnreadableRecords) {
		return nil, err
	}
	return toRecords(append(rrs, others...)), err
}

// query returns the records of type t the server answers with for fqdn,
// synthesized ones included.
func (p *Provider) query(ctx context.Context, c *config, fqdn string, t uint16) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(fqdn, t)
	m.RecursionDesired = false
	r, err := p.exchange(ctx, c, m, kindQuery)
	if err != nil {
		return nil, err
	}
	answer := r.Answer
	if t == dns.TypeNS {
		// The NS records of a delegated name come as a referral.
		answer = append(answer, r.Ns...)
	}
	var out []dns.RR
	for _, rr := range answer {
		// A query for A at a CNAME answers with the CNAME (and maybe its
		// target); only the asked type at the asked name counts.
		if h := rr.Header(); h.Rrtype == t && strings.EqualFold(h.Name, fqdn) {
			out = append(out, rr)
		}
	}
	return out, nil
}

// queryOthers returns the records of otherTypes at fqdn. unread are the types
// already asked for without an answer; the server may still hold them, such as
// the glue address of a delegated name. One message asks whether there are any
// of either, so the usual name without them costs one request. Records that
// stay unread are reported as provider.ErrUnreadableRecords, with the others.
func (p *Provider) queryOthers(ctx context.Context, c *config, fqdn string, unread []uint16) ([]dns.RR, error) {
	used, err := p.anyTypeExists(ctx, c, fqdn, slices.Concat(unread, otherTypes))
	if err != nil || !used {
		return nil, err
	}
	var out []dns.RR
	for _, t := range otherTypes {
		// Some servers refuse queries for types of their own, so an error
		// only matters when the check below finds records left unread.
		found, err := p.query(ctx, c, fqdn, t)
		if err != nil || len(found) == 0 {
			unread = append(unread, t)
		}
		out = append(out, found...)
	}
	used, err = p.anyTypeExists(ctx, c, fqdn, unread)
	if err != nil {
		return nil, err
	}
	if used {
		return out, fmt.Errorf("rfc2136: %s: %w (%s): check the name on the server", strings.TrimSuffix(fqdn, "."), provider.ErrUnreadableRecords, c.server)
	}
	return out, nil
}

// nameExists reports whether fqdn itself has records, as opposed to being
// answered from a wildcard. The message changes nothing.
func (p *Provider) nameExists(ctx context.Context, c *config, fqdn string) (bool, error) {
	if fqdn == c.zone {
		return true, nil
	}
	m := c.update()
	m.NameUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: fqdn}}})
	r, err := p.exchange(ctx, c, m, kindCheck)
	if err != nil {
		return false, err
	}
	return r.Rcode == dns.RcodeSuccess, nil
}

// anyTypeExists reports whether fqdn itself has records of any of types.
func (p *Provider) anyTypeExists(ctx context.Context, c *config, fqdn string, types []uint16) (bool, error) {
	m := c.update()
	for _, t := range types {
		m.RRsetNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: fqdn, Rrtype: t}}})
	}
	r, err := p.exchange(ctx, c, m, kindCheck)
	if err != nil {
		return false, err
	}
	return r.Rcode != dns.RcodeSuccess, nil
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

// storedRRs returns the resource records an ID stands for, as the server
// holds them, so removing them matches. A TXT value is looked up because the
// server may hold it split into other strings than toRRs would make.
func (p *Provider) storedRRs(ctx context.Context, c *config, rec provider.Record) ([]dns.RR, error) {
	switch rec.Type {
	case "A", "AAAA", "CNAME":
		rrs, _, err := c.toRRs(rec)
		return rrs, err
	case "TXT":
		rrs, fqdn, err := c.toRRs(rec)
		if err != nil {
			return nil, err
		}
		found, err := p.query(ctx, c, fqdn, dns.TypeTXT)
		if err != nil {
			return nil, err
		}
		want := recordID(rec.Type, rec.Name, rec.Content)
		var stored []dns.RR
		for _, rr := range found {
			if fromRR(rr).ID == want {
				stored = append(stored, rr)
			}
		}
		if len(stored) > 0 {
			return stored, nil
		}
		return rrs, nil
	}
	fqdn, err := c.inZone(rec.Name)
	if err != nil {
		return nil, err
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s 0 IN %s %s", fqdn, rec.Type, rec.Content))
	if err != nil || rr == nil {
		return nil, fmt.Errorf("rfc2136: cannot read the %s record %q at %s", rec.Type, rec.Content, rec.Name)
	}
	return []dns.RR{rr}, nil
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

func toRecords(rrs []dns.RR) []provider.Record {
	out := make([]provider.Record, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, fromRR(rr))
	}
	return out
}

// fromRR turns an answer record into a provider record with the content in
// the form toRRs reads, so IDs from ListRecords and CreateRecord agree. Types
// NurProxy does not write keep their presentation form.
func fromRR(rr dns.RR) provider.Record {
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
		// name, TTL, class, type, data
		fields := strings.SplitN(rr.String(), "\t", 5)
		rec.Type, rec.Content = dns.Type(h.Rrtype).String(), fields[len(fields)-1]
	}
	rec.ID = recordID(rec.Type, rec.Name, rec.Content)
	return rec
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
