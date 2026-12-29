// Package rfc2136test runs an authoritative DNS server in the test process
// that takes TSIG-signed DNS UPDATE messages and keeps its zones in memory.
// It answers the way BIND does where it matters to the provider: TSIG errors
// come back as NOTAUTH with BADKEY, BADSIG or BADTIME, prerequisites are
// checked before any change, a CNAME never shares its name with other data,
// and a wildcard answers queries for names that do not exist. Unit tests and the sandbox use it; it is never part of a binary.
package rfc2136test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Change is one record the server added or removed, in order.
type Change struct {
	Op string // "add" or "del"
	RR string // presentation form
}

// Server is the fake. Create it with New, add keys and zones, then Start.
type Server struct {
	mu       sync.Mutex
	keys     map[string]string   // key FQDN -> base64 secret
	readOnly map[string]bool     // keys that may query but not update
	allowed  map[string][]uint16 // key FQDN -> types it may write, all when absent
	zones    map[string]bool     // zone FQDN
	records  map[string][]dns.RR
	history  []Change
	// dropUpdates is how many more updates are applied but not answered.
	dropUpdates int
	// hidden are types the server holds but leaves out of its answers.
	hidden map[uint16]bool
	srv    *dns.Server
	addr   string
}

// New returns a server for the given zones.
func New(zones ...string) *Server {
	s := &Server{
		keys:     map[string]string{},
		readOnly: map[string]bool{},
		allowed:  map[string][]uint16{},
		zones:    map[string]bool{},
		records:  map[string][]dns.RR{},
		hidden:   map[uint16]bool{},
	}
	for _, z := range zones {
		s.zones[canon(z)] = true
	}
	return s
}

// NewSecret returns a fresh random TSIG secret, so no test carries a fixed
// key that looks like a leaked one.
func NewSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// AddKey registers a key. A read-only key may query but every update with it
// is REFUSED, like a key the server's update policy does not name.
func (s *Server) AddKey(name, secret string, readOnly bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[canon(name)] = secret
	s.readOnly[canon(name)] = readOnly
}

// LimitKey lets a key change records of these types only, like "grant <key>
// zonesub A TXT;" in BIND: an update with any other type is REFUSED whole.
func (s *Server) LimitKey(name string, types ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed := []uint16{}
	for _, t := range types {
		allowed = append(allowed, typeCode(t))
	}
	s.allowed[canon(name)] = allowed
}

// Start listens on a free TCP port on 127.0.0.1.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.mu.Lock()
	secrets := make(map[string]string, len(s.keys))
	for k, v := range s.keys {
		secrets[k] = v
	}
	s.mu.Unlock()
	started := make(chan struct{})
	s.srv = &dns.Server{
		Listener:          ln,
		Net:               "tcp",
		TsigSecret:        secrets,
		Handler:           dns.HandlerFunc(s.serve),
		NotifyStartedFunc: func() { close(started) },
		// The default accept function turns UPDATE away as not implemented.
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
	}
	s.addr = ln.Addr().String()
	go func() { _ = s.srv.ActivateAndServe() }()
	select {
	case <-started:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("rfc2136test: server did not start")
	}
}

// Addr is the host:port the server listens on.
func (s *Server) Addr() string { return s.addr }

// Close stops the server.
func (s *Server) Close() {
	if s.srv != nil {
		_ = s.srv.Shutdown()
	}
}

// Seed adds a record in zone file form, such as "mail.example.test. 300 IN MX
// 10 mx.example.test.", as if an operator had written it.
func (s *Server) Seed(record string) error {
	rr, err := dns.NewRR(record)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apply(rr)
	return nil
}

// HideType makes queries answer as if there were no records of this type, as
// servers do with types of their own.
func (s *Server) HideType(typ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hidden[typeCode(typ)] = true
}

// Lookup returns the values of one name and type, sorted. TXT strings are
// joined.
func (s *Server) Lookup(name, typ string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := dns.StringToType[strings.ToUpper(typ)]
	var out []string
	for _, rr := range s.records[canon(name)] {
		if rr.Header().Rrtype == t {
			out = append(out, content(rr))
		}
	}
	sort.Strings(out)
	return out
}

// DropUpdateReplies makes the next n updates take effect without an answer:
// the server applies them and closes the connection, as when a reply is lost
// on the way back.
func (s *Server) DropUpdateReplies(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropUpdates = n
}

// History returns every change so far.
func (s *Server) History() []Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Change(nil), s.history...)
}

func canon(name string) string { return dns.Fqdn(strings.ToLower(strings.TrimSpace(name))) }

// typeCode reads a type name, also in the TYPE65402 form of RFC 3597.
func typeCode(typ string) uint16 {
	typ = strings.ToUpper(typ)
	if t, ok := dns.StringToType[typ]; ok {
		return t
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(typ, "TYPE"), 10, 16)
	if err != nil {
		panic("rfc2136test: unknown record type " + typ)
	}
	return uint16(n)
}

func content(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, ".")
	case *dns.TXT:
		return strings.Join(v.Txt, "")
	}
	return rr.String()
}

func (s *Server) serve(w dns.ResponseWriter, r *dns.Msg) {
	t := r.IsTsig()
	if t == nil {
		reply := new(dns.Msg)
		reply.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(reply)
		return
	}
	if err := w.TsigStatus(); err != nil {
		s.tsigFailure(w, r, t, err)
		return
	}
	reply := new(dns.Msg)
	reply.SetReply(r)
	reply.Authoritative = true
	switch r.Opcode {
	case dns.OpcodeQuery:
		s.query(r, reply)
	case dns.OpcodeUpdate:
		s.update(r, reply, t.Hdr.Name)
	default:
		reply.Rcode = dns.RcodeNotImplemented
	}
	if r.Opcode == dns.OpcodeUpdate && s.takeDrop() {
		_ = w.Close()
		return
	}
	reply.SetTsig(t.Hdr.Name, t.Algorithm, 300, time.Now().Unix())
	_ = w.WriteMsg(reply)
}

func (s *Server) takeDrop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropUpdates == 0 {
		return false
	}
	s.dropUpdates--
	return true
}

// tsigFailure answers NOTAUTH with an unsigned TSIG record carrying the error,
// as RFC 8945 section 5.3.2 asks.
func (s *Server) tsigFailure(w dns.ResponseWriter, r *dns.Msg, t *dns.TSIG, err error) {
	code := uint16(dns.RcodeBadSig)
	switch {
	case errors.Is(err, dns.ErrSecret):
		code = dns.RcodeBadKey
	case errors.Is(err, dns.ErrTime):
		code = dns.RcodeBadTime
	}
	reply := new(dns.Msg)
	reply.SetRcode(r, dns.RcodeNotAuth)
	reply.Extra = append(reply.Extra, &dns.TSIG{
		Hdr:        dns.RR_Header{Name: t.Hdr.Name, Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm:  t.Algorithm,
		TimeSigned: uint64(time.Now().Unix()),
		Fudge:      t.Fudge,
		OrigId:     r.Id,
		Error:      code,
	})
	buf, packErr := reply.Pack()
	if packErr != nil {
		return
	}
	_, _ = w.Write(buf)
}

// zoneOf returns the served zone that contains name, or "".
func (s *Server) zoneOf(name string) string {
	best := ""
	for z := range s.zones {
		if dns.IsSubDomain(z, name) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

func (s *Server) query(r, reply *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(r.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return
	}
	q := r.Question[0]
	name := canon(q.Name)
	if q.Qtype == 65282 {
		// Technitium refuses queries for its own APP type.
		reply.Rcode = dns.RcodeRefused
		return
	}
	zone := s.zoneOf(name)
	if zone == "" {
		reply.Rcode = dns.RcodeRefused
		reply.Authoritative = false
		return
	}
	rrs := s.records[name]
	if !s.exists(name) {
		if rrs = s.wildcard(name, zone); len(rrs) == 0 {
			reply.Rcode = dns.RcodeNameError
			return
		}
	}
	for _, rr := range rrs {
		h := rr.Header()
		if s.hidden[h.Rrtype] {
			continue
		}
		if h.Rrtype == q.Qtype || (h.Rrtype == dns.TypeCNAME && q.Qtype != dns.TypeCNAME) {
			answer := dns.Copy(rr)
			answer.Header().Name = name
			reply.Answer = append(reply.Answer, answer)
		}
	}
}

// exists reports whether name has records or a name below it does.
func (s *Server) exists(name string) bool {
	for n := range s.records {
		if dns.IsSubDomain(name, n) {
			return true
		}
	}
	return false
}

// wildcard returns the records that answer for a name that does not exist:
// those of "*" directly below its closest existing ancestor (RFC 4592).
func (s *Server) wildcard(name, zone string) []dns.RR {
	for name != zone {
		i, end := dns.NextLabel(name, 0)
		if end {
			return nil
		}
		name = name[i:]
		if name == zone || s.exists(name) {
			return s.records["*."+name]
		}
	}
	return nil
}

func (s *Server) update(r, reply *dns.Msg, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(r.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return
	}
	zone := canon(r.Question[0].Name)
	if !s.zones[zone] {
		reply.Rcode = dns.RcodeNotAuth
		return
	}
	if s.readOnly[key] {
		reply.Rcode = dns.RcodeRefused
		return
	}
	for _, rr := range append(append([]dns.RR{}, r.Answer...), r.Ns...) {
		if !dns.IsSubDomain(zone, canon(rr.Header().Name)) {
			reply.Rcode = dns.RcodeNotZone
			return
		}
	}
	if rc := s.prerequisites(r.Answer); rc != dns.RcodeSuccess {
		reply.Rcode = rc
		return
	}
	if allowed, limited := s.allowed[key]; limited {
		for _, rr := range r.Ns {
			if !slices.Contains(allowed, rr.Header().Rrtype) {
				reply.Rcode = dns.RcodeRefused
				return
			}
		}
	}
	for _, rr := range r.Ns {
		s.apply(rr)
	}
}

// prerequisites checks RFC 2136 section 2.4. Value-dependent RRset checks are
// not used by the provider and not implemented.
func (s *Server) prerequisites(rrs []dns.RR) int {
	for _, rr := range rrs {
		h := rr.Header()
		name := canon(h.Name)
		has := func(t uint16) bool {
			for _, x := range s.records[name] {
				if t == dns.TypeANY || x.Header().Rrtype == t {
					return true
				}
			}
			return false
		}
		switch {
		case h.Class == dns.ClassANY && h.Rrtype == dns.TypeANY:
			if !has(dns.TypeANY) {
				return dns.RcodeNameError
			}
		case h.Class == dns.ClassANY:
			if !has(h.Rrtype) {
				return dns.RcodeNXRrset
			}
		case h.Class == dns.ClassNONE && h.Rrtype == dns.TypeANY:
			if has(dns.TypeANY) {
				return dns.RcodeYXDomain
			}
		case h.Class == dns.ClassNONE:
			if has(h.Rrtype) {
				return dns.RcodeYXRrset
			}
		default:
			return dns.RcodeFormatError
		}
	}
	return dns.RcodeSuccess
}

func (s *Server) apply(rr dns.RR) {
	h := rr.Header()
	name := canon(h.Name)
	cur := s.records[name]
	switch h.Class {
	case dns.ClassINET:
		add := dns.Copy(rr)
		add.Header().Name = name
		isCNAME := h.Rrtype == dns.TypeCNAME
		for i, x := range cur {
			xCNAME := x.Header().Rrtype == dns.TypeCNAME
			if isCNAME && xCNAME {
				// A second CNAME replaces the first, as in BIND.
				cur[i] = add
				s.log("del", x)
				s.log("add", add)
				return
			}
			if isCNAME != xCNAME {
				return // CNAME and other data: ignored, as RFC 2136 3.4.2.2 asks
			}
			if dns.IsDuplicate(x, add) {
				x.Header().Ttl = h.Ttl
				return
			}
		}
		s.records[name] = append(cur, add)
		s.log("add", add)
	case dns.ClassANY:
		keep := cur[:0]
		for _, x := range cur {
			if h.Rrtype == dns.TypeANY || x.Header().Rrtype == h.Rrtype {
				s.log("del", x)
				continue
			}
			keep = append(keep, x)
		}
		s.set(name, keep)
	case dns.ClassNONE:
		match := dns.Copy(rr)
		match.Header().Class = dns.ClassINET
		match.Header().Name = name
		keep := cur[:0]
		for _, x := range cur {
			if dns.IsDuplicate(x, match) {
				s.log("del", x)
				continue
			}
			keep = append(keep, x)
		}
		s.set(name, keep)
	}
}

func (s *Server) set(name string, rrs []dns.RR) {
	if len(rrs) == 0 {
		delete(s.records, name)
		return
	}
	s.records[name] = rrs
}

func (s *Server) log(op string, rr dns.RR) {
	s.history = append(s.history, Change{Op: op, RR: fmt.Sprintf("%s %s %s", strings.TrimSuffix(rr.Header().Name, "."), dns.TypeToString[rr.Header().Rrtype], content(rr))})
}
