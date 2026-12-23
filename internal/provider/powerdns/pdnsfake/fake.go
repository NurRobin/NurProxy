// Package pdnsfake is an in-memory stand-in for the parts of the PowerDNS
// Authoritative HTTP API (/api/v1) the powerdns provider uses: reading the
// server, listing zones, reading a zone's RRsets (with the rrset_name and
// rrset_type filters) and changing them with PATCH (changetype REPLACE and
// DELETE). Unit tests and the sandbox run the real provider against it;
// nothing here talks to a PowerDNS server.
//
// Like PowerDNS it checks the X-API-Key header, wants absolute names, quoted
// TXT values and fully qualified CNAME targets, and refuses a CNAME next to
// any other record, including the SOA and NS at the zone apex.
package pdnsfake

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Record is one value of an RRset as the API represents it.
type Record struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// RRset is one record set as the API represents it. Name is absolute (with
// the trailing dot).
type RRset struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []Record `json:"records"`
}

type zone struct {
	name   string // absolute, lower case
	kind   string
	rrsets map[string]*RRset // "name|TYPE"
}

// Fake is an http.Handler serving /api/v1. Create it with New.
type Fake struct {
	mu       sync.Mutex
	apiKey   string
	serverID string
	daemon   string
	zones    []*zone

	// IgnoreFilters makes GET zone return every RRset whatever rrset_name and
	// rrset_type say, as servers before the filters existed do.
	IgnoreFilters bool

	failStatus int
	failCount  int
	requests   int
	patches    int
	history    []string
}

// New returns a fake for server "localhost" that accepts apiKey and holds no
// zones.
func New(apiKey string) *Fake {
	return &Fake{apiKey: apiKey, serverID: "localhost", daemon: "authoritative"}
}

// SetServer changes the server ID the fake answers to and the daemon type
// it reports ("recursor" for a PowerDNS Recursor).
func (f *Fake) SetServer(id, daemonType string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serverID, f.daemon = id, daemonType
}

// AddZone adds a zone of the given kind (Native, Master, Slave, ...) with an
// SOA and an NS record at its apex. name may leave out the trailing dot.
func (f *Fake) AddZone(name, kind string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	abs := absolute(name)
	z := &zone{name: abs, kind: kind, rrsets: map[string]*RRset{}}
	z.rrsets[key(abs, "SOA")] = &RRset{Name: abs, Type: "SOA", TTL: 3600,
		Records: []Record{{Content: "ns1." + abs + " hostmaster." + abs + " 1 10800 3600 604800 3600"}}}
	z.rrsets[key(abs, "NS")] = &RRset{Name: abs, Type: "NS", TTL: 3600,
		Records: []Record{{Content: "ns1." + abs}}}
	f.zones = append(f.zones, z)
}

// Fail makes the next n requests answer with status.
func (f *Fake) Fail(n, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failCount, f.failStatus = n, status
}

// Requests returns how many requests reached the fake, and how many of them
// were PATCHes.
func (f *Fake) Requests() (all, patches int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.patches
}

// History lists every change, oldest first, as "REPLACE <name> <TYPE> <ttl>
// <content>|<content>..." or "DELETE <name> <TYPE>". Names are absolute.
func (f *Fake) History() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.history...)
}

// RRset returns a copy of one record set, or nil. name may leave out the
// trailing dot.
func (f *Fake) RRset(zoneName, name, typ string) *RRset {
	f.mu.Lock()
	defer f.mu.Unlock()
	z := f.zone(zoneName)
	if z == nil {
		return nil
	}
	rs, ok := z.rrsets[key(absolute(name), strings.ToUpper(typ))]
	if !ok {
		return nil
	}
	return clone(rs)
}

// SetRRset stores a record set as an operator would, bypassing the checks.
func (f *Fake) SetRRset(zoneName string, rs RRset) {
	f.mu.Lock()
	defer f.mu.Unlock()
	z := f.zone(zoneName)
	if z == nil {
		return
	}
	rs.Name = absolute(rs.Name)
	rs.Type = strings.ToUpper(rs.Type)
	z.rrsets[key(rs.Name, rs.Type)] = clone(&rs)
}

func clone(rs *RRset) *RRset {
	c := *rs
	c.Records = append([]Record(nil), rs.Records...)
	return &c
}

func absolute(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

func key(name, typ string) string { return name + "|" + typ }

func (f *Fake) zone(name string) *zone {
	abs := absolute(name)
	for _, z := range f.zones {
		if z.name == abs {
			return z
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ServeHTTP implements http.Handler.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Key")), []byte(f.apiKey)) != 1 {
		writeError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if f.failCount > 0 {
		f.failCount--
		writeError(w, f.failStatus, "injected failure")
		return
	}

	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v1/servers/")
	if !ok {
		writeError(w, http.StatusNotFound, "Not Found")
		return
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		if u, err := url.PathUnescape(p); err == nil {
			parts[i] = u
		}
	}
	if parts[0] != f.serverID {
		writeError(w, http.StatusNotFound, "Not Found")
		return
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]string{
			"type": "Server", "id": f.serverID, "daemon_type": f.daemon, "version": "4.9.0",
			"url": "/api/v1/servers/" + f.serverID,
		})
	case len(parts) == 2 && parts[1] == "zones" && r.Method == http.MethodGet:
		f.listZones(w)
	case len(parts) == 3 && parts[1] == "zones":
		z := f.zone(parts[2])
		if z == nil || !strings.HasSuffix(parts[2], ".") {
			writeError(w, http.StatusNotFound, "Could not find domain '"+parts[2]+"'")
			return
		}
		switch r.Method {
		case http.MethodGet:
			f.getZone(w, r, z)
		case http.MethodPatch:
			f.patches++
			f.patchZone(w, r, z)
		default:
			writeError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		}
	default:
		writeError(w, http.StatusNotFound, "Not Found")
	}
}

func (f *Fake) listZones(w http.ResponseWriter) {
	out := make([]map[string]any, 0, len(f.zones))
	for _, z := range f.zones {
		out = append(out, map[string]any{
			"id": z.name, "name": z.name, "kind": z.kind, "url": "/api/v1/servers/" + f.serverID + "/zones/" + z.name,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (f *Fake) getZone(w http.ResponseWriter, r *http.Request, z *zone) {
	q := r.URL.Query()
	name, typ := q.Get("rrset_name"), strings.ToUpper(q.Get("rrset_type"))
	if typ != "" && name == "" {
		writeError(w, http.StatusUnprocessableEntity, "rrset_type requires rrset_name")
		return
	}
	sets := make([]*RRset, 0, len(z.rrsets))
	for _, rs := range z.rrsets {
		if !f.IgnoreFilters && name != "" && rs.Name != absolute(name) {
			continue
		}
		if !f.IgnoreFilters && typ != "" && rs.Type != typ {
			continue
		}
		sets = append(sets, clone(rs))
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].Name != sets[j].Name {
			return sets[i].Name < sets[j].Name
		}
		return sets[i].Type < sets[j].Type
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"id": z.name, "name": z.name, "kind": z.kind, "rrsets": sets,
	})
}

type patchRRset struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	TTL        *int     `json:"ttl"`
	ChangeType string   `json:"changetype"`
	Records    []Record `json:"records"`
}

// patchZone applies a PATCH all or nothing, as PowerDNS does in one
// transaction.
func (f *Fake) patchZone(w http.ResponseWriter, r *http.Request, z *zone) {
	if z.kind == "Slave" || z.kind == "Secondary" {
		writeError(w, http.StatusUnprocessableEntity, "Domain '"+z.name+"' is a secondary zone")
		return
	}
	var body struct {
		RRsets []patchRRset `json:"rrsets"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "could not parse body: "+err.Error())
		return
	}
	next := map[string]*RRset{}
	for k, rs := range z.rrsets {
		next[k] = rs
	}
	var log []string
	for _, p := range body.RRsets {
		if !strings.HasSuffix(p.Name, ".") {
			writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Name %q is not canonical (needs a trailing dot)", p.Name))
			return
		}
		name := strings.ToLower(p.Name)
		if name != z.name && !strings.HasSuffix(name, "."+z.name) {
			writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("RRset %s IN %s: Name is out of zone", p.Name, p.Type))
			return
		}
		typ := strings.ToUpper(p.Type)
		switch p.ChangeType {
		case "DELETE":
			delete(next, key(name, typ))
			log = append(log, "DELETE "+name+" "+typ)
		case "REPLACE":
			if p.TTL == nil || *p.TTL <= 0 {
				writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("RRset %s IN %s: TTL is required", p.Name, typ))
				return
			}
			if len(p.Records) == 0 {
				delete(next, key(name, typ))
				log = append(log, "DELETE "+name+" "+typ)
				continue
			}
			seen := map[string]bool{}
			contents := make([]string, 0, len(p.Records))
			for _, rec := range p.Records {
				if msg := checkContent(typ, rec.Content); msg != "" {
					writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Record %s/%s '%s': %s", p.Name, typ, rec.Content, msg))
					return
				}
				if seen[rec.Content] {
					writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("RRset %s IN %s has duplicate record %s", p.Name, typ, rec.Content))
					return
				}
				seen[rec.Content] = true
				contents = append(contents, rec.Content)
			}
			next[key(name, typ)] = &RRset{Name: name, Type: typ, TTL: *p.TTL, Records: append([]Record(nil), p.Records...)}
			log = append(log, fmt.Sprintf("REPLACE %s %s %d %s", name, typ, *p.TTL, strings.Join(contents, "|")))
		default:
			writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Changetype %q not understood", p.ChangeType))
			return
		}
	}
	if msg := cnameConflict(next); msg != "" {
		writeError(w, http.StatusUnprocessableEntity, msg)
		return
	}
	z.rrsets = next
	f.history = append(f.history, log...)
	w.WriteHeader(http.StatusNoContent)
}

// checkContent returns why PowerDNS would refuse content, or "".
func checkContent(typ, content string) string {
	switch typ {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(content)
		if err != nil || (typ == "A") != addr.Is4() {
			return "not an " + typ + " address"
		}
		if addr.String() != content {
			return "not in canonical form"
		}
	case "CNAME":
		if !strings.HasSuffix(content, ".") {
			return "Not in expected format (parsed as '" + content + ".')"
		}
	case "TXT":
		if !strings.HasPrefix(content, `"`) || !strings.HasSuffix(content, `"`) {
			return "Parsing record content: Data field in DNS should start with quote (\") at position 0"
		}
	}
	return ""
}

func cnameConflict(sets map[string]*RRset) string {
	types := map[string][]string{}
	for _, rs := range sets {
		types[rs.Name] = append(types[rs.Name], rs.Type)
	}
	for name, ts := range types {
		if len(ts) > 1 && contains(ts, "CNAME") {
			return fmt.Sprintf("RRset %s IN CNAME: Conflicts with pre-existing RRset", name)
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
