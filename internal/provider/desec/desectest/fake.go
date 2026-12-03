// Package desectest is a stateful stand-in for the parts of the deSEC API v1
// the desec provider uses: listing domains (cursor pagination), reading a
// domain, and reading, creating, changing and deleting RRsets. It checks the
// token, refuses a CNAME next to other records and at the zone apex, enforces
// the domain's minimum TTL, and can be told to throttle or fail. Unit tests and
// the sandbox both run the real provider against it.
package desectest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// RRset is one record set as the API represents it.
type RRset struct {
	Domain  string   `json:"domain"`
	Subname string   `json:"subname"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     int      `json:"ttl"`
}

type domain struct {
	name   string
	minTTL int
	rrsets map[string]*RRset // "TYPE|subname"
}

// Fake is an http.Handler serving /api/v1/. Create it with New.
type Fake struct {
	mu      sync.Mutex
	token   string
	domains []*domain // creation order, newest last
	// PageSize is the number of items per page in list responses; the real
	// API uses 500.
	PageSize int

	throttle      int
	retryAfter    int
	failStatus    int
	failCount     int
	requests      int
	writeRequests int
	writes        []string
}

// New returns a fake that accepts the given token and holds no domains.
func New(token string) *Fake {
	return &Fake{token: token, PageSize: 500}
}

// AddDomain adds a zone with the given minimum TTL (deSEC default: 3600).
func (f *Fake) AddDomain(name string, minTTL int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains = append(f.domains, &domain{name: name, minTTL: minTTL, rrsets: map[string]*RRset{}})
}

// Throttle makes the next n requests answer 429 with Retry-After seconds.
func (f *Fake) Throttle(n, retryAfter int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.throttle, f.retryAfter = n, retryAfter
}

// Fail makes the next n requests answer with status.
func (f *Fake) Fail(n, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failCount, f.failStatus = n, status
}

// Requests returns how many requests reached the fake, and how many of them
// were writes.
func (f *Fake) Requests() (all, writes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.writeRequests
}

// History lists every change to the stored record sets, oldest first, as
// "set <domain> <subname>/<TYPE> <records>" or "delete <domain> <subname>/<TYPE>".
func (f *Fake) History() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.writes...)
}

// RRset returns a copy of one record set, or nil. subname "" is the apex.
func (f *Fake) RRset(domainName, subname, typ string) *RRset {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.domain(domainName)
	if d == nil {
		return nil
	}
	rs, ok := d.rrsets[strings.ToUpper(typ)+"|"+subname]
	if !ok {
		return nil
	}
	c := *rs
	c.Records = append([]string(nil), rs.Records...)
	return &c
}

// RRsets returns copies of every record set of a domain, sorted by name and
// type.
func (f *Fake) RRsets(domainName string) []RRset {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.domain(domainName)
	if d == nil {
		return nil
	}
	return d.sorted()
}

func (d *domain) sorted() []RRset {
	out := make([]RRset, 0, len(d.rrsets))
	for _, rs := range d.rrsets {
		c := *rs
		c.Records = append([]string(nil), rs.Records...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subname != out[j].Subname {
			return out[i].Subname < out[j].Subname
		}
		return out[i].Type < out[j].Type
	})
	return out
}

func (f *Fake) domain(name string) *domain {
	for _, d := range f.domains {
		if d.name == name {
			return d
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func detail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"detail": msg})
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if r.Method != http.MethodGet {
		f.writeRequests++
	}
	if r.Header.Get("Authorization") != "Token "+f.token {
		detail(w, http.StatusUnauthorized, "Invalid token.")
		return
	}
	if f.throttle > 0 {
		f.throttle--
		w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
		detail(w, http.StatusTooManyRequests, fmt.Sprintf("Request was throttled. Expected available in %d seconds.", f.retryAfter))
		return
	}
	if f.failCount > 0 {
		f.failCount--
		detail(w, f.failStatus, "simulated failure")
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
	if path == r.URL.Path {
		detail(w, http.StatusNotFound, "Not found.")
		return
	}
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	if path == "" {
		if r.Method != http.MethodGet {
			detail(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		f.listDomains(w, r)
		return
	}
	d := f.domain(parts[0])
	if d == nil {
		detail(w, http.StatusNotFound, "Not found.")
		return
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"name": d.name, "minimum_ttl": d.minTTL})
	case len(parts) == 2 && parts[1] == "rrsets" && r.Method == http.MethodGet:
		f.listRRsets(w, r, d)
	case len(parts) == 2 && parts[1] == "rrsets" && r.Method == http.MethodPost:
		var in RRset
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			detail(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, exists := d.rrsets[in.Type+"|"+in.Subname]; exists {
			writeJSON(w, http.StatusBadRequest, map[string]any{"non_field_errors": []string{"Another RRset with the same subdomain and type exists for this domain."}})
			return
		}
		f.put(w, d, in.Subname, in.Type, in.Records, in.TTL, true)
	case len(parts) == 4 && parts[1] == "rrsets":
		sub := parts[2]
		if sub == "@" {
			sub = ""
		}
		typ := parts[3]
		key := typ + "|" + sub
		rs := d.rrsets[key]
		switch r.Method {
		case http.MethodGet:
			if rs == nil {
				detail(w, http.StatusNotFound, "Not found.")
				return
			}
			writeJSON(w, http.StatusOK, rs)
		case http.MethodDelete:
			f.deleteSet(d, sub, typ)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPatch, http.MethodPut:
			var in struct {
				Records *[]string `json:"records"`
				TTL     *int      `json:"ttl"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				detail(w, http.StatusBadRequest, err.Error())
				return
			}
			if rs == nil {
				detail(w, http.StatusNotFound, "Not found.")
				return
			}
			records, ttl := rs.Records, rs.TTL
			if in.Records != nil {
				records = *in.Records
			}
			if in.TTL != nil {
				ttl = *in.TTL
			}
			if len(records) == 0 {
				f.deleteSet(d, sub, typ)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			f.put(w, d, sub, typ, records, ttl, false)
		default:
			detail(w, http.StatusMethodNotAllowed, "Method not allowed.")
		}
	default:
		detail(w, http.StatusNotFound, "Not found.")
	}
}

func (f *Fake) deleteSet(d *domain, sub, typ string) {
	if _, ok := d.rrsets[typ+"|"+sub]; ok {
		delete(d.rrsets, typ+"|"+sub)
		f.writes = append(f.writes, fmt.Sprintf("delete %s %s/%s", d.name, sub, typ))
	}
}

// put validates and stores an RRset the way the real API does for the checks
// the provider depends on.
func (f *Fake) put(w http.ResponseWriter, d *domain, sub, typ string, records []string, ttl int, created bool) {
	if typ != strings.ToUpper(typ) || typ == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"type": []string{"Type must be uppercase."}})
		return
	}
	if ttl < d.minTTL || ttl > 86400 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ttl": []string{fmt.Sprintf("Ensure this value is greater than or equal to %d.", d.minTTL)}})
		return
	}
	if typ == "CNAME" && sub == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"non_field_errors": []string{"CNAME RRset cannot have empty subname."}})
		return
	}
	for key := range d.rrsets {
		ot, os, _ := strings.Cut(key, "|")
		if os == sub && ot != typ && (typ == "CNAME" || ot == "CNAME") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"non_field_errors": []string{"RRset with conflicting type present: database (" + ot + "). (No other RRsets are allowed alongside CNAME.)"}})
			return
		}
	}
	for _, rec := range records {
		if typ == "TXT" && (!strings.HasPrefix(rec, `"`) || !strings.HasSuffix(rec, `"`)) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"records": []string{"TXT record content must be quoted."}})
			return
		}
		if typ == "CNAME" && !strings.HasSuffix(rec, ".") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"records": []string{"Domain name must end with a dot."}})
			return
		}
	}
	name := d.name + "."
	if sub != "" {
		name = sub + "." + name
	}
	rs := &RRset{Domain: d.name, Subname: sub, Name: name, Type: typ, Records: append([]string(nil), records...), TTL: ttl}
	d.rrsets[typ+"|"+sub] = rs
	f.writes = append(f.writes, fmt.Sprintf("set %s %s/%s %s", d.name, sub, typ, strings.Join(records, " ")))
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, rs)
}

func (f *Fake) listDomains(w http.ResponseWriter, r *http.Request) {
	items := make([]any, 0, len(f.domains))
	// Newest first, as the real API returns them.
	for i := len(f.domains) - 1; i >= 0; i-- {
		d := f.domains[i]
		items = append(items, map[string]any{"name": d.name, "minimum_ttl": d.minTTL})
	}
	f.paginate(w, r, items)
}

func (f *Fake) listRRsets(w http.ResponseWriter, r *http.Request, d *domain) {
	q := r.URL.Query()
	var items []any
	for _, rs := range d.sorted() {
		if _, ok := q["subname"]; ok && rs.Subname != q.Get("subname") {
			continue
		}
		if typ := q.Get("type"); typ != "" && rs.Type != typ {
			continue
		}
		items = append(items, rs)
	}
	if items == nil {
		items = []any{}
	}
	f.paginate(w, r, items)
}

// paginate answers like the real API: up to PageSize items without a cursor;
// more than that needs the cursor parameter, and pages link to each other in
// the Link header.
func (f *Fake) paginate(w http.ResponseWriter, r *http.Request, items []any) {
	q := r.URL.Query()
	_, paged := q["cursor"]
	self := func(cursor string) string {
		u := url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path}
		v := url.Values{}
		for k, vals := range q {
			if k != "cursor" {
				v[k] = vals
			}
		}
		v.Set("cursor", cursor)
		u.RawQuery = v.Encode()
		return u.String()
	}
	if !paged {
		if len(items) > f.PageSize {
			w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="first"`, self("")))
			detail(w, http.StatusBadRequest, "Pagination required. You can query up to 500 items at a time ('first' link in Link header).")
			return
		}
		writeJSON(w, http.StatusOK, items)
		return
	}
	start := 0
	if c := q.Get("cursor"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 0 || n > len(items) {
			detail(w, http.StatusBadRequest, "Invalid cursor.")
			return
		}
		start = n
	}
	end := min(start+f.PageSize, len(items))
	links := []string{fmt.Sprintf(`<%s>; rel="first"`, self(""))}
	if start > 0 {
		links = append(links, fmt.Sprintf(`<%s>; rel="prev"`, self(strconv.Itoa(max(0, start-f.PageSize)))))
	}
	if end < len(items) {
		links = append(links, fmt.Sprintf(`<%s>; rel="next"`, self(strconv.Itoa(end))))
	}
	w.Header().Set("Link", strings.Join(links, ", "))
	writeJSON(w, http.StatusOK, items[start:end])
}
