// Package hetznerfake is an in-memory stand-in for the DNS part of the Hetzner
// Cloud API (zones, RRSets, RRSet actions and GET /actions/{id}), served over
// HTTP. The provider's unit tests and the sandbox end-to-end test run the real
// provider code against it; nothing here talks to Hetzner.
//
// It is stricter than the real API in two places, so a provider bug shows up
// as an error instead of a silently wrong zone: a CNAME value must be a fully
// qualified name with a trailing dot, and a CNAME may not share its name with
// any other record (or sit at the apex).
package hetznerfake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Record is one value of an RRSet as the API returns it.
type Record struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type rrset struct {
	ttl     *int
	records []Record
}

type zone struct {
	id     int64
	name   string
	mode   string
	rrsets map[string]*rrset // "name/TYPE"
}

// Failure is an error the fake answers with instead of handling a request.
type Failure struct {
	Status int
	Code   string
	// Message is the error message. Defaults to Code.
	Message string
	// Header is set on the response (e.g. RateLimit-Reset for 429).
	Header map[string]string
}

// Server is the fake API. Create it with New.
type Server struct {
	mu       sync.Mutex
	token    string
	zones    map[string]*zone // by name
	nextZone int64
	nextAct  int64
	// actions that report "running" for this many more polls.
	running   map[int64]int
	failures  []Failure
	requests  []string
	pollsLeft int

	// PerPageMax caps per_page like the real API (50). Tests lower it to
	// force several pages.
	PerPageMax int
}

// New returns a fake that accepts only token in the Authorization header.
func New(token string) *Server {
	return &Server{token: token, zones: map[string]*zone{}, running: map[int64]int{}, PerPageMax: 50}
}

// Start serves the fake on a local httptest server. Close it when done.
func (s *Server) Start() *httptest.Server { return httptest.NewServer(s) }

// AddZone adds a zone in the given mode ("primary" or "secondary") and
// returns its ID.
func (s *Server) AddZone(name, mode string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextZone++
	s.zones[name] = &zone{id: s.nextZone, name: name, mode: mode, rrsets: map[string]*rrset{}}
	return s.nextZone
}

// FailNext makes the next requests fail, one Failure each, in order.
func (s *Server) FailNext(f ...Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, f...)
}

// SlowActions makes every action created from now on report "running" for
// polls GET /actions/{id} calls before it reports success.
func (s *Server) SlowActions(polls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pollsLeft = polls
}

// Requests returns "METHOD path?query" of every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// RRSet returns the values and TTL (0 = zone default) of one RRSet, and
// whether it exists. name is relative to the zone ("@" for the apex).
func (s *Server) RRSet(zoneName, name, typ string) (values []string, ttl int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zones[zoneName]
	if z == nil {
		return nil, 0, false
	}
	set := z.rrsets[name+"/"+typ]
	if set == nil {
		return nil, 0, false
	}
	for _, r := range set.records {
		values = append(values, r.Value)
	}
	sort.Strings(values)
	if set.ttl != nil {
		ttl = *set.ttl
	}
	return values, ttl, true
}

// SetRRSet puts an RRSet into a zone directly, as if it had been created in
// the Hetzner Console.
func (s *Server) SetRRSet(zoneName, name, typ string, ttl int, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := &rrset{}
	if ttl > 0 {
		set.ttl = &ttl
	}
	for _, v := range values {
		set.records = append(set.records, Record{Value: v, Comment: "set by test"})
	}
	s.zones[zoneName].rrsets[name+"/"+typ] = set
}

type apiError struct {
	status int
	code   string
	msg    string
}

func errf(status int, code, format string, args ...any) *apiError {
	return &apiError{status: status, code: code, msg: fmt.Sprintf(format, args...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *apiError) {
	writeJSON(w, e.status, map[string]any{"error": map[string]any{"code": e.code, "message": e.msg, "details": nil}})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
	w.Header().Set("RateLimit-Limit", "3600")
	w.Header().Set("RateLimit-Remaining", "3599")

	if len(s.failures) > 0 {
		f := s.failures[0]
		s.failures = s.failures[1:]
		for k, v := range f.Header {
			w.Header().Set(k, v)
		}
		msg := f.Message
		if msg == "" {
			msg = f.Code
		}
		writeErr(w, &apiError{status: f.Status, code: f.Code, msg: msg})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		writeErr(w, errf(http.StatusUnauthorized, "unauthorized", "unable to authenticate"))
		return
	}
	if e := s.route(w, r); e != nil {
		writeErr(w, e)
	}
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) *apiError {
	parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
	for i, p := range parts {
		if u, err := url.PathUnescape(p); err == nil {
			parts[i] = u
		}
	}
	// Tolerate a "/v1" prefix so the fake works with or without it.
	if len(parts) > 0 && parts[0] == "v1" {
		parts = parts[1:]
	}
	switch {
	case len(parts) == 2 && parts[0] == "actions" && r.Method == http.MethodGet:
		return s.getAction(w, parts[1])
	case len(parts) >= 1 && parts[0] == "zones":
	default:
		return errf(http.StatusNotFound, "not_found", "no route for %s", r.URL.Path)
	}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			return errf(http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
		return s.listZones(w, r)
	}
	z := s.findZone(parts[1])
	if z == nil {
		return errf(http.StatusNotFound, "not_found", "zone not found")
	}
	if len(parts) == 2 && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"zone": zoneJSON(z)})
		return nil
	}
	if len(parts) < 3 || parts[2] != "rrsets" {
		return errf(http.StatusNotFound, "not_found", "no route for %s", r.URL.Path)
	}
	if z.mode != "primary" {
		return errf(http.StatusUnprocessableEntity, "incorrect_zone_mode", "This operation is not supported for this Zone's mode.")
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		return s.listRRSets(w, r, z)
	case len(parts) == 5 && r.Method == http.MethodGet:
		set := z.rrsets[parts[3]+"/"+parts[4]]
		if set == nil {
			return errf(http.StatusNotFound, "not_found", "rrset not found")
		}
		writeJSON(w, http.StatusOK, map[string]any{"rrset": rrsetJSON(z, parts[3], parts[4], set)})
		return nil
	case len(parts) == 5 && r.Method == http.MethodDelete:
		if z.rrsets[parts[3]+"/"+parts[4]] == nil {
			return errf(http.StatusNotFound, "not_found", "rrset not found")
		}
		delete(z.rrsets, parts[3]+"/"+parts[4])
		s.writeAction(w, "delete_rrset", http.StatusCreated)
		return nil
	case len(parts) == 7 && parts[5] == "actions" && r.Method == http.MethodPost:
		return s.rrsetAction(w, r, z, parts[3], parts[4], parts[6])
	}
	return errf(http.StatusNotFound, "not_found", "no route for %s", r.URL.Path)
}

func (s *Server) findZone(idOrName string) *zone {
	if z := s.zones[idOrName]; z != nil {
		return z
	}
	for _, z := range s.zones {
		if strconv.FormatInt(z.id, 10) == idOrName {
			return z
		}
	}
	return nil
}

func zoneJSON(z *zone) map[string]any {
	return map[string]any{"id": z.id, "name": z.name, "mode": z.mode, "ttl": 3600, "status": "ok", "created": "2026-01-01T00:00:00Z"}
}

func rrsetJSON(z *zone, name, typ string, set *rrset) map[string]any {
	recs := set.records
	if recs == nil {
		recs = []Record{}
	}
	var ttl any
	if set.ttl != nil {
		ttl = *set.ttl
	}
	return map[string]any{
		"id": name + "/" + typ, "name": name, "type": typ, "ttl": ttl, "zone": z.id,
		"labels": map[string]string{}, "protection": map[string]bool{"change": false}, "records": recs,
	}
}

// page cuts items to the requested page and returns the pagination meta.
func (s *Server) page(r *http.Request, n int) (from, to int, meta map[string]any) {
	pageNo, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if pageNo < 1 {
		pageNo = 1
	}
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if per < 1 {
		per = 25
	}
	if per > s.PerPageMax {
		per = s.PerPageMax
	}
	last := (n + per - 1) / per
	if last < 1 {
		last = 1
	}
	var next, prev any
	if pageNo < last {
		next = pageNo + 1
	}
	if pageNo > 1 {
		prev = pageNo - 1
	}
	from = (pageNo - 1) * per
	if from > n {
		from = n
	}
	to = from + per
	if to > n {
		to = n
	}
	return from, to, map[string]any{"pagination": map[string]any{
		"page": pageNo, "per_page": per, "previous_page": prev, "next_page": next, "last_page": last, "total_entries": n,
	}}
}

func (s *Server) listZones(w http.ResponseWriter, r *http.Request) *apiError {
	name := r.URL.Query().Get("name")
	var all []*zone
	for _, z := range s.zones {
		if name == "" || z.name == name {
			all = append(all, z)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].id < all[j].id })
	from, to, meta := s.page(r, len(all))
	out := []map[string]any{}
	for _, z := range all[from:to] {
		out = append(out, zoneJSON(z))
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": out, "meta": meta})
	return nil
}

func (s *Server) listRRSets(w http.ResponseWriter, r *http.Request, z *zone) *apiError {
	name := r.URL.Query().Get("name")
	types := r.URL.Query()["type"]
	var keys []string
	for k := range z.rrsets {
		n, t, _ := strings.Cut(k, "/")
		if name != "" && n != name {
			continue
		}
		if len(types) > 0 && !contains(types, t) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	from, to, meta := s.page(r, len(keys))
	out := []map[string]any{}
	for _, k := range keys[from:to] {
		n, t, _ := strings.Cut(k, "/")
		out = append(out, rrsetJSON(z, n, t, z.rrsets[k]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rrsets": out, "meta": meta})
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type actionBody struct {
	TTL     *int     `json:"ttl"`
	Records []Record `json:"records"`
}

func (s *Server) rrsetAction(w http.ResponseWriter, r *http.Request, z *zone, name, typ, action string) *apiError {
	var body actionBody
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return errf(http.StatusBadRequest, "json_error", "invalid JSON: %v", err)
	}
	if name != strings.ToLower(name) || strings.HasSuffix(name, ".") || name == "" || strings.HasSuffix(name, "."+z.name) {
		return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'name'")
	}
	if body.TTL != nil && *body.TTL < 60 {
		return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'ttl': must be at least 60")
	}
	key := name + "/" + typ
	set := z.rrsets[key]
	switch action {
	case "add_records", "set_records", "remove_records":
		if len(body.Records) == 0 {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'records': must not be empty")
		}
		seen := map[string]bool{}
		for _, rec := range body.Records {
			if seen[rec.Value] {
				return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'records': values must be distinct")
			}
			seen[rec.Value] = true
			if action != "remove_records" {
				if e := validValue(typ, rec.Value); e != nil {
					return e
				}
			}
		}
	}
	switch action {
	case "add_records":
		if typ == "CNAME" || set == nil {
			if e := s.cnameRules(z, name, typ, set, len(body.Records)); e != nil {
				return e
			}
		}
		if set == nil {
			set = &rrset{ttl: body.TTL}
			z.rrsets[key] = set
		} else if body.TTL != nil && set.ttl != nil && *set.ttl != *body.TTL {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid input in field 'ttl': must match the TTL of the existing RRSet")
		}
		for _, rec := range body.Records {
			if !hasValue(set, rec.Value) {
				set.records = append(set.records, rec)
			}
		}
	case "set_records":
		if set == nil {
			return errf(http.StatusNotFound, "not_found", "rrset not found")
		}
		if typ == "CNAME" && len(body.Records) > 1 {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "a CNAME RRSet holds one record")
		}
		set.records = body.Records
	case "remove_records":
		if set == nil {
			return errf(http.StatusNotFound, "not_found", "rrset not found")
		}
		var keep []Record
		for _, rec := range set.records {
			drop := false
			for _, rm := range body.Records {
				if rm.Value == rec.Value {
					drop = true
				}
			}
			if !drop {
				keep = append(keep, rec)
			}
		}
		set.records = keep
		if len(keep) == 0 {
			delete(z.rrsets, key)
		}
	case "change_ttl":
		if set == nil {
			return errf(http.StatusNotFound, "not_found", "rrset not found")
		}
		set.ttl = body.TTL
	default:
		return errf(http.StatusNotFound, "not_found", "unknown action %s", action)
	}
	s.writeAction(w, action, http.StatusCreated)
	return nil
}

func hasValue(set *rrset, v string) bool {
	for _, r := range set.records {
		if r.Value == v {
			return true
		}
	}
	return false
}

// cnameRules refuses a CNAME at the apex, a CNAME next to other records, a
// second CNAME value, and another record next to a CNAME.
func (s *Server) cnameRules(z *zone, name, typ string, set *rrset, adding int) *apiError {
	if typ == "CNAME" {
		if name == "@" {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "CNAME records can't be created on the zone apex")
		}
		if adding > 1 || (set != nil && len(set.records) > 0) {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "a CNAME RRSet holds one record")
		}
	}
	for k := range z.rrsets {
		n, t, _ := strings.Cut(k, "/")
		if n != name || t == typ {
			continue
		}
		if typ == "CNAME" || t == "CNAME" {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "a CNAME can't share its name with other records")
		}
	}
	return nil
}

func validValue(typ, v string) *apiError {
	switch typ {
	case "TXT":
		if len(v) < 2 || !strings.HasPrefix(v, `"`) || !strings.HasSuffix(v, `"`) {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "TXT records must be fully escaped with double quotes")
		}
	case "CNAME":
		if !strings.HasSuffix(v, ".") {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "CNAME value must be a fully qualified name ending in a dot")
		}
	case "A":
		if strings.Count(v, ".") != 3 || strings.Contains(v, ":") {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid IPv4 address")
		}
	case "AAAA":
		if !strings.Contains(v, ":") {
			return errf(http.StatusUnprocessableEntity, "invalid_input", "invalid IPv6 address")
		}
	}
	return nil
}

func (s *Server) writeAction(w http.ResponseWriter, command string, status int) {
	s.nextAct++
	state := "success"
	if s.pollsLeft > 0 {
		s.running[s.nextAct] = s.pollsLeft
		state = "running"
	}
	writeJSON(w, status, map[string]any{"action": actionJSON(s.nextAct, command, state)})
}

func actionJSON(id int64, command, status string) map[string]any {
	var finished any
	if status != "running" {
		finished = time.Now().UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"id": id, "command": command, "status": status, "progress": 100,
		"started": time.Now().UTC().Format(time.RFC3339), "finished": finished,
		"resources": []any{}, "error": nil,
	}
}

func (s *Server) getAction(w http.ResponseWriter, idStr string) *apiError {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id < 1 || id > s.nextAct {
		return errf(http.StatusNotFound, "not_found", "action not found")
	}
	status := "success"
	if n := s.running[id]; n > 0 {
		s.running[id] = n - 1
		status = "running"
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": actionJSON(id, "rrset_action", status)})
	return nil
}
