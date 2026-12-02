package cloudflare

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider/providertest"
)

// cfFake is a stateful stand-in for the parts of the Cloudflare API v4 the
// provider uses: dns_records list, get, create, update, patch and delete in
// one zone. It refuses a CNAME next to other records with Cloudflare's code
// 81053 and answers a missing record with 404 / 81044.
type cfFake struct {
	mu      sync.Mutex
	seq     int
	records map[string]cfDNSRecord
}

func (f *cfFake) write(w http.ResponseWriter, status int, result any, errs ...cfError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if errs == nil {
		errs = []cfError{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": len(errs) == 0, "errors": errs, "result": result})
}

func (f *cfFake) conflict(rec cfDNSRecord, skipID string) bool {
	for id, r := range f.records {
		if id == skipID || !strings.EqualFold(r.Name, rec.Name) {
			continue
		}
		if strings.EqualFold(rec.Type, "CNAME") || strings.EqualFold(r.Type, "CNAME") {
			return true
		}
	}
	return false
}

func (f *cfFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const prefix = "/zones/zone1/dns_records"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		f.write(w, http.StatusNotFound, nil, cfError{Code: 7003, Message: "Could not route"})
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, prefix), "/")
	notFound := cfError{Code: cfErrCodeRecordNotFound, Message: "Record does not exist."}
	conflict := cfError{Code: 81053, Message: "An A, AAAA, or CNAME record with that host already exists."}

	switch {
	case r.Method == http.MethodGet && id == "":
		out := []cfDNSRecord{}
		name, typ := r.URL.Query().Get("name"), r.URL.Query().Get("type")
		for _, rec := range f.records {
			if (name == "" || strings.EqualFold(rec.Name, name)) && (typ == "" || strings.EqualFold(rec.Type, typ)) {
				out = append(out, rec)
			}
		}
		f.write(w, http.StatusOK, out)
	case r.Method == http.MethodPost && id == "":
		var rec cfDNSRecord
		_ = json.NewDecoder(r.Body).Decode(&rec)
		if f.conflict(rec, "") {
			f.write(w, http.StatusBadRequest, nil, conflict)
			return
		}
		f.seq++
		rec.ID = fmt.Sprintf("rec%d", f.seq)
		f.records[rec.ID] = rec
		f.write(w, http.StatusOK, rec)
	default:
		old, ok := f.records[id]
		if !ok {
			f.write(w, http.StatusNotFound, nil, notFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			f.write(w, http.StatusOK, old)
		case http.MethodDelete:
			delete(f.records, id)
			f.write(w, http.StatusOK, map[string]string{"id": id})
		case http.MethodPut, http.MethodPatch:
			rec := old
			if r.Method == http.MethodPut {
				rec = cfDNSRecord{}
			}
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				f.write(w, http.StatusBadRequest, nil, cfError{Code: 9207, Message: err.Error()})
				return
			}
			rec.ID = id
			if f.conflict(rec, id) {
				f.write(w, http.StatusBadRequest, nil, conflict)
				return
			}
			f.records[id] = rec
			f.write(w, http.StatusOK, rec)
		default:
			f.write(w, http.StatusMethodNotAllowed, nil, cfError{Code: 10000, Message: "method"})
		}
	}
}

func TestContract(t *testing.T) {
	server := httptest.NewServer(&cfFake{records: map[string]cfDNSRecord{}})
	defer server.Close()
	providertest.Run(t, newTestProvider(server), providertest.Options{
		Config:        makeConfig("tok", "zone1"),
		Zone:          "example.com",
		CNAMEConflict: true,
	})
}
