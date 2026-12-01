package web

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	indexBody = "<!doctype html><title>NurProxy</title>"
	jsBody    = "console.log('entry chunk');"
	gzBody    = "gzip-bytes"
	brBody    = "brotli-bytes"
)

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":             {Data: []byte(indexBody)},
		"index.html.gz":          {Data: []byte("index-gz")},
		"index.html.br":          {Data: []byte("index-br")},
		"assets/index-abc.js":    {Data: []byte(jsBody)},
		"assets/index-abc.js.gz": {Data: []byte(gzBody)},
		"assets/index-abc.js.br": {Data: []byte(brBody)},
		"assets/only-gz.css":     {Data: []byte("body{}")},
		"assets/only-gz.css.gz":  {Data: []byte("css-gz")},
		"assets/plain.woff2":     {Data: []byte("font")},
		"favicon.svg":            {Data: []byte("<svg/>")},
		".gitkeep":               {Data: nil},
	}
}

func newTestHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := NewHandler(testFS())
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

func TestHandlerEncodingAndHeaders(t *testing.T) {
	h := newTestHandler(t)
	tests := []struct {
		name, method, path, accept string
		wantStatus                 int
		wantBody                   string
		wantEncoding               string
		wantType                   string
		wantCache                  string
		wantVary                   bool
	}{
		{"asset br preferred", "GET", "/assets/index-abc.js", "gzip, deflate, br", 200, brBody, "br", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"asset gzip only client", "GET", "/assets/index-abc.js", "gzip", 200, gzBody, "gzip", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"asset br refused by q=0", "GET", "/assets/index-abc.js", "br;q=0, gzip", 200, gzBody, "gzip", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"asset wildcard", "GET", "/assets/index-abc.js", "*", 200, brBody, "br", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"asset identity", "GET", "/assets/index-abc.js", "", 200, jsBody, "", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"asset unknown coding", "GET", "/assets/index-abc.js", "zstd", 200, jsBody, "", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"br asked, only gz built", "GET", "/assets/only-gz.css", "br", 200, "body{}", "", "text/css; charset=utf-8", cacheImmutable, true},
		{"gz built and asked", "GET", "/assets/only-gz.css", "br, gzip", 200, "css-gz", "gzip", "text/css; charset=utf-8", cacheImmutable, true},
		{"no variants, no vary", "GET", "/assets/plain.woff2", "br, gzip", 200, "font", "", "font/woff2", cacheImmutable, false},
		{"root is index", "GET", "/", "", 200, indexBody, "", "text/html; charset=utf-8", cacheRevalid, true},
		{"root index br", "GET", "/", "br", 200, "index-br", "br", "text/html; charset=utf-8", cacheRevalid, true},
		{"index by name", "GET", "/index.html", "gzip", 200, "index-gz", "gzip", "text/html; charset=utf-8", cacheRevalid, true},
		{"spa fallback", "GET", "/domains", "gzip", 200, "index-gz", "gzip", "text/html; charset=utf-8", cacheRevalid, true},
		{"spa fallback nested", "GET", "/help/getting-started", "", 200, indexBody, "", "text/html; charset=utf-8", cacheRevalid, true},
		{"public file", "GET", "/favicon.svg", "br", 200, "<svg/>", "", "image/svg+xml", cacheShort, false},
		{"HEAD asset", "HEAD", "/assets/index-abc.js", "br", 200, "", "br", "text/javascript; charset=utf-8", cacheImmutable, true},
		{"HEAD spa", "HEAD", "/agents", "", 200, "", "", "text/html; charset=utf-8", cacheRevalid, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			if tt.accept != "" {
				req.Header.Set("Accept-Encoding", tt.accept)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			res := rec.Result()
			if res.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", res.StatusCode, tt.wantStatus)
			}
			if got := rec.Body.String(); got != tt.wantBody {
				t.Errorf("body = %q, want %q", got, tt.wantBody)
			}
			if got := res.Header.Get("Content-Encoding"); got != tt.wantEncoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tt.wantEncoding)
			}
			if got := res.Header.Get("Content-Type"); got != tt.wantType {
				t.Errorf("Content-Type = %q, want %q", got, tt.wantType)
			}
			if got := res.Header.Get("Cache-Control"); got != tt.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tt.wantCache)
			}
			if got := res.Header.Get("Vary") == "Accept-Encoding"; got != tt.wantVary {
				t.Errorf("Vary = %q, want Accept-Encoding: %v", res.Header.Get("Vary"), tt.wantVary)
			}
			if res.Header.Get("ETag") == "" {
				t.Error("missing ETag")
			}
			if tt.method == "HEAD" && res.Header.Get("Content-Length") == "" {
				t.Error("HEAD without Content-Length")
			}
			if tt.method == "GET" && res.Header.Get("Content-Length") != strconv.Itoa(len(tt.wantBody)) {
				t.Errorf("Content-Length = %q, want %d", res.Header.Get("Content-Length"), len(tt.wantBody))
			}
		})
	}
}

func TestHandlerNotFound(t *testing.T) {
	h := newTestHandler(t)
	tests := []struct{ name, path string }{
		{"missing hashed chunk", "/assets/Domains-old.js"},
		{"asset dir", "/assets/"},
		{"missing file with extension", "/robots.txt"},
		{"precompressed file by name", "/assets/index-abc.js.gz"},
		{"brotli file by name", "/index.html.br"},
		{"placeholder", "/.gitkeep"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", tt.path, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404", rec.Code)
			}
			if strings.Contains(rec.Body.String(), indexBody) {
				t.Fatal("a missing file must never be answered with index.html")
			}
			if rec.Header().Get("Content-Encoding") != "" {
				t.Fatal("404 must not carry a Content-Encoding")
			}
		})
	}
}

func TestHandlerConditionalAndRange(t *testing.T) {
	h := newTestHandler(t)
	get := func(path, accept string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	plain := get("/", "", nil).Header().Get("ETag")
	gz := get("/", "gzip", nil).Header().Get("ETag")
	br := get("/", "br", nil).Header().Get("ETag")
	if plain == "" || plain == gz || plain == br || gz == br {
		t.Fatalf("each encoding needs its own ETag: identity %q, gzip %q, br %q", plain, gz, br)
	}
	if fallback := get("/settings", "gzip", nil).Header().Get("ETag"); fallback != gz {
		t.Fatalf("SPA fallback ETag %q, want index.html's %q", fallback, gz)
	}

	tests := []struct {
		name, path, accept string
		hdr                map[string]string
		wantStatus         int
		wantBody           string
	}{
		{"304 for matching index etag", "/", "gzip", map[string]string{"If-None-Match": gz}, http.StatusNotModified, ""},
		{"304 on spa route", "/domains", "gzip", map[string]string{"If-None-Match": gz}, http.StatusNotModified, ""},
		{"etag of other encoding is no match", "/", "br", map[string]string{"If-None-Match": gz}, http.StatusOK, "index-br"},
		{"stale etag", "/", "", map[string]string{"If-None-Match": `"old"`}, http.StatusOK, indexBody},
		{"range identity", "/assets/index-abc.js", "", map[string]string{"Range": "bytes=0-6"}, http.StatusPartialContent, jsBody[:7]},
		{"range on encoded representation", "/assets/index-abc.js", "br", map[string]string{"Range": "bytes=0-5"}, http.StatusPartialContent, brBody[:6]},
		{"unsatisfiable range", "/assets/index-abc.js", "", map[string]string{"Range": "bytes=999-"}, http.StatusRequestedRangeNotSatisfiable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := get(tt.path, tt.accept, tt.hdr)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Errorf("body = %q, want %q", rec.Body.String(), tt.wantBody)
			}
			if rec.Code == http.StatusNotModified && rec.Body.Len() != 0 {
				t.Error("304 with a body")
			}
			if rec.Code >= 400 && rec.Header().Get("Content-Encoding") != "" {
				t.Error("error response keeps Content-Encoding")
			}
		})
	}
}

func TestHandlerMethods(t *testing.T) {
	h := newTestHandler(t)
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/", nil))
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: status %d, Allow %q", m, rec.Code, rec.Header().Get("Allow"))
		}
	}
}

func TestHandlerWithoutBuild(t *testing.T) {
	h, err := NewHandler(fstest.MapFS{".gitkeep": {Data: nil}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/domains", "/assets/x.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "not built") {
			t.Errorf("%s: status %d body %q", p, rec.Code, rec.Body.String())
		}
	}
}

func TestHandlerFrameProtection(t *testing.T) {
	h := newTestHandler(t)
	tests := []struct {
		path      string
		wantFrame bool
	}{
		{"/", true},
		{"/index.html", true},
		{"/domains/12", true}, // SPA fallback
		{"/assets/index-abc.js", false},
		{"/favicon.svg", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", tt.path, nil))
			if w.Code != 200 {
				t.Fatalf("status %d", w.Code)
			}
			csp, xfo := w.Header().Get("Content-Security-Policy"), w.Header().Get("X-Frame-Options")
			if tt.wantFrame && (csp != "frame-ancestors 'none'" || xfo != "DENY") {
				t.Fatalf("CSP %q, X-Frame-Options %q", csp, xfo)
			}
			if !tt.wantFrame && (csp != "" || xfo != "") {
				t.Fatalf("unexpected frame headers on %s: %q %q", tt.path, csp, xfo)
			}
		})
	}
}
