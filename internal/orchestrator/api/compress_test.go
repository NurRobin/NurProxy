package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

var bigJSON = `{"items":[` + strings.Repeat(`{"name":"app.example.com","status":"active"},`, 100) + `{}]}`

func jsonHandler(status int, body string, extra map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for k, v := range extra {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestCompressMiddleware(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		accept     string
		handler    http.Handler
		wantStatus int
		wantGzip   bool
		wantETag   bool
	}{
		{"large json, gzip accepted", "GET", "gzip, deflate, br", jsonHandler(200, bigJSON, nil), 200, true, true},
		{"large json, no accept-encoding", "GET", "", jsonHandler(200, bigJSON, nil), 200, false, true},
		{"large json, gzip refused", "GET", "gzip;q=0, br", jsonHandler(200, bigJSON, nil), 200, false, true},
		{"small json stays plain", "GET", "gzip", jsonHandler(200, `{"ok":true}`, nil), 200, false, true},
		{"json with charset", "GET", "gzip", jsonHandler(200, bigJSON, map[string]string{"Content-Type": "application/json; charset=utf-8"}), 200, true, true},
		{"HEAD", "HEAD", "gzip", jsonHandler(200, bigJSON, nil), 200, true, true},
		{"POST never touched", "POST", "gzip", jsonHandler(200, bigJSON, nil), 200, false, false},
		{"PUT never touched", "PUT", "gzip", jsonHandler(200, bigJSON, nil), 200, false, false},
		{"error status untouched", "GET", "gzip", jsonHandler(500, bigJSON, nil), 500, false, false},
		{"not found untouched", "GET", "gzip", jsonHandler(404, bigJSON, nil), 404, false, false},
		{"download untouched", "GET", "gzip", jsonHandler(200, bigJSON, map[string]string{"Content-Disposition": `attachment; filename="x.json"`}), 200, false, false},
		{"no-store untouched", "GET", "gzip", jsonHandler(200, bigJSON, map[string]string{"Cache-Control": "no-store"}), 200, false, false},
		{"already encoded untouched", "GET", "gzip", jsonHandler(200, bigJSON, map[string]string{"Content-Encoding": "br"}), 200, false, false},
		{"pem untouched", "GET", "gzip", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-pem-file")
			_, _ = io.WriteString(w, bigJSON)
		}), 200, false, false},
		{"implicit 200 via Write", "GET", "gzip", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, bigJSON[:600])
			_, _ = io.WriteString(w, bigJSON[600:])
		}), 200, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/api/v1/domains", nil)
			if tt.accept != "" {
				req.Header.Set("Accept-Encoding", tt.accept)
			}
			rec := httptest.NewRecorder()
			compressMiddleware(tt.handler).ServeHTTP(rec, req)
			res := rec.Result()
			if res.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", res.StatusCode, tt.wantStatus)
			}
			gotGzip := res.Header.Get("Content-Encoding") == "gzip"
			if gotGzip != tt.wantGzip {
				t.Fatalf("gzip = %v, want %v (Content-Encoding %q)", gotGzip, tt.wantGzip, res.Header.Get("Content-Encoding"))
			}
			if got := res.Header.Get("ETag") != ""; got != tt.wantETag {
				t.Fatalf("ETag present = %v, want %v", got, tt.wantETag)
			}
			if tt.wantETag {
				if !strings.HasPrefix(res.Header.Get("ETag"), `W/"`) {
					t.Errorf("ETag %q is not weak", res.Header.Get("ETag"))
				}
				if res.Header.Get("Vary") != "Accept-Encoding" {
					t.Errorf("Vary = %q", res.Header.Get("Vary"))
				}
				if res.Header.Get("Cache-Control") != "private, no-cache" {
					t.Errorf("Cache-Control = %q", res.Header.Get("Cache-Control"))
				}
			}
			if tt.method == "HEAD" {
				return
			}
			raw := rec.Body.Bytes()
			if cl := res.Header.Get("Content-Length"); tt.wantETag && cl != strconv.Itoa(len(raw)) {
				t.Errorf("Content-Length = %q, body %d bytes", cl, len(raw))
			}
			body := string(raw)
			if gotGzip {
				zr, err := gzip.NewReader(strings.NewReader(body))
				if err != nil {
					t.Fatalf("gzip reader: %v", err)
				}
				b, err := io.ReadAll(zr)
				if err != nil {
					t.Fatalf("gunzip: %v", err)
				}
				if len(raw) >= len(b) {
					t.Errorf("gzip did not shrink the body: %d >= %d", len(raw), len(b))
				}
				body = string(b)
			}
			want := bigJSON
			if tt.name == "small json stays plain" {
				want = `{"ok":true}`
			}
			if body != want {
				t.Errorf("body changed: %d bytes, want %d", len(body), len(want))
			}
		})
	}
}

func TestCompressMiddlewareConditional(t *testing.T) {
	h := compressMiddleware(jsonHandler(200, bigJSON, nil))
	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest("GET", "/api/v1/agents", nil))
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	tests := []struct {
		name, inm, accept string
		want              int
	}{
		{"same etag", etag, "gzip", http.StatusNotModified},
		{"same etag, other encoding", etag, "", http.StatusNotModified},
		{"strong form of weak etag", strings.TrimPrefix(etag, "W/"), "gzip", http.StatusNotModified},
		{"in a list", `"other", ` + etag, "gzip", http.StatusNotModified},
		{"wildcard", "*", "gzip", http.StatusNotModified},
		{"changed list", `W/"0123"`, "gzip", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/v1/agents", nil)
			req.Header.Set("If-None-Match", tt.inm)
			if tt.accept != "" {
				req.Header.Set("Accept-Encoding", tt.accept)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if tt.want == http.StatusNotModified {
				if rec.Body.Len() != 0 || rec.Header().Get("Content-Encoding") != "" || rec.Header().Get("Content-Type") != "" {
					t.Errorf("304 carries body %d / encoding %q / type %q", rec.Body.Len(), rec.Header().Get("Content-Encoding"), rec.Header().Get("Content-Type"))
				}
				if rec.Header().Get("ETag") != etag {
					t.Errorf("304 ETag = %q, want %q", rec.Header().Get("ETag"), etag)
				}
			}
		})
	}
}

// A stream must reach the client as it is written, not when the handler ends.
func TestCompressMiddlewareStreams(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
	}{
		{"event stream", "text/event-stream"},
		{"json flushed mid-response", "application/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var seenBeforeReturn string
			var flushedBeforeReturn bool
			h := compressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "data: "+bigJSON+"\n\n")
				w.(http.Flusher).Flush()
				seenBeforeReturn = rec.Body.String()
				flushedBeforeReturn = rec.Flushed
				_, _ = io.WriteString(w, "data: second\n\n")
			}))
			req := httptest.NewRequest("GET", "/api/v1/agents/a1/stream", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			h.ServeHTTP(rec, req)
			if !flushedBeforeReturn || !strings.HasPrefix(seenBeforeReturn, "data: ") {
				t.Fatalf("first event not on the wire before the handler returned (flushed %v, %d bytes)", flushedBeforeReturn, len(seenBeforeReturn))
			}
			if rec.Header().Get("Content-Encoding") != "" || rec.Header().Get("ETag") != "" {
				t.Fatalf("stream got encoding %q / etag %q", rec.Header().Get("Content-Encoding"), rec.Header().Get("ETag"))
			}
			if !strings.HasSuffix(rec.Body.String(), "data: second\n\n") {
				t.Fatal("later writes lost")
			}
		})
	}
}

// The real handler chain: an SSE route keeps working behind both wrappers.
func TestCompressMiddlewareInChainKeepsFlusher(t *testing.T) {
	var ok bool
	h := loggingMiddleware(compressMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ok = w.(http.Flusher)
	})), false)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/agents/a1/stream", nil))
	if !ok {
		t.Fatal("handler behind the middleware chain lost http.Flusher")
	}
}
