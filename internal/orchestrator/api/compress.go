package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/httpenc"
)

const (
	// compressMinSize: below this gzip's header and trailer eat the gain.
	compressMinSize = 1024
	// compressMaxBuffer bounds what one response may hold in memory; a larger
	// body is streamed out unchanged instead.
	compressMaxBuffer = 8 << 20
)

var gzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

var compressBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// compressMiddleware gzips JSON answers to GET and HEAD requests and gives
// them a weak ETag, so the dashboard's polls of unchanged lists cost a 304
// instead of the whole body. It only touches complete 200 JSON bodies:
// streams (text/event-stream), downloads (Content-Disposition), no-store
// answers and anything already encoded pass through as written. Mutations are
// never compressed, which keeps one-time secrets (new API keys, setup and
// agent tokens) out of reach of compression side channels like BREACH.
func compressMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		cw := &compressWriter{ResponseWriter: w, r: r}
		defer cw.finish()
		next.ServeHTTP(cw, r)
	})
}

type compressMode int

const (
	modeUndecided compressMode = iota
	modePassthrough
	modeBuffer
)

// compressWriter holds an eligible body back until the handler returns, then
// answers with a 304, a gzipped body or the body as it was.
type compressWriter struct {
	http.ResponseWriter
	r    *http.Request
	mode compressMode
	buf  *bytes.Buffer
}

func (cw *compressWriter) WriteHeader(code int) {
	if cw.mode != modeUndecided {
		if cw.mode == modePassthrough {
			cw.ResponseWriter.WriteHeader(code) // net/http logs the superfluous call
		}
		return
	}
	if code == http.StatusOK && eligible(cw.Header()) {
		cw.mode = modeBuffer
		cw.buf = compressBuffers.Get().(*bytes.Buffer)
		cw.buf.Reset()
		return
	}
	cw.mode = modePassthrough
	cw.ResponseWriter.WriteHeader(code)
}

func (cw *compressWriter) Write(p []byte) (int, error) {
	if cw.mode == modeUndecided {
		cw.WriteHeader(http.StatusOK)
	}
	if cw.mode == modePassthrough {
		return cw.ResponseWriter.Write(p)
	}
	if cw.buf.Len()+len(p) > compressMaxBuffer {
		cw.release()
		return cw.ResponseWriter.Write(p)
	}
	return cw.buf.Write(p)
}

// Flush means the handler wants bytes on the wire now; whatever is buffered
// goes out unchanged and the rest of the response streams through.
func (cw *compressWriter) Flush() {
	if cw.mode == modeBuffer {
		cw.release()
	}
	if f, ok := cw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (cw *compressWriter) Unwrap() http.ResponseWriter { return cw.ResponseWriter }

// release switches a buffering writer to passthrough: headers and the
// buffered bytes go out unencoded and without a validator.
func (cw *compressWriter) release() {
	body := cw.buf
	cw.buf = nil
	cw.mode = modePassthrough
	cw.ResponseWriter.WriteHeader(http.StatusOK)
	_, _ = cw.ResponseWriter.Write(body.Bytes())
	putBuffer(body)
}

func (cw *compressWriter) finish() {
	if cw.mode != modeBuffer {
		return
	}
	body := cw.buf
	cw.buf = nil
	defer putBuffer(body)
	h := cw.Header()

	sum := sha256.Sum256(body.Bytes())
	// Weak, because the same JSON goes out gzipped or plain.
	etag := `W/"` + hex.EncodeToString(sum[:12]) + `"`
	h.Set("ETag", etag)
	h.Add("Vary", "Accept-Encoding")
	if h.Get("Cache-Control") == "" {
		// Stored by the browser, but always revalidated: a poll never shows
		// stale data, an unchanged list just costs no body.
		h.Set("Cache-Control", "private, no-cache")
	}
	if etagMatches(cw.r.Header.Get("If-None-Match"), etag) {
		h.Del("Content-Type")
		h.Del("Content-Length")
		cw.ResponseWriter.WriteHeader(http.StatusNotModified)
		return
	}

	if body.Len() < compressMinSize || !httpenc.Accepts(cw.r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Length", strconv.Itoa(body.Len()))
		cw.ResponseWriter.WriteHeader(http.StatusOK)
		_, _ = cw.ResponseWriter.Write(body.Bytes())
		return
	}

	out := compressBuffers.Get().(*bytes.Buffer)
	out.Reset()
	defer putBuffer(out)
	gz := gzipWriters.Get().(*gzip.Writer)
	gz.Reset(out)
	_, err := gz.Write(body.Bytes())
	if err == nil {
		err = gz.Close()
	}
	gz.Reset(io.Discard)
	gzipWriters.Put(gz)
	if err != nil {
		h.Set("Content-Length", strconv.Itoa(body.Len()))
		cw.ResponseWriter.WriteHeader(http.StatusOK)
		_, _ = cw.ResponseWriter.Write(body.Bytes())
		return
	}
	h.Set("Content-Encoding", "gzip")
	h.Set("Content-Length", strconv.Itoa(out.Len()))
	cw.ResponseWriter.WriteHeader(http.StatusOK)
	_, _ = cw.ResponseWriter.Write(out.Bytes())
}

// eligible reports whether a 200 response with these headers may be buffered,
// validated and compressed.
func eligible(h http.Header) bool {
	ct := strings.ToLower(h.Get("Content-Type"))
	return strings.HasPrefix(ct, "application/json") &&
		h.Get("Content-Encoding") == "" &&
		h.Get("Content-Disposition") == "" &&
		!strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-store")
}

// etagMatches applies the weak comparison If-None-Match calls for.
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	want := strings.TrimPrefix(etag, "W/")
	for _, cand := range strings.Split(header, ",") {
		cand = strings.TrimSpace(cand)
		if cand == "*" || strings.TrimPrefix(cand, "W/") == want {
			return true
		}
	}
	return false
}

func putBuffer(b *bytes.Buffer) {
	// Do not keep one huge list response alive in the pool.
	if b.Cap() <= 1<<20 {
		compressBuffers.Put(b)
	}
}
