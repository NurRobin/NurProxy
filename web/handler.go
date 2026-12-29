package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/httpenc"
)

// Cache policies. Vite puts a content hash into every file name under assets/,
// so those never change under a given URL. index.html names the current
// hashes and must be revalidated on every load, or a browser keeps asking for
// chunks an upgrade removed. Other files from public/ (favicon, icon sprite)
// keep their names across releases and get a short lifetime.
const (
	cacheImmutable = "public, max-age=31536000, immutable"
	cacheRevalid   = "no-cache"
	cacheShort     = "public, max-age=3600"
)

// encodings lists the precompressed variants the build writes, in the order
// the handler prefers them.
var encodings = []struct{ coding, suffix string }{
	{"br", ".br"},
	{"gzip", ".gz"},
}

// asset is one servable file plus the precompressed variants found next to it.
type asset struct {
	name        string
	contentType string
	cache       string
	variants    map[string]string // coding -> file name in the FS

	etagOnce sync.Once
	etag     string // quoted hash of the uncompressed file, "" when unreadable
}

// Handler serves the built dashboard from an FS laid out like web/dist.
type Handler struct {
	fsys   fs.FS
	assets map[string]*asset
	index  *asset
}

// NewHandler indexes the files of fsys (the content of web/dist). The *.gz and
// *.br files the build writes are never served under their own names, only as
// the encoded form of the file they belong to.
func NewHandler(fsys fs.FS) (*Handler, error) {
	h := &Handler{fsys: fsys, assets: map[string]*asset{}}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".br") || path.Base(name) == ".gitkeep" {
			return nil
		}
		a := &asset{name: name, contentType: contentType(name), cache: cachePolicy(name), variants: map[string]string{}}
		for _, e := range encodings {
			if info, err := fs.Stat(fsys, name+e.suffix); err == nil && info.Mode().IsRegular() {
				a.variants[e.coding] = name + e.suffix
			}
		}
		h.assets[name] = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	h.index = h.assets["index.html"]
	return h, nil
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json", ".map":
		return "application/json"
	case ".woff2":
		return "font/woff2"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

func cachePolicy(name string) string {
	switch {
	case strings.HasPrefix(name, "assets/"):
		return cacheImmutable
	case name == "index.html":
		return cacheRevalid
	default:
		return cacheShort
	}
}

// ServeHTTP serves a dashboard file, or index.html for client-side routes.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	a := h.assets[name]
	if a == nil {
		if h.index == nil {
			http.Error(w, "dashboard assets are not built (run make web-build)", http.StatusNotFound)
			return
		}
		// A missing hashed chunk (an old tab after an upgrade) or any other
		// path that names a file must fail, never turn into HTML: the browser
		// would try to run index.html as a script. Everything else is a
		// client-side route of the single-page app.
		if name == "assets" || strings.HasPrefix(name, "assets/") || strings.Contains(path.Base(name), ".") {
			http.NotFound(w, r)
			return
		}
		a = h.index
	}
	h.serve(w, r, a)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, a *asset) {
	header := w.Header()
	file, suffix := a.name, ""
	if len(a.variants) > 0 {
		header.Add("Vary", "Accept-Encoding")
		accept := r.Header.Get("Accept-Encoding")
		for _, e := range encodings {
			if v, ok := a.variants[e.coding]; ok && httpenc.Accepts(accept, e.coding) {
				file, suffix = v, "-"+e.coding
				header.Set("Content-Encoding", e.coding)
				break
			}
		}
	}

	f, err := h.fsys.Open(file)
	if err != nil {
		header.Del("Content-Encoding")
		http.Error(w, "failed to open dashboard file", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		header.Del("Content-Encoding")
		http.Error(w, "dashboard file is not seekable", http.StatusInternalServerError)
		return
	}

	header.Set("Content-Type", a.contentType)
	if suffix != "" {
		// ServeContent leaves Content-Length out once Content-Encoding is set
		// (it guards against on-the-fly compressors). These bytes are
		// precompressed, so the length is exact; Range and 304 replace it.
		if info, err := f.Stat(); err == nil {
			header.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		}
	}
	header.Set("Cache-Control", a.cache)
	if a == h.index {
		// The dashboard must never render inside another site's frame
		// (clickjacking). The CSP directive is the current form, the
		// X-Frame-Options header covers older browsers.
		header.Set("Content-Security-Policy", "frame-ancestors 'none'")
		header.Set("X-Frame-Options", "DENY")
	}
	if etag := h.etag(a); etag != "" {
		// Each encoding is its own representation and needs its own validator.
		header.Set("ETag", `"`+etag+suffix+`"`)
	}
	// ServeContent answers HEAD, Range, If-Range and If-None-Match (304).
	http.ServeContent(w, r, "", time.Time{}, rs)
}

// etag hashes the uncompressed file once, on first request, so startup does
// not page in the whole embedded dashboard.
func (h *Handler) etag(a *asset) string {
	a.etagOnce.Do(func() {
		f, err := h.fsys.Open(a.name)
		if err != nil {
			return
		}
		defer f.Close()
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			return
		}
		a.etag = hex.EncodeToString(sum.Sum(nil)[:12])
	})
	return a.etag
}
