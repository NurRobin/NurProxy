package proxymodel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

// MaxErrorPageBytes bounds the HTML of one custom error page.
const MaxErrorPageBytes = 64 << 10

// MaxErrorPagesBytes bounds the HTML of all error pages in one IntentSet.
const MaxErrorPagesBytes = 1 << 20

// Agents read a push as one line of at most MaxStreamLineBytes, and the
// answer to a managed apply plan up to 2 MiB. In JSON the characters <, > and
// & take six bytes each, so pages within MaxErrorPagesBytes can still be too
// large on the wire. The two limits below bound the encoded pages
// (ErrorPageWireBytes) and leave the rest for routes and certificates.
const (
	// MaxStreamLineBytes is the longest stream line an agent reads.
	MaxStreamLineBytes = 4 << 20
	// MaxErrorPagesWireBytes bounds the pages of a push that carries them once.
	MaxErrorPagesWireBytes = 3584 << 10
	// MaxManagedErrorPagesWireBytes bounds the pages of a push to an agent
	// with a root helper: the push carries them twice (the set and the signed
	// intent), the plan answer once.
	MaxManagedErrorPagesWireBytes = 1792 << 10
)

// ErrorPageWireBytes is the size of html as encoding/json writes it.
func ErrorPageWireBytes(html string) int {
	n := len(html) + 2
	for i := 0; i < len(html); i++ {
		switch c := html[i]; {
		case c == '<' || c == '>' || c == '&':
			n += 5
		case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' || c == '\b' || c == '\f':
			n++
		case c < 0x20:
			n += 5
		}
	}
	// U+2028 and U+2029, three bytes each, become six.
	return n + 3*(strings.Count(html, "\u2028")+strings.Count(html, "\u2029"))
}

// maxErrorPagePathBytes bounds the on-disk error page path a renderer
// references.
const maxErrorPagePathBytes = 512

// ErrorPageURI is the fixed request path the nginx and Apache renderers map
// the error page to. It is never reachable from the client on nginx
// (`internal`) and is excluded from proxying on Apache.
const ErrorPageURI = "/__nurproxy_error.html"

// ErrorPageApacheDirectPattern is the mod_rewrite pattern Apache uses to
// answer a client's own request for ErrorPageURI with 404, so only the
// ErrorDocument redirect (which sets REDIRECT_STATUS) reaches the page. Like
// Alias, it accepts repeated leading slashes and a trailing path.
const ErrorPageApacheDirectPattern = `^/+__nurproxy_error\.html(/|$)`

// ErrorPageStatuses are the upstream failure statuses a custom error page
// replaces: the proxy could not reach the backend (502, 503) or it did not
// answer in time (504). An error status the backend itself sends is passed
// through unchanged.
var ErrorPageStatuses = []int{502, 503, 504}

// ErrorPageRef points a route at a custom error page carried once per push in
// IntentSet.ErrorPages. Only the digest travels with the route; the HTML is
// file content on the agent and never part of a rendered proxy config.
type ErrorPageRef struct {
	// Digest is the lowercase hex SHA-256 of the page's HTML.
	Digest string
}

// ErrorPage is one custom error page as pushed to an agent.
type ErrorPage struct {
	// Digest is the lowercase hex SHA-256 of HTML.
	Digest string `json:"digest"`
	// HTML is the static page served for ErrorPageStatuses. It is written to
	// a file on the agent and never interpolated into a proxy config.
	HTML string `json:"html"`
}

// ErrorPageDigest returns the digest an ErrorPage or ErrorPageRef carries for
// html.
func ErrorPageDigest(html string) string {
	sum := sha256.Sum256([]byte(html))
	return hex.EncodeToString(sum[:])
}

// Validate checks the page's size, encoding and digest.
func (p ErrorPage) Validate() error {
	if !validDigest(p.Digest) {
		return fmt.Errorf("error page digest %q is not a lowercase hex SHA-256", p.Digest)
	}
	if strings.TrimSpace(p.HTML) == "" {
		return fmt.Errorf("error page %s is empty", p.Digest)
	}
	if len(p.HTML) > MaxErrorPageBytes {
		return fmt.Errorf("error page %s is larger than %d bytes", p.Digest, MaxErrorPageBytes)
	}
	if !utf8.ValidString(p.HTML) {
		return fmt.Errorf("error page %s is not valid UTF-8", p.Digest)
	}
	if ErrorPageDigest(p.HTML) != p.Digest {
		return fmt.Errorf("error page digest %s does not match its content", p.Digest)
	}
	return nil
}

// ErrorPageFileName is the on-disk name of the page with digest. Pages are
// stored once per digest, shared by every route that shows them, so the
// number of page files does not grow with the number of routes.
func ErrorPageFileName(digest string) string {
	return "errorpage-" + digest + ".html"
}

// ErrorPageFileDigest returns the digest an ErrorPageFileName names, and
// false for any other name.
func ErrorPageFileDigest(name string) (string, bool) {
	digest, ok := strings.CutPrefix(name, "errorpage-")
	if !ok {
		return "", false
	}
	digest, ok = strings.CutSuffix(digest, ".html")
	if !ok || !validDigest(digest) {
		return "", false
	}
	return digest, true
}

// ValidateErrorPages checks a set of pages and the routes that refer to them
// the way IntentSet.Validate does, for a carrier other than an IntentSet (the
// root helper's signed apply intent).
func ValidateErrorPages(pages []ErrorPage, intents []RouteIntent) error {
	return validateErrorPages(pages, intents)
}

// validateErrorPages checks every page of an IntentSet, the total size and
// that each route's ErrorPage and Maintenance page refer to a page in the set.
func validateErrorPages(pages []ErrorPage, intents []RouteIntent) error {
	seen := make(map[string]struct{}, len(pages))
	total := 0
	for _, p := range pages {
		if err := p.Validate(); err != nil {
			return err
		}
		if _, dup := seen[p.Digest]; dup {
			return fmt.Errorf("error page %s is listed twice", p.Digest)
		}
		seen[p.Digest] = struct{}{}
		total += len(p.HTML)
		if total > MaxErrorPagesBytes {
			return fmt.Errorf("error pages are larger than %d bytes in total", MaxErrorPagesBytes)
		}
	}
	for _, intent := range intents {
		if ref := intent.Route.ErrorPage; ref != nil {
			if err := ref.Validate(); err != nil {
				return fmt.Errorf("route %s: %w", intent.Route.Host, err)
			}
			if _, ok := seen[ref.Digest]; !ok {
				return fmt.Errorf("route %s refers to error page %s, which the push does not carry", intent.Route.Host, ref.Digest)
			}
		}
		if m := intent.Route.Maintenance; m != nil {
			if err := m.Validate(); err != nil {
				return fmt.Errorf("route %s: %w", intent.Route.Host, err)
			}
			if _, ok := seen[m.PageDigest]; !ok {
				return fmt.Errorf("route %s refers to maintenance page %s, which the push does not carry", intent.Route.Host, m.PageDigest)
			}
		}
	}
	return nil
}

// Validate checks that the reference is a well-formed digest.
func (r ErrorPageRef) Validate() error {
	if !validDigest(r.Digest) {
		return fmt.Errorf("error page digest %q is not a lowercase hex SHA-256", r.Digest)
	}
	return nil
}

func validDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidateErrorPagePath checks the on-disk error page file a renderer writes
// into a proxy config. The agent derives it from the host, but renderers
// still refuse anything but a clean absolute path of plain characters ending
// in ".html", so no path can carry config syntax (quotes, braces, ';', '#',
// whitespace, '$' or Caddy placeholders) into nginx, Apache or Caddy.
func ValidateErrorPagePath(p string) error {
	if p == "" {
		return fmt.Errorf("error page path is empty")
	}
	if len(p) > maxErrorPagePathBytes {
		return fmt.Errorf("error page path is longer than %d bytes", maxErrorPagePathBytes)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '/', c == '.', c == '_', c == '-':
		default:
			return fmt.Errorf("error page path %q may only contain letters, digits, '/', '.', '_' and '-'", p)
		}
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return fmt.Errorf("error page path %q is not a clean absolute path", p)
	}
	base := path.Base(p)
	if !strings.HasSuffix(base, ".html") || base == ".html" || strings.HasPrefix(base, ".") {
		return fmt.Errorf("error page path %q must name an .html file", p)
	}
	return nil
}
