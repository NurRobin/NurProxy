package desec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
)

// maxPages bounds a paginated listing (500 items each).
const maxPages = 100

// APIError is a response the deSEC API answered with an error status. Its
// message is built from the status and the API's detail text only, never from
// the request, so it cannot carry the token.
type APIError struct {
	Status int
	Detail string
	// RetryAfter is set on 429: how long deSEC asks the client to wait.
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized:
		return "desec: the API token was rejected (401); check that it is valid and has not expired"
	case e.Status == http.StatusForbidden:
		return "desec: the token may not do this (403); its scoping policy must allow writing records in this domain" + e.detailSuffix()
	case e.Status == http.StatusTooManyRequests:
		return fmt.Sprintf("desec: rate limit reached (429); deSEC accepts the next request in %s", e.RetryAfter.Round(time.Second))
	case e.Status >= 500:
		return fmt.Sprintf("desec: server error (%d)%s", e.Status, e.detailSuffix())
	default:
		return fmt.Sprintf("desec: request refused (%d)%s", e.Status, e.detailSuffix())
	}
}

// RetryIn implements provider.RateLimitError.
func (e *APIError) RetryIn() (time.Duration, bool) {
	return e.RetryAfter, e.Status == http.StatusTooManyRequests
}

// Unavailable tells a server error or a reached limit from a refused request
// (provider.IsUnavailable).
func (e *APIError) Unavailable() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

func (e *APIError) detailSuffix() string {
	if e.Detail == "" {
		return ""
	}
	return ": " + e.Detail
}

// errNotFound is the API's 404, mapped by each caller to what it means there.
func isNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// request is one API call. path is relative to the base URL; target, when
// set, is an absolute URL taken from a Link header.
type request struct {
	method string
	path   string
	query  url.Values
	target string
	body   any
}

// response is the part of an HTTP response the provider reads.
type response struct {
	status int
	body   []byte
	header http.Header
}

// do sends req with the token, waits and retries when deSEC throttles (429)
// or, for reads, fails with a 5xx (once with provider.SingleAttempt), and returns the response of a 2xx. Every
// other status becomes an *APIError.
func (p *Provider) do(ctx context.Context, token string, req request) (*response, error) {
	var payload []byte
	if req.body != nil {
		var err error
		if payload, err = json.Marshal(req.body); err != nil {
			return nil, fmt.Errorf("desec: encoding request: %w", err)
		}
	}
	target := req.target
	if target == "" {
		u, err := url.Parse(p.apiBase() + req.path)
		if err != nil {
			return nil, fmt.Errorf("desec: bad request path: %w", err)
		}
		if req.query != nil {
			u.RawQuery = req.query.Encode()
		}
		target = u.String()
	}

	for attempt := 1; ; attempt++ {
		resp, err := p.send(ctx, token, req.method, target, payload)
		if err != nil {
			return nil, err
		}
		if resp.status >= 200 && resp.status < 300 {
			return resp, nil
		}
		apiErr := &APIError{Status: resp.status, Detail: scrub(errorDetail(resp.body), token)}
		var wait time.Duration
		switch {
		case resp.status == http.StatusTooManyRequests:
			apiErr.RetryAfter = retryAfter(resp.header, apiErr.Detail)
			wait = apiErr.RetryAfter
		case resp.status >= 500 && req.method == http.MethodGet && !provider.SingleAttempt(ctx):
			wait = time.Duration(attempt) * time.Second
		default:
			return nil, apiErr
		}
		if attempt >= p.attempts() || wait > p.maxWait() {
			return nil, apiErr
		}
		if err := p.wait(ctx, wait); err != nil {
			return nil, apiErr
		}
	}
}

func (p *Provider) send(ctx context.Context, token, method, target string, payload []byte) (*response, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("desec: building request: %w", err)
	}
	httpReq.Header.Set("Authorization", "Token "+token)
	httpReq.Header.Set("Accept", "application/json")
	if payload != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.httpClient().Do(httpReq)
	if err != nil {
		// *url.Error names the URL, never the header, so the token stays out.
		return nil, fmt.Errorf("desec: %s %s: %w", method, httpReq.URL.Path, &provider.UnavailableError{Err: unwrapURLError(err)})
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("desec: reading response: %w", &provider.UnavailableError{Err: err})
	}
	return &response{status: resp.StatusCode, body: data, header: resp.Header}, nil
}

func unwrapURLError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err
	}
	return err
}

// errorDetail extracts a short, readable message from an error body: the
// "detail" field, or the field errors of a validation failure.
func errorDetail(body []byte) string {
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		if d, ok := obj["detail"].(string); ok {
			return truncate(d)
		}
		parts := make([]string, 0, len(obj))
		for k, v := range obj {
			parts = append(parts, k+": "+flatten(v))
		}
		if len(parts) > 0 {
			return truncate(strings.Join(sorted(parts), "; "))
		}
	}
	var list []any
	if json.Unmarshal(body, &list) == nil && len(list) > 0 {
		return truncate(flatten(list))
	}
	return truncate(strings.TrimSpace(string(body)))
}

func flatten(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s := flatten(e); s != "" {
				out = append(out, s)
			}
		}
		return strings.Join(out, " ")
	case map[string]any:
		out := make([]string, 0, len(t))
		for k, e := range t {
			out = append(out, k+": "+flatten(e))
		}
		return strings.Join(sorted(out), "; ")
	default:
		return ""
	}
}

func sorted(s []string) []string {
	sort.Strings(s)
	return s
}

func truncate(s string) string {
	const limit = 300
	if len(s) > limit {
		return s[:limit] + "…"
	}
	return s
}

// scrub removes the token from text that came back from the server.
func scrub(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[token]")
}

var availableIn = regexp.MustCompile(`available in (\d+) second`)

// retryAfter reads how long to wait from the Retry-After header (seconds or
// an HTTP date), falling back to the "Expected available in N seconds" text
// deSEC puts in the body, and to one second.
func retryAfter(h http.Header, detail string) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
		if t, err := http.ParseTime(v); err == nil {
			if d := time.Until(t); d > 0 {
				return d.Round(time.Second)
			}
			return 0
		}
	}
	if m := availableIn.FindStringSubmatch(detail); m != nil {
		n, _ := strconv.Atoi(m[1])
		return time.Duration(n) * time.Second
	}
	return time.Second
}

// getJSON reads one object.
func (p *Provider) getJSON(ctx context.Context, token, path string, query url.Values, out any) error {
	resp, err := p.do(ctx, token, request{method: http.MethodGet, path: path, query: query})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(resp.body, out); err != nil {
		return fmt.Errorf("desec: decoding response: %w", &provider.UnavailableError{Err: err})
	}
	return nil
}

// getAll reads a list endpoint with deSEC's cursor pagination: a listing of
// more than 500 items answers 400 with a "first" link, and each page links to
// the next one in the Link header.
func (p *Provider) getAll(ctx context.Context, token, path string, query url.Values) ([]json.RawMessage, error) {
	var all []json.RawMessage
	req := request{method: http.MethodGet, path: path, query: query}
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("desec: listing %s has more than %d pages", path, maxPages)
		}
		resp, err := p.do(ctx, token, req)
		if err != nil {
			var apiErr *APIError
			first := ""
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusBadRequest && page == 0 && req.target == "" {
				first = p.firstPage(req)
			}
			if first == "" {
				return nil, err
			}
			req = request{method: http.MethodGet, target: first}
			continue
		}
		var items []json.RawMessage
		if err := json.Unmarshal(resp.body, &items); err != nil {
			return nil, fmt.Errorf("desec: decoding list: %w", &provider.UnavailableError{Err: err})
		}
		all = append(all, items...)
		next, err := p.sameOriginLink(resp.header, "next")
		if err != nil {
			return nil, err
		}
		if next == "" {
			return all, nil
		}
		req = request{method: http.MethodGet, target: next}
	}
}

// firstPage is the URL of the first page of a listing that answered 400
// because it needs pagination. The API's "first" link is the same listing
// with an empty cursor; do() keeps no headers of an error, so it is built here.
func (p *Provider) firstPage(req request) string {
	q := url.Values{}
	for k, v := range req.query {
		q[k] = v
	}
	q.Set("cursor", "")
	u, err := url.Parse(p.apiBase() + req.path)
	if err != nil {
		return ""
	}
	u.RawQuery = q.Encode()
	return u.String()
}

var linkPart = regexp.MustCompile(`<([^>]*)>\s*;\s*rel="?([a-z]+)"?`)

// sameOriginLink returns the URL of the rel link from a Link header. A link
// to another host is refused: the token is sent with every request.
func (p *Provider) sameOriginLink(h http.Header, rel string) (string, error) {
	for _, m := range linkPart.FindAllStringSubmatch(strings.Join(h.Values("Link"), ","), -1) {
		if m[2] != rel {
			continue
		}
		link, err := url.Parse(m[1])
		if err != nil {
			return "", fmt.Errorf("desec: bad %s link in Link header", rel)
		}
		base, err := url.Parse(p.apiBase())
		if err != nil {
			return "", err
		}
		if !link.IsAbs() {
			link = base.ResolveReference(link)
		}
		if link.Scheme != base.Scheme || link.Host != base.Host {
			return "", fmt.Errorf("desec: %s link points to another host (%s), not following it", rel, link.Host)
		}
		return link.String(), nil
	}
	return "", nil
}

func (p *Provider) wait(ctx context.Context, d time.Duration) error {
	if p.sleep != nil {
		return p.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
