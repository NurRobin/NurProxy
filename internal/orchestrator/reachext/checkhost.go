package reachext

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// CheckHost is the check-host.net TCP check (https://check-host.net/about/api).
// A check is asynchronous: GET /check-tcp?host=<ip>:<port> returns a request
// ID, and GET /check-result/<id> returns per node either null (still
// running) or the node's outcome. The service checks IPv4 only; an IPv6
// literal is refused with "invalid_url".
type CheckHost struct {
	// BaseURL defaults to https://check-host.net (tests point it at httptest).
	BaseURL string
	Client  *http.Client
	// Nodes is how many of the service's nodes check (max_nodes).
	Nodes int
	// PollEvery is the pause between two result requests; Wait bounds the
	// whole check (start plus polling).
	PollEvery time.Duration
	Wait      time.Duration
}

const (
	checkHostName    = "check-host.net"
	checkHostVantage = models.ReachVantageExternalPrefix + "check-host"
	// checkHostMaxBody bounds every answer read from the service.
	checkHostMaxBody = 64 << 10
	// checkHostMinNodes is how many nodes must have failed, with none
	// connected, before a port counts as unreachable: one flaky node alone
	// says little.
	checkHostMinNodes = 2
)

// requestID is what the service's request IDs look like; anything else is
// not put into a URL.
var requestID = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// NewCheckHost returns the client with its production defaults.
func NewCheckHost() *CheckHost {
	return &CheckHost{}
}

// Name implements Service.
func (c *CheckHost) Name() string { return checkHostName }

// Vantage implements Service.
func (c *CheckHost) Vantage() string { return checkHostVantage }

// Supports implements Service: IPv4 only.
func (c *CheckHost) Supports(family string) bool { return family == "v4" }

func (c *CheckHost) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return "https://check-host.net"
}

func (c *CheckHost) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		// The API does not redirect; following one could leave the service.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *CheckHost) nodes() int {
	if c.Nodes > 0 {
		return min(c.Nodes, 10)
	}
	return 3
}

func failed(format string, args ...any) reach.Result {
	return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseExternalFailed,
		Detail: checkHostName + ": " + fmt.Sprintf(format, args...)}
}

// CheckTCP implements Service.
func (c *CheckHost) CheckTCP(ctx context.Context, addr netip.Addr, port int) reach.Result {
	addr = addr.Unmap()
	if !addr.Is4() {
		return Unsupported(c, "v6")
	}
	if port != 80 && port != 443 {
		return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseNotDialed,
			Detail: fmt.Sprintf("port %d is not checked", port)}
	}
	wait := c.Wait
	if wait <= 0 {
		wait = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	q := url.Values{}
	q.Set("host", netip.AddrPortFrom(addr, uint16(port)).String())
	q.Set("max_nodes", strconv.Itoa(c.nodes()))
	var start struct {
		OK        int             `json:"ok"`
		RequestID string          `json:"request_id"`
		Error     string          `json:"error"`
		Nodes     json.RawMessage `json:"nodes"`
	}
	if res, ok := c.get(ctx, "/check-tcp?"+q.Encode(), &start); !ok {
		return res
	}
	if start.Error != "" {
		return failed("refused the check: %s", truncate(start.Error, 80))
	}
	if start.OK != 1 || !requestID.MatchString(start.RequestID) {
		return failed("unexpected answer to the check request")
	}

	poll := c.PollEvery
	if poll <= 0 {
		poll = 2 * time.Second
	}
	var last map[string]json.RawMessage
	for {
		select {
		case <-time.After(poll):
		case <-ctx.Done():
			return verdictFrom(last, true)
		}
		var nodes map[string]json.RawMessage
		res, ok := c.get(ctx, "/check-result/"+start.RequestID, &nodes)
		if !ok {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return verdictFrom(last, true)
			}
			return res
		}
		last = nodes
		if len(nodes) > 0 && allDone(nodes) {
			return verdictFrom(nodes, false)
		}
	}
}

// get fetches path from the service and decodes the JSON answer into out.
// On failure it returns the result to report and false.
func (c *CheckHost) get(ctx context.Context, path string, out any) (reach.Result, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+path, nil)
	if err != nil {
		return failed("%v", err), false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "NurProxy-reach-check")
	resp, err := c.client().Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return failed("no answer within the time limit"), false
		}
		return failed("not reachable: %s", truncate(err.Error(), 120)), false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, checkHostMaxBody+1))
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return failed("too many checks, the service asks to wait"), false
	case resp.StatusCode != http.StatusOK:
		return failed("HTTP %d", resp.StatusCode), false
	case err != nil:
		return failed("reading the answer: %s", truncate(err.Error(), 120)), false
	case len(body) > checkHostMaxBody:
		return failed("answer too large"), false
	}
	if err := json.Unmarshal(body, out); err != nil {
		return failed("unreadable answer"), false
	}
	return reach.Result{}, true
}

// nodeOutcome is one node's TCP result: [{"time":0.03,"address":"…"}] or
// [{"error":"Connection timed out"}]; null while it still runs.
type nodeOutcome struct {
	Time    *float64 `json:"time"`
	Address string   `json:"address"`
	Error   string   `json:"error"`
}

// outcome decodes one node's entry. done is false while the node runs.
func outcome(raw json.RawMessage) (o nodeOutcome, done bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return o, false
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
		return nodeOutcome{Error: "unreadable node result"}, true
	}
	if strings.TrimSpace(string(list[0])) == "null" {
		return nodeOutcome{Error: "no result"}, true
	}
	if err := json.Unmarshal(list[0], &o); err != nil {
		return nodeOutcome{Error: "unreadable node result"}, true
	}
	if o.Error == "" && o.Time == nil {
		o.Error = "unreadable node result"
	}
	return o, true
}

func allDone(nodes map[string]json.RawMessage) bool {
	for _, raw := range nodes {
		if _, done := outcome(raw); !done {
			return false
		}
	}
	return true
}

// verdictFrom judges the node results: open when any node connected,
// unreachable when at least checkHostMinNodes nodes finished and all of them
// failed, unknown otherwise. timedOut marks a check cut off by Wait.
func verdictFrom(nodes map[string]json.RawMessage, timedOut bool) reach.Result {
	total := len(nodes)
	var connected, failedNodes int
	errs := map[string]int{}
	for _, raw := range nodes {
		o, done := outcome(raw)
		if !done {
			continue
		}
		if o.Error == "" {
			connected++
			continue
		}
		failedNodes++
		errs[truncate(o.Error, 80)]++
	}
	if connected > 0 {
		return reach.Result{State: models.ReachReachable, Cause: models.ReachCauseTCPOpen,
			Detail: fmt.Sprintf("%s: %d of %d nodes connected", checkHostName, connected, total)}
	}
	if failedNodes < checkHostMinNodes {
		if timedOut {
			return failed("no result within the time limit (%d of %d nodes finished)", failedNodes, total)
		}
		return failed("too few nodes finished (%d of %d)", failedNodes, total)
	}
	msg := mostCommon(errs)
	cause := models.ReachCauseUnroutable
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "refused"):
		cause = models.ReachCauseRefused
	case strings.Contains(lower, "timed out"), strings.Contains(lower, "timeout"):
		cause = models.ReachCauseTimeout
	}
	return reach.Result{State: models.ReachUnreachable, Cause: cause,
		Detail: fmt.Sprintf("%s: %d of %d nodes failed: %s", checkHostName, failedNodes, total, msg)}
}

// mostCommon is the error text most nodes reported (ties by text, so the
// result does not depend on map order).
func mostCommon(errs map[string]int) string {
	keys := make([]string, 0, len(errs))
	for k := range errs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if errs[keys[i]] != errs[keys[j]] {
			return errs[keys[i]] > errs[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// truncate keeps s to n runes of printable text.
func truncate(s string, n int) string {
	r := []rune(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s))
	if len(r) > n {
		r = r[:n]
	}
	return strings.TrimSpace(string(r))
}
