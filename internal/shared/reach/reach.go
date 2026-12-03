// Package reach checks from outside whether an edge answers on 80 and 443,
// per address family, and names the likely cause when it does not. The
// orchestrator and a peer agent with the reach_prober feature use the same
// code, so both judge alike. The verdict is never blocking: domains stay
// active whatever it says.
//
// The checks only ever go to the address the agent reported for itself, only
// to port 80 or 443 (a loopback address in dry-run may use the agent's
// configured ports), never follow a redirect and read at most
// models.ReachProbeMaxBody bytes of an answer.
package reach

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Dialer opens a TCP connection; net.Dialer.DialContext in production.
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// DefaultTimeout bounds one check (connect, TLS and the answer together).
const DefaultTimeout = 5 * time.Second

// cgnat is the shared address space of carrier-grade NAT (RFC 6598).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Check is one family and port of one agent.
type Check struct {
	Addr netip.Addr
	// Port is 80 or 443. DialPort, when set, is the port actually dialed
	// (dry-run loopback only).
	Port     int
	DialPort int
	// Nonce and Answer are set when the agent serves the probe route: a GET
	// of models.ReachProbePath+Nonce must return Answer. A peer prober gets
	// AnswerSHA256 (hex) instead of Answer: it can tell the answer when it
	// sees it, but cannot make one up, so the orchestrator can check its
	// claim against Result.Body.
	Nonce        string
	Answer       string
	AnswerSHA256 string
	// SNI is the host name sent in the TLS handshake on 443 (an active domain
	// of the agent); empty sends none.
	SNI string
	// Fingerprints are the hex SHA-256 digests of the leaf certificates
	// NurProxy issued for SNI. A matching leaf proves the agent answered
	// when there is no probe route (existing mode).
	Fingerprints []string
	Timeout      time.Duration
}

// Result is the verdict on one check.
type Result struct {
	State  models.ReachState
	Cause  string
	Detail string
	// Body is the probe answer that was read when it matched Answer or
	// AnswerSHA256; empty otherwise.
	Body string
}

func verdict(state models.ReachState, cause, detail string) Result {
	return Result{State: state, Cause: cause, Detail: detail}
}

// Eligible reports whether addr may be probed. A CGNAT address is not probed
// and is unreachable from outside by definition; any other address that is
// not public (private, loopback, link-local, multicast, unspecified) is not
// probed either, except loopback when allowLoopback (dry-run).
func Eligible(addr netip.Addr, allowLoopback bool) (bool, Result) {
	addr = addr.Unmap()
	switch {
	case !addr.IsValid():
		return false, verdict(models.ReachUnknown, models.ReachCauseNotPublic, "no address")
	case addr.IsLoopback() && allowLoopback:
		return true, Result{}
	case addr.Is4() && cgnat.Contains(addr):
		return false, verdict(models.ReachUnreachable, models.ReachCauseCGNAT,
			addr.String()+" is carrier-grade NAT address space (100.64.0.0/10)")
	case !addr.IsGlobalUnicast() || addr.IsPrivate():
		return false, verdict(models.ReachUnknown, models.ReachCauseNotPublic, addr.String()+" is not a public address")
	}
	return true, Result{}
}

// Run performs one check. The caller has checked the address with Eligible.
func Run(ctx context.Context, c Check, dial Dialer) Result {
	if c.Port != 80 && c.Port != 443 {
		return verdict(models.ReachUnknown, models.ReachCauseNotDialed, fmt.Sprintf("port %d is not probed", c.Port))
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	port := c.DialPort
	switch {
	case port == 0:
		port = c.Port
	case port != c.Port && (!c.Addr.Unmap().IsLoopback() || port < 1 || port > 65535):
		// Another port only for a loopback address (dry-run sandbox).
		return verdict(models.ReachUnknown, models.ReachCauseNotDialed, fmt.Sprintf("port %d is not probed", port))
	}
	target := netip.AddrPortFrom(c.Addr.Unmap(), uint16(port)).String()
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return dialFailure(err)
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)

	conn := raw
	certMatch := false
	if c.Port == 443 {
		tc := tls.Client(raw, &tls.Config{
			ServerName: c.SNI,
			// Identity is proven by the probe answer or the fingerprint
			// below, not by the chain: the agent may serve a self-signed
			// or not yet trusted certificate.
			InsecureSkipVerify: true, //nolint:gosec // see above
			MinVersion:         tls.VersionTLS12,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return verdict(models.ReachUnknown, models.ReachCauseIdentityUnknown,
				"port open, TLS handshake failed: "+shortErr(err))
		}
		if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			sum := sha256.Sum256(certs[0].Raw)
			certMatch = slices.Contains(c.Fingerprints, hex.EncodeToString(sum[:]))
		}
		conn = tc
	}

	if c.Nonce == "" {
		switch {
		case certMatch:
			return verdict(models.ReachReachable, models.ReachCauseOK, "certificate issued by NurProxy for "+c.SNI)
		case c.Port == 443 && len(c.Fingerprints) > 0:
			return verdict(models.ReachUnreachable, models.ReachCauseForeign,
				"the certificate on this port is not the one NurProxy issued for "+c.SNI)
		}
		return verdict(models.ReachUnknown, models.ReachCauseIdentityUnknown, "port open, identity unknown")
	}

	status, body, err := get(conn, c)
	switch {
	case err == nil && c.answered(body):
		return Result{State: models.ReachReachable, Cause: models.ReachCauseOK, Detail: "probe answered", Body: body}
	case certMatch:
		return verdict(models.ReachReachable, models.ReachCauseOK, "certificate issued by NurProxy for "+c.SNI)
	case err != nil:
		return verdict(models.ReachUnknown, models.ReachCauseIdentityUnknown, "port open, no HTTP answer: "+shortErr(err))
	}
	return verdict(models.ReachUnreachable, models.ReachCauseForeign, fmt.Sprintf("HTTP %d without the probe answer", status))
}

// answered reports whether body is the expected probe answer.
func (c Check) answered(body string) bool {
	if c.Answer != "" {
		return body == c.Answer
	}
	if c.AnswerSHA256 == "" || body == "" {
		return false
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:]) == c.AnswerSHA256
}

// RunWithRetry is Run with one more attempt after wait when the first did
// not reach the probe route: a route apply on the agent clears that route
// for a moment.
func RunWithRetry(ctx context.Context, c Check, dial Dialer, wait time.Duration) Result {
	res := Run(ctx, c, dial)
	if res.State == models.ReachReachable || c.Nonce == "" {
		return res
	}
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return res
	}
	return Run(ctx, c, dial)
}

// AnswerDigest is the hex SHA-256 of a probe answer (Check.AnswerSHA256).
func AnswerDigest(answer string) string {
	sum := sha256.Sum256([]byte(answer))
	return hex.EncodeToString(sum[:])
}

// get sends one GET for the probe path and reads the status and at most
// models.ReachProbeMaxBody bytes of the body. Redirects are not followed:
// this is a single request on an open connection.
func get(conn net.Conn, c Check) (int, string, error) {
	host := c.SNI
	if host == "" {
		host = c.Addr.Unmap().String()
		if c.Addr.Unmap().Is6() {
			host = "[" + host + "]"
		}
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+host+models.ReachProbePath+c.Nonce, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "NurProxy-reach-probe")
	req.Close = true
	if err := req.Write(conn); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 16<<10)), req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, models.ReachProbeMaxBody))
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
}

func dialFailure(err error) Result {
	detail := shortErr(err)
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return verdict(models.ReachUnreachable, models.ReachCauseRefused, detail)
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return verdict(models.ReachUnreachable, models.ReachCauseUnroutable, detail)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), isTimeout(err):
		return verdict(models.ReachUnreachable, models.ReachCauseTimeout, "no answer within the time limit")
	}
	return verdict(models.ReachUnreachable, models.ReachCauseUnroutable, detail)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// shortErr keeps an error text to one short line.
func shortErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Simulate turns a dry-run agent's simulated outcome into a result.
func Simulate(outcome string) Result {
	const note = " (simulated)"
	switch outcome {
	case models.ReachSimUp:
		return verdict(models.ReachReachable, models.ReachCauseOK, "probe answered"+note)
	case models.ReachSimRefused:
		return verdict(models.ReachUnreachable, models.ReachCauseRefused, "connection refused"+note)
	case models.ReachSimForeign:
		return verdict(models.ReachUnreachable, models.ReachCauseForeign, "HTTP 200 without the probe answer"+note)
	case models.ReachSimDown, models.ReachSimTimeout:
		return verdict(models.ReachUnreachable, models.ReachCauseTimeout, "no answer within the time limit"+note)
	}
	return verdict(models.ReachUnknown, models.ReachCauseNotDialed, "dry-run: address not dialed")
}

// Row is one finished check before it is stored.
type Row struct {
	Family string
	Port   int
	// Hairpin is set when the check ran from inside the agent's own network
	// (the orchestrator next to the agent). A peer prober is never chosen
	// from the agent's network, so its rows never are.
	Hairpin bool
	// Vantage is where the check ran from (models.ReachVantageOrchestrator
	// or the peer agent's ID).
	Vantage string
	Result
}

// Finalize applies what one check cannot know alone:
//   - hairpin: a row checked from inside the agent's own network. A failure
//     then says little (unknown); a success is only "probably reachable".
//   - DS-Lite: IPv4 fails to connect while IPv6 answers, the pattern of
//     DS-Lite or CGNAT without a usable IPv4 port forwarding. Only rows
//     checked from outside count for it.
func Finalize(rows []Row) []Row {
	out := slices.Clone(rows)
	for i := range out {
		if !out[i].Hairpin {
			continue
		}
		switch out[i].State {
		case models.ReachReachable:
			out[i].Cause = models.ReachCauseHairpin
		case models.ReachUnreachable:
			if out[i].Cause == models.ReachCauseCGNAT {
				continue
			}
			out[i].State = models.ReachUnknown
			out[i].Detail = out[i].Cause + ": " + out[i].Detail
			out[i].Cause = models.ReachCauseHairpinInconclusive
		}
	}
	v6Up := slices.ContainsFunc(out, func(r Row) bool {
		return r.Family == "v6" && !r.Hairpin && r.State == models.ReachReachable
	})
	if !v6Up {
		return out
	}
	for i := range out {
		r := &out[i]
		if r.Family != "v4" || r.Hairpin || r.State != models.ReachUnreachable {
			continue
		}
		switch r.Cause {
		case models.ReachCauseRefused, models.ReachCauseTimeout, models.ReachCauseUnroutable:
			r.Detail = r.Cause + ": " + r.Detail
			r.Cause = models.ReachCauseDSLite
		}
	}
	return out
}
