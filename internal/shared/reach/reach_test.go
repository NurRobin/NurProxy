package reach

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestEligible(t *testing.T) {
	cases := []struct {
		addr     string
		loopback bool
		ok       bool
		state    models.ReachState
		cause    string
	}{
		{"203.0.113.10", false, true, "", ""},
		{"2001:db8::10", false, true, "", ""},
		{"100.64.1.2", false, false, models.ReachUnreachable, models.ReachCauseCGNAT},
		{"100.127.255.254", false, false, models.ReachUnreachable, models.ReachCauseCGNAT},
		{"10.0.0.5", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"192.168.1.1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"fd00::1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"fe80::1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"169.254.169.254", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"127.0.0.1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"127.0.0.1", true, true, "", ""},
		{"::1", true, true, "", ""},
		{"0.0.0.0", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"224.0.0.1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
		{"::ffff:10.0.0.1", false, false, models.ReachUnknown, models.ReachCauseNotPublic},
	}
	for _, tc := range cases {
		ok, res := Eligible(netip.MustParseAddr(tc.addr), tc.loopback)
		if ok != tc.ok || res.State != tc.state || res.Cause != tc.cause {
			t.Errorf("Eligible(%s, %t) = %t %+v, want %t %s/%s", tc.addr, tc.loopback, ok, res, tc.ok, tc.state, tc.cause)
		}
	}
}

func failingDialer(err error) Dialer {
	return func(context.Context, string, string) (net.Conn, error) { return nil, err }
}

func TestRunDialFailures(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		cause string
	}{
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, models.ReachCauseRefused},
		{"host unreachable", &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, models.ReachCauseUnroutable},
		{"timeout", context.DeadlineExceeded, models.ReachCauseTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Run(context.Background(), Check{Addr: netip.MustParseAddr("203.0.113.1"), Port: 80}, failingDialer(tc.err))
			if res.State != models.ReachUnreachable || res.Cause != tc.cause {
				t.Fatalf("got %+v, want unreachable/%s", res, tc.cause)
			}
		})
	}
}

// TestRunRefusedForReal dials a closed loopback port.
func TestRunRefusedForReal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	res := Run(context.Background(), Check{Addr: netip.MustParseAddr("127.0.0.1"), Port: 80, DialPort: port}, (&net.Dialer{}).DialContext)
	if res.Cause != models.ReachCauseRefused {
		t.Fatalf("got %+v, want refused", res)
	}
}

func TestRunRejectsOtherPorts(t *testing.T) {
	called := false
	dial := func(context.Context, string, string) (net.Conn, error) { called = true; return nil, fmt.Errorf("no") }
	for _, c := range []Check{
		{Addr: netip.MustParseAddr("203.0.113.1"), Port: 22},
		{Addr: netip.MustParseAddr("203.0.113.1"), Port: 80, DialPort: 22},
		{Addr: netip.MustParseAddr("127.0.0.1"), Port: 80, DialPort: 70000},
	} {
		res := Run(context.Background(), c, dial)
		if called || res.State != models.ReachUnknown {
			t.Fatalf("%+v was dialed or not refused: %+v", c, res)
		}
	}
}

// loopbackCheck points a check at an httptest server's port.
func loopbackCheck(t *testing.T, srv *httptest.Server, port int) Check {
	t.Helper()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(strings.TrimPrefix(srv.URL, "http://"), "https://"))
	return Check{Addr: ap.Addr(), Port: port, DialPort: int(ap.Port()), Timeout: 3 * time.Second}
}

const (
	nonce  = "0123456789abcdef0123456789abcdef"
	answer = "fedcba9876543210fedcba9876543210"
)

func probeHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == models.ReachProbePath+nonce {
			fmt.Fprint(w, body)
			return
		}
		http.NotFound(w, r)
	}
}

func TestRunHTTP(t *testing.T) {
	dial := (&net.Dialer{}).DialContext
	cases := []struct {
		name    string
		handler http.Handler
		nonce   string
		state   models.ReachState
		cause   string
	}{
		{"answered", probeHandler(answer), nonce, models.ReachReachable, models.ReachCauseOK},
		{"router page", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>login</html>") }), nonce, models.ReachUnreachable, models.ReachCauseForeign},
		{"echoes the nonce", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.TrimPrefix(r.URL.Path, models.ReachProbePath))
		}), nonce, models.ReachUnreachable, models.ReachCauseForeign},
		{"redirect is not followed", http.RedirectHandler("http://198.51.100.7/", http.StatusFound), nonce, models.ReachUnreachable, models.ReachCauseForeign},
		{"no probe route", probeHandler(answer), "", models.ReachUnknown, models.ReachCauseIdentityUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c := loopbackCheck(t, srv, 80)
			c.Nonce, c.Answer = tc.nonce, answer
			if tc.nonce == "" {
				c.Answer = ""
			}
			res := Run(context.Background(), c, dial)
			if res.State != tc.state || res.Cause != tc.cause {
				t.Fatalf("got %+v, want %s/%s", res, tc.state, tc.cause)
			}
		})
	}
}

func TestRunLongAnswerIsCut(t *testing.T) {
	srv := httptest.NewServer(probeHandler(answer + strings.Repeat("x", 4096)))
	defer srv.Close()
	c := loopbackCheck(t, srv, 80)
	c.Nonce, c.Answer = nonce, answer
	if res := Run(context.Background(), c, (&net.Dialer{}).DialContext); res.State == models.ReachReachable {
		t.Fatalf("an answer with trailing data passed: %+v", res)
	}
}

func TestRunTLS(t *testing.T) {
	srv := httptest.NewTLSServer(probeHandler(answer))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	fp := hex.EncodeToString(sum[:])
	dial := (&net.Dialer{}).DialContext
	cases := []struct {
		name         string
		nonce        string
		fingerprints []string
		state        models.ReachState
		cause        string
	}{
		{"probe answered", nonce, nil, models.ReachReachable, models.ReachCauseOK},
		{"existing mode, own certificate", "", []string{fp}, models.ReachReachable, models.ReachCauseOK},
		{"existing mode, other certificate", "", []string{strings.Repeat("0", 64)}, models.ReachUnreachable, models.ReachCauseForeign},
		{"existing mode, no domain", "", nil, models.ReachUnknown, models.ReachCauseIdentityUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := loopbackCheck(t, srv, 443)
			c.SNI = "app.example.test"
			c.Nonce, c.Fingerprints = tc.nonce, tc.fingerprints
			if tc.nonce != "" {
				c.Answer = answer
			}
			res := Run(context.Background(), c, dial)
			if res.State != tc.state || res.Cause != tc.cause {
				t.Fatalf("got %+v, want %s/%s", res, tc.state, tc.cause)
			}
		})
	}
}

// TestRunTLSHandshakeFails: something accepts on 443 but speaks no TLS.
func TestRunTLSHandshakeFails(t *testing.T) {
	srv := httptest.NewServer(probeHandler(answer))
	defer srv.Close()
	c := loopbackCheck(t, srv, 443)
	c.Nonce, c.Answer = nonce, answer
	res := Run(context.Background(), c, (&net.Dialer{}).DialContext)
	if res.State != models.ReachUnknown || res.Cause != models.ReachCauseIdentityUnknown {
		t.Fatalf("got %+v", res)
	}
}

// TestRunAnswerDigest: a peer prober knows only the answer's digest; it
// still recognizes the answer and hands the body back for the orchestrator
// to verify, and a wrong body does not pass.
func TestRunAnswerDigest(t *testing.T) {
	srv := httptest.NewServer(probeHandler(answer))
	defer srv.Close()
	c := loopbackCheck(t, srv, 80)
	c.Nonce, c.AnswerSHA256 = nonce, AnswerDigest(answer)
	res := Run(context.Background(), c, (&net.Dialer{}).DialContext)
	if res.State != models.ReachReachable || res.Body != answer {
		t.Fatalf("got %+v", res)
	}
	c.AnswerSHA256 = AnswerDigest("something else")
	res = Run(context.Background(), c, (&net.Dialer{}).DialContext)
	if res.Cause != models.ReachCauseForeign || res.Body != "" {
		t.Fatalf("wrong digest: got %+v", res)
	}
}

// TestRunWithRetry: the second attempt finds the route that the first
// missed (a route apply cleared it for a moment).
func TestRunWithRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	c := loopbackCheck(t, srv, 80)
	c.Nonce, c.Answer = nonce, answer
	res := RunWithRetry(context.Background(), c, (&net.Dialer{}).DialContext, 10*time.Millisecond)
	if res.State != models.ReachReachable || calls.Load() != 2 {
		t.Fatalf("got %+v after %d calls", res, calls.Load())
	}
}

func row(family string, port int, state models.ReachState, cause string) Row {
	return Row{Family: family, Port: port, Result: Result{State: state, Cause: cause}}
}

func hairpinRow(family string, port int, state models.ReachState, cause string) Row {
	r := row(family, port, state, cause)
	r.Hairpin = true
	return r
}

func TestFinalize(t *testing.T) {
	cases := []struct {
		name    string
		in      []Row
		hairpin bool
		want    []string
	}{
		{"peer v4 refused, orchestrator v6 hairpin success: no DS-Lite from a hairpin row",
			[]Row{row("v4", 80, models.ReachUnreachable, models.ReachCauseRefused), hairpinRow("v6", 80, models.ReachReachable, models.ReachCauseOK)},
			false, []string{"unreachable/refused", "reachable/hairpin"}},
		{"peer v6 open, orchestrator v4 hairpin refused: v4 stays inconclusive",
			[]Row{hairpinRow("v4", 80, models.ReachUnreachable, models.ReachCauseRefused), row("v6", 80, models.ReachReachable, models.ReachCauseOK)},
			false, []string{"unknown/hairpin_inconclusive", "reachable/ok"}},
		{"v4 refused, v6 open: DS-Lite",
			[]Row{row("v4", 80, models.ReachUnreachable, models.ReachCauseRefused), row("v4", 443, models.ReachUnreachable, models.ReachCauseTimeout), row("v6", 80, models.ReachReachable, models.ReachCauseOK)},
			false, []string{"unreachable/ds_lite", "unreachable/ds_lite", "reachable/ok"}},
		{"v4 refused, no v6: no port forwarding",
			[]Row{row("v4", 80, models.ReachUnreachable, models.ReachCauseRefused)},
			false, []string{"unreachable/refused"}},
		{"foreign answer on v4 stays foreign",
			[]Row{row("v4", 80, models.ReachUnreachable, models.ReachCauseForeign), row("v6", 80, models.ReachReachable, models.ReachCauseOK)},
			false, []string{"unreachable/foreign_answer", "reachable/ok"}},
		{"hairpin: success is probable, failure unknown",
			[]Row{row("v4", 80, models.ReachReachable, models.ReachCauseOK), row("v4", 443, models.ReachUnreachable, models.ReachCauseRefused), row("v4", 80, models.ReachUnreachable, models.ReachCauseCGNAT)},
			true, []string{"reachable/hairpin", "unknown/hairpin_inconclusive", "unreachable/cgnat"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := slices.Clone(tc.in)
			if tc.hairpin {
				for i := range in {
					in[i].Hairpin = true
				}
			}
			out := Finalize(in)
			for i, r := range out {
				if got := string(r.State) + "/" + r.Cause; got != tc.want[i] {
					t.Errorf("row %d = %s, want %s", i, got, tc.want[i])
				}
			}
			if strings.Contains(in[0].Cause, "ds_lite") || strings.Contains(in[0].Cause, "hairpin") {
				t.Error("Finalize changed its input")
			}
		})
	}
}

func TestSimulate(t *testing.T) {
	for outcome, want := range map[string]string{
		"up": "reachable/ok", "down": "unreachable/timeout", "timeout": "unreachable/timeout",
		"refused": "unreachable/refused", "foreign": "unreachable/foreign_answer", "": "unknown/not_dialed",
	} {
		r := Simulate(outcome)
		if got := string(r.State) + "/" + r.Cause; got != want {
			t.Errorf("Simulate(%q) = %s, want %s", outcome, got, want)
		}
	}
}
