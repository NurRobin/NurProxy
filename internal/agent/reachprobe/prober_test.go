package reachprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

const (
	runID       = "00112233445566778899aabbccddeeff"
	probeNonce  = "0123456789abcdef0123456789abcdef"
	probeAnswer = "fedcba9876543210fedcba9876543210"
)

// recordingDialer refuses every dial and remembers the addresses.
type recordingDialer struct {
	mu    sync.Mutex
	dials []string
}

func (d *recordingDialer) dial(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dials = append(d.dials, address)
	return nil, errors.New("dial refused by test")
}

func (d *recordingDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.dials)
}

func newTestProber(dry bool) (*Prober, *recordingDialer) {
	p := NewProber(context.Background(), nil, dry)
	d := &recordingDialer{}
	p.dial = d.dial
	p.retryWait = 10 * time.Millisecond
	p.timeout = 2 * time.Second
	return p, d
}

func run(target, family string, ports ...models.ReachRunPort) models.ReachProbeRun {
	if len(ports) == 0 {
		ports = []models.ReachRunPort{{Port: 80}}
	}
	return models.ReachProbeRun{Run: runID, Target: target, Family: family, Ports: ports,
		Nonce: probeNonce, AnswerSHA256: reach.AnswerDigest(probeAnswer)}
}

// TestProberRefusesTargets: the prober only dials a public address of the
// run's family on 80/443; everything else is answered without a dial.
func TestProberRefusesTargets(t *testing.T) {
	cases := []struct {
		name  string
		dry   bool
		run   models.ReachProbeRun
		cause string
	}{
		{"private v4", false, run("10.0.0.5", "v4"), models.ReachCauseNotPublic},
		{"loopback outside dry-run", false, run("127.0.0.1", "v4"), models.ReachCauseNotPublic},
		{"link-local v6", false, run("fe80::1", "v6"), models.ReachCauseNotPublic},
		{"unique local v6", false, run("fd00::1", "v6"), models.ReachCauseNotPublic},
		{"cgnat", false, run("100.64.1.2", "v4"), models.ReachCauseCGNAT},
		{"family mismatch", false, run("2001:db8::1", "v4"), models.ReachCauseNotDialed},
		{"v4-mapped as v6", false, run("::ffff:203.0.113.9", "v6"), models.ReachCauseNotDialed},
		{"not an address", false, run("example.com", "v4"), models.ReachCauseNotDialed},
		{"other port on a public target", false, run("203.0.113.9", "v4", models.ReachRunPort{Port: 80, DialPort: 8080}), models.ReachCauseNotDialed},
		{"dry-run never dials outside loopback", true, run("203.0.113.9", "v4"), models.ReachCauseNotDialed},
		{"simulation outside dry-run", false, func() models.ReachProbeRun {
			r := run("203.0.113.9", "v4")
			r.Simulated = models.ReachSimUp
			return r
		}(), models.ReachCauseNotDialed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, d := newTestProber(tc.dry)
			res := p.Check(context.Background(), tc.run)
			if len(res) != len(tc.run.Ports) || res[0].Cause != tc.cause || res[0].State == models.ReachReachable {
				t.Fatalf("got %+v, want cause %s", res, tc.cause)
			}
			if d.count() != 0 {
				t.Fatalf("dialed %v", d.dials)
			}
		})
	}
}

// TestProberDialsPublicTarget: a public address is dialed on the named port
// and nowhere else (twice: one retry when the probe route was not reached).
func TestProberDialsPublicTarget(t *testing.T) {
	p, d := newTestProber(false)
	res := p.Check(context.Background(), run("2001:db8::7", "v6", models.ReachRunPort{Port: 443}))
	if res[0].State != models.ReachUnreachable {
		t.Fatalf("got %+v", res)
	}
	if got := strings.Join(d.dials, ","); got != "[2001:db8::7]:443,[2001:db8::7]:443" {
		t.Fatalf("dialed %s", got)
	}
}

// TestProberSimulated: a dry-run prober takes the run's simulated outcome.
func TestProberSimulated(t *testing.T) {
	p, d := newTestProber(true)
	r := run("192.0.2.44", "v4", models.ReachRunPort{Port: 80}, models.ReachRunPort{Port: 443})
	r.Simulated = models.ReachSimRefused
	res := p.Check(context.Background(), r)
	if len(res) != 2 || res[0].Cause != models.ReachCauseRefused || res[1].Cause != models.ReachCauseRefused || d.count() != 0 {
		t.Fatalf("got %+v, %d dials", res, d.count())
	}
}

// TestProberLoopbackDryRun: in dry-run a loopback target is really dialed on
// the run's dial port; the answer is recognised by its digest and handed back
// for the orchestrator to verify.
func TestProberLoopbackDryRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == models.ReachProbePath+probeNonce {
			fmt.Fprint(w, probeAnswer)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))

	reports := make(chan models.ReachProbeReport, 1)
	p := NewProber(context.Background(), func(_ context.Context, rep models.ReachProbeReport) error {
		reports <- rep
		return nil
	}, true)
	p.Handle(run(ap.Addr().String(), "v4", models.ReachRunPort{Port: 80, DialPort: int(ap.Port())}))
	select {
	case rep := <-reports:
		if rep.Run != runID || len(rep.Results) != 1 {
			t.Fatalf("report %+v", rep)
		}
		r := rep.Results[0]
		if r.State != models.ReachReachable || r.Cause != models.ReachCauseOK || r.Body != probeAnswer {
			t.Fatalf("result %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no report")
	}
}

// TestProberLimits: malformed runs are dropped, and only a few run at once
// and per minute.
func TestProberLimits(t *testing.T) {
	p := NewProber(context.Background(), nil, false)
	block := make(chan struct{})
	p.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return nil, errors.New("blocked")
	}
	defer close(block)

	bad := run("203.0.113.9", "v4")
	bad.Host = "a/b"
	p.Handle(bad)
	if p.ActiveRuns() != 0 {
		t.Fatal("a malformed run was started")
	}
	for i := 0; i < proberMaxActive+2; i++ {
		r := run("203.0.113.9", "v4")
		r.Run = fmt.Sprintf("%032x", i)
		p.Handle(r)
	}
	if got := p.ActiveRuns(); got != proberMaxActive {
		t.Fatalf("%d runs active, want %d", got, proberMaxActive)
	}

	q := NewProber(context.Background(), nil, false)
	now := time.Now()
	q.now = func() time.Time { return now }
	admitted := 0
	for i := 0; i < proberMaxPerMinute+3; i++ {
		id := fmt.Sprintf("%032x", i)
		if q.admit(id) {
			admitted++
			q.mu.Lock()
			delete(q.active, id)
			q.mu.Unlock()
		}
	}
	if admitted != proberMaxPerMinute {
		t.Fatalf("admitted %d runs in a minute, want %d", admitted, proberMaxPerMinute)
	}
	now = now.Add(time.Minute)
	if !q.admit("ffffffffffffffffffffffffffffffff") {
		t.Fatal("not admitted after a minute")
	}
}
