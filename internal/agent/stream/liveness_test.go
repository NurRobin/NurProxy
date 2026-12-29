package stream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/health"
	caddybackend "github.com/NurRobin/NurProxy/internal/agent/proxy/caddy"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// halfOpenServer accepts TCP connections on a local listener and, depending
// on mode, answers the stream request with headers and then keepalives for
// keepFor, or with nothing at all. The connection stays open either way, as
// behind a middlebox that keeps answering TCP for a dead peer.
func halfOpenServer(t *testing.T, sendHeaders bool, keepalive, keepFor time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				if sendHeaders {
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n%s: s1\r\n\r\n", models.StreamIDHeader)
					end := time.After(keepFor)
					tick := time.NewTicker(keepalive)
					defer tick.Stop()
				keep:
					for {
						select {
						case <-tick.C:
							_, _ = fmt.Fprint(conn, ": keepalive\n\n")
						case <-end:
							break keep
						case <-done:
							return
						}
					}
				}
				<-done
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// A stream that goes silent (half-open) is closed after the idle timeout,
// whether it went silent before or after the headers; keepalives keep it open.
func TestConnectHalfOpenStream(t *testing.T) {
	const idle = 150 * time.Millisecond
	tests := []struct {
		name            string
		sendHeaders     bool
		keepFor         time.Duration
		wantEstablished bool
		minLife         time.Duration
	}{
		{name: "accepts, never answers", sendHeaders: false, wantEstablished: false},
		{name: "headers, then silence", sendHeaders: true, wantEstablished: true},
		{name: "keepalives, then silence", sendHeaders: true, keepFor: 4 * idle, wantEstablished: true, minLife: 4 * idle},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			url := halfOpenServer(t, tc.sendHeaders, idle/3, tc.keepFor)
			c := New(url, "agent-1", "tok", caddybackend.New(caddy.NewMockClient()), health.New())
			c.idleTimeout = idle

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			start := time.Now()
			established, err := c.connect(ctx)
			life := time.Since(start)
			if !errors.Is(err, errStreamIdle) {
				t.Fatalf("connect error = %v, want the idle timeout", err)
			}
			if established != tc.wantEstablished {
				t.Errorf("established = %t, want %t", established, tc.wantEstablished)
			}
			// The last keepalive comes up to one interval before keepFor ends.
			if low := tc.minLife + idle - idle/3; life < low || life > low+2*time.Second {
				t.Errorf("stream lived %s, want about %s", life, tc.minLife+idle)
			}
			if c.StreamReport().Connected {
				t.Error("stream still reported as connected after it ended")
			}
		})
	}
}

// While connected the report names the orchestrator's stream ID; DropStream
// for another ID does nothing, for this one ends the connection.
func TestDropStream(t *testing.T) {
	url := halfOpenServer(t, true, 20*time.Millisecond, time.Hour)
	c := New(url, "agent-1", "tok", caddybackend.New(caddy.NewMockClient()), health.New())
	connected := make(chan struct{}, 1)
	c.OnConnect(func() { connected <- struct{}{} })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := c.connect(ctx)
		result <- err
	}()
	select {
	case <-connected:
	case <-ctx.Done():
		t.Fatal("stream did not connect")
	}
	rep := c.StreamReport()
	if !rep.Connected || rep.ID != "s1" || rep.Since == nil {
		t.Fatalf("report = %+v, want connected stream s1 with a start time", rep)
	}
	c.DropStream("other")
	select {
	case err := <-result:
		t.Fatalf("DropStream for another ID ended the stream: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	c.DropStream("s1")
	select {
	case err := <-result:
		if !errors.Is(err, errStreamDropped) {
			t.Fatalf("connect error = %v, want errStreamDropped", err)
		}
	case <-ctx.Done():
		t.Fatal("DropStream did not end the stream")
	}
}

func TestReconnectDelay(t *testing.T) {
	ms := time.Millisecond
	tests := []struct {
		n    int
		rnd  float64
		want time.Duration
	}{
		{0, 0.5, 300 * ms},
		{1, 0.5, time.Second},
		{2, 0.5, 2 * time.Second},
		{3, 0.5, 4 * time.Second},
		{4, 0.5, 8 * time.Second},
		{5, 0.5, 16 * time.Second},
		{6, 0.5, 30 * time.Second},
		{50, 0.5, 30 * time.Second},
		{0, 0, 210 * ms},
		{0, 1, 390 * ms},
		{6, 0, 21 * time.Second},
		{6, 1, 39 * time.Second},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("n=%d rnd=%.1f", tc.n, tc.rnd), func(t *testing.T) {
			got := reconnectDelay(tc.n, tc.rnd)
			if diff := got - tc.want; diff < -time.Microsecond || diff > time.Microsecond {
				t.Errorf("reconnectDelay(%d, %v) = %s, want %s", tc.n, tc.rnd, got, tc.want)
			}
		})
	}
}

// Run's reconnect waits, read from a test clock: quick first retries, then
// doubling; a stream that was up starts the series over.
func TestRunReconnectSchedule(t *testing.T) {
	s := time.Second
	tests := []struct {
		name     string
		upFirst  int // how many of the first requests get a stream that ends at once
		attempts int
		want     []time.Duration
	}{
		{name: "orchestrator down", attempts: 8,
			want: []time.Duration{300 * time.Millisecond, s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s}},
		{name: "stream up, then orchestrator down", upFirst: 1, attempts: 4,
			want: []time.Duration{300 * time.Millisecond, s, 2 * s, 4 * s}},
		{name: "two short streams", upFirst: 2, attempts: 4,
			want: []time.Duration{300 * time.Millisecond, 300 * time.Millisecond, s, 2 * s}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var reqs atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if int(reqs.Add(1)) <= tc.upFirst {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()

			c := New(srv.URL, "agent-1", "tok", caddybackend.New(caddy.NewMockClient()), health.New())
			c.jitter = func() float64 { return 0.5 }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var waits []time.Duration
			c.sleepFn = func(_ context.Context, d time.Duration) bool {
				waits = append(waits, d)
				if len(waits) >= tc.attempts {
					cancel()
					return false
				}
				return true
			}
			c.Run(ctx)
			if fmt.Sprint(waits) != fmt.Sprint(tc.want) {
				t.Errorf("waits = %v, want %v", waits, tc.want)
			}
		})
	}
}
