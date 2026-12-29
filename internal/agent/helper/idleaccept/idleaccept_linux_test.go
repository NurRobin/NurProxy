//go:build linux

package idleaccept

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// listen opens a SOCK_SEQPACKET listener like the one systemd hands the
// helper. The returned file keeps a second reference to the socket, the way
// systemd keeps its own copy while the service is down.
func listen(t *testing.T) (string, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper.sock")
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	t.Cleanup(func() { _ = file.Close() })
	return path, file
}

// activate gives a fresh process-like listener on the held socket, as a
// socket-activated start would receive it.
func activate(t *testing.T, held *os.File) net.Listener {
	t.Helper()
	listener, err := net.FileListener(held)
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

// echo answers one packet with the same bytes.
func echo(conn net.Conn, done func()) {
	go func() {
		defer done()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		_, _ = conn.Write(buf[:n])
	}()
}

func roundTrip(path, message string, timeout time.Duration) error {
	conn, err := net.DialTimeout("unixpacket", path, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(message)); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != message {
		return errors.New("reply does not match request")
	}
	return nil
}

func serveAsync(ctx context.Context, listener net.Listener, idle time.Duration, tracker *Tracker, handle func(net.Conn, func())) <-chan error {
	result := make(chan error, 1)
	go func() {
		result <- Serve(ctx, listener, idle, tracker, handle)
		_ = listener.Close()
	}()
	return result
}

func TestServeIdleExit(t *testing.T) {
	const idle = 150 * time.Millisecond
	tests := []struct {
		name string
		// run drives the listener at path and returns how long Serve must at
		// least stay up.
		run      func(t *testing.T, path string, tracker *Tracker, release chan struct{}) time.Duration
		handle   func(release chan struct{}) func(net.Conn, func())
		idle     time.Duration
		wantIdle bool
	}{
		{
			name:     "no traffic exits after the idle period",
			idle:     idle,
			wantIdle: true,
			run:      func(*testing.T, string, *Tracker, chan struct{}) time.Duration { return idle },
		},
		{
			name:     "each request restarts the idle period",
			idle:     idle,
			wantIdle: true,
			run: func(t *testing.T, path string, _ *Tracker, _ chan struct{}) time.Duration {
				for range 4 {
					time.Sleep(idle / 2)
					if err := roundTrip(path, "ping", time.Second); err != nil {
						t.Fatal(err)
					}
				}
				return idle
			},
		},
		{
			name:     "a request in progress keeps it running",
			idle:     idle,
			wantIdle: true,
			handle: func(release chan struct{}) func(net.Conn, func()) {
				return func(conn net.Conn, done func()) {
					go func() {
						defer done()
						defer conn.Close()
						<-release
					}()
				}
			},
			run: func(t *testing.T, path string, _ *Tracker, release chan struct{}) time.Duration {
				conn, err := net.Dial("unixpacket", path)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				time.Sleep(4 * idle)
				close(release)
				return idle
			},
		},
		{
			name:     "held startup work keeps it running",
			idle:     idle,
			wantIdle: true,
			run: func(_ *testing.T, _ string, tracker *Tracker, _ chan struct{}) time.Duration {
				release := tracker.Begin()
				time.Sleep(4 * idle)
				release()
				release() // a second call must not count twice
				return idle
			},
		},
		{
			name: "zero never exits",
			idle: 0,
			run: func(t *testing.T, path string, _ *Tracker, _ chan struct{}) time.Duration {
				time.Sleep(4 * idle)
				if err := roundTrip(path, "still here", time.Second); err != nil {
					t.Fatal(err)
				}
				return 0
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path, held := listen(t)
			tracker := NewTracker()
			release := make(chan struct{})
			handle := echo
			if tc.handle != nil {
				handle = tc.handle(release)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started := time.Now()
			result := serveAsync(ctx, activate(t, held), tc.idle, tracker, handle)
			minimum := tc.run(t, path, tracker, release)
			lastActivity := time.Now()
			if !tc.wantIdle {
				select {
				case err := <-result:
					t.Fatalf("Serve returned %v, want it to keep running", err)
				case <-time.After(3 * idle):
				}
				cancel()
				if err := <-result; !errors.Is(err, context.Canceled) {
					t.Fatalf("Serve after cancel = %v", err)
				}
				return
			}
			select {
			case err := <-result:
				if !errors.Is(err, ErrIdleExit) {
					t.Fatalf("Serve = %v, want ErrIdleExit", err)
				}
				if since := time.Since(lastActivity); since < minimum-idle/2 {
					t.Fatalf("exited %v after the last activity, idle is %v", since, minimum)
				}
				if time.Since(started) < idle {
					t.Fatalf("exited after %v, before one idle period", time.Since(started))
				}
			case <-time.After(10 * idle):
				t.Fatal("Serve did not exit for idleness")
			}
		})
	}
}

// A connection that arrives after the loop decided to stop must not be lost:
// it stays queued in the socket and the next start answers it.
func TestServeConnectionAfterIdleExitIsServedByNextStart(t *testing.T) {
	const idle = 100 * time.Millisecond
	path, held := listen(t)
	ctx := context.Background()
	if err := <-serveAsync(ctx, activate(t, held), idle, NewTracker(), echo); !errors.Is(err, ErrIdleExit) {
		t.Fatalf("first start = %v, want ErrIdleExit", err)
	}
	reply := make(chan error, 1)
	go func() { reply <- roundTrip(path, "late", 5*time.Second) }()
	time.Sleep(50 * time.Millisecond) // the request is now queued with nobody accepting
	select {
	case err := <-reply:
		t.Fatalf("request finished with no server running: %v", err)
	default:
	}
	second := serveAsync(ctx, activate(t, held), idle, NewTracker(), echo)
	if err := <-reply; err != nil {
		t.Fatalf("queued request after restart: %v", err)
	}
	if err := <-second; !errors.Is(err, ErrIdleExit) {
		t.Fatalf("second start = %v, want ErrIdleExit", err)
	}
}

// Requests timed around the idle boundary, with a supervisor that starts the
// loop again whenever it exits (what systemd does on a queued connection).
// None may be lost.
func TestServeNoRequestLostAroundIdleBoundary(t *testing.T) {
	const idle = 60 * time.Millisecond
	path, held := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var starts atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			starts.Add(1)
			err := <-serveAsync(ctx, activate(t, held), idle, NewTracker(), echo)
			if !errors.Is(err, ErrIdleExit) {
				return
			}
			// systemd only restarts on a readable socket; a short gap stands
			// in for the process exit and the next activation.
			time.Sleep(5 * time.Millisecond)
		}
	}()
	offsets := []time.Duration{-20 * time.Millisecond, -5 * time.Millisecond, 0, 2 * time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond}
	requests := 60
	for i := range requests {
		time.Sleep(idle + offsets[i%len(offsets)])
		if err := roundTrip(path, "boundary", 5*time.Second); err != nil {
			t.Fatalf("request %d lost: %v", i, err)
		}
	}
	cancel()
	wg.Wait()
	if starts.Load() < 2 {
		t.Fatalf("loop started %d times; the boundary was never crossed", starts.Load())
	}
}

type noDeadlineListener struct{ net.Listener }

func TestServeWithoutDeadlineSupportNeverIdles(t *testing.T) {
	path, held := listen(t)
	ctx, cancel := context.WithCancel(context.Background())
	result := serveAsync(ctx, noDeadlineListener{activate(t, held)}, 50*time.Millisecond, NewTracker(), echo)
	time.Sleep(200 * time.Millisecond)
	if err := roundTrip(path, "ping", time.Second); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve = %v, want context.Canceled", err)
	}
}

func TestTrackerNext(t *testing.T) {
	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	now := base
	tracker := newTracker(func() time.Time { return now })
	var release func()
	tests := []struct {
		name     string
		step     func()
		wantAt   time.Time
		wantBusy bool
	}{
		{name: "fresh", step: func() {}, wantAt: base.Add(time.Minute)},
		{name: "work started", step: func() { now = base.Add(10 * time.Second); release = tracker.Begin() }, wantAt: base.Add(70 * time.Second), wantBusy: true},
		{name: "work ended later", step: func() { now = base.Add(50 * time.Second); release() }, wantAt: base.Add(110 * time.Second)},
	}
	for _, tc := range tests {
		tc.step()
		at, busy := tracker.next(time.Minute)
		if !at.Equal(tc.wantAt) || busy != tc.wantBusy {
			t.Fatalf("%s: next = %v, %v; want %v, %v", tc.name, at, busy, tc.wantAt, tc.wantBusy)
		}
	}
}
