package backendprobe

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// fakeBackends answers dials from a set of ports that are "down".
type fakeBackends struct {
	mu   sync.Mutex
	down map[int]bool
}

func (f *fakeBackends) dial(_ context.Context, _ string, port int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down[port] {
		return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	return nil
}

func (f *fakeBackends) set(port int, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down[port] = down
}

func TestProber_snapshotBeforeAndAfterTargets(t *testing.T) {
	p := New((&fakeBackends{down: map[int]bool{}}).dial)
	if got := p.Snapshot(); got != nil {
		t.Fatalf("snapshot before any target list = %v, want nil (not asked yet)", got)
	}
	p.SetTargets(nil)
	if got := p.Snapshot(); got == nil || len(got) != 0 {
		t.Fatalf("snapshot with an empty target list = %v, want empty, non-nil", got)
	}
}

func TestProber_tracksSinceAcrossFlips(t *testing.T) {
	backends := &fakeBackends{down: map[int]bool{8080: true}}
	p := New(backends.dial)
	clock := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return clock }
	changes := 0
	p.OnChange(func() { changes++ })
	p.SetTargets([]models.ProbeTarget{{Address: "10.0.0.5", Port: 8080}, {Address: "10.0.0.5", Port: 3000}})

	steps := []struct {
		name        string
		advance     time.Duration
		down8080    bool
		wantOK      bool
		wantSince   time.Duration // offset from the start
		wantChanges int
	}{
		{name: "first round", down8080: true, wantOK: false, wantSince: 0, wantChanges: 1},
		{name: "still down keeps since", advance: 30 * time.Second, down8080: true, wantOK: false, wantSince: 0, wantChanges: 1},
		{name: "recovers", advance: 30 * time.Second, down8080: false, wantOK: true, wantSince: time.Minute, wantChanges: 2},
		{name: "stays up", advance: 30 * time.Second, down8080: false, wantOK: true, wantSince: time.Minute, wantChanges: 2},
		{name: "fails again", advance: 30 * time.Second, down8080: true, wantOK: false, wantSince: 2 * time.Minute, wantChanges: 3},
	}
	start := clock
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			clock = clock.Add(st.advance)
			backends.set(8080, st.down8080)
			p.Check(context.Background())
			snap := p.Snapshot()
			if len(snap) != 2 || snap[0].Port != 3000 || snap[1].Port != 8080 {
				t.Fatalf("snapshot = %+v, want ports 3000 and 8080 in order", snap)
			}
			if !snap[0].OK {
				t.Errorf(":3000 reported down")
			}
			got := snap[1]
			if got.OK != st.wantOK || !got.Since.Equal(start.Add(st.wantSince)) || !got.CheckedAt.Equal(clock) {
				t.Errorf(":8080 = ok %v since %v checked %v, want ok %v since +%v", got.OK, got.Since.Sub(start), got.CheckedAt, st.wantOK, st.wantSince)
			}
			if (got.Error == "") != st.wantOK {
				t.Errorf(":8080 error = %q with ok=%v", got.Error, got.OK)
			}
			if changes != st.wantChanges {
				t.Errorf("onChange ran %d times, want %d", changes, st.wantChanges)
			}
		})
	}
}

func TestProber_setTargetsCleansAndForgets(t *testing.T) {
	p := New((&fakeBackends{down: map[int]bool{}}).dial)
	p.SetTargets([]models.ProbeTarget{
		{Address: " 10.0.0.5 ", Port: 80}, {Address: "10.0.0.5", Port: 80}, // duplicate after trimming
		{Address: "", Port: 80}, {Address: "10.0.0.5", Port: 0}, {Address: "10.0.0.5", Port: 70000},
		{Address: "10.0.0.6", Port: 443},
	})
	p.Check(context.Background())
	if got := p.Snapshot(); len(got) != 2 {
		t.Fatalf("snapshot = %+v, want the two valid targets", got)
	}
	p.SetTargets([]models.ProbeTarget{{Address: "10.0.0.6", Port: 443}})
	if got := p.Snapshot(); len(got) != 1 || got[0].Address != "10.0.0.6" {
		t.Fatalf("snapshot after dropping a target = %+v", got)
	}
}

func TestProber_runChecksNewTargetsAtOnce(t *testing.T) {
	p := New((&fakeBackends{down: map[int]bool{}}).dial)
	changed := make(chan struct{}, 4)
	p.OnChange(func() { changed <- struct{}{} })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx, time.Hour) // the ticker never fires in this test
	p.SetTargets([]models.ProbeTarget{{Address: "10.0.0.5", Port: 80}})
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("a new target was not checked before the next tick")
	}
	if got := p.Snapshot(); len(got) != 1 || !got[0].OK {
		t.Fatalf("snapshot = %+v", got)
	}
}

func TestDryRunDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := ln.Addr().(*net.TCPAddr).Port
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	defer ln.Close()

	dial := DryRunDialer([]string{"10.0.0.9", "10.0.0.5:9000", " "})
	tests := []struct {
		name    string
		address string
		port    int
		wantOK  bool
	}{
		{name: "made-up sandbox address counts as reachable", address: "10.0.0.5", port: 3000, wantOK: true},
		{name: "address and port named as down", address: "10.0.0.5", port: 9000, wantOK: false},
		{name: "whole host named as down", address: "10.0.0.9", port: 80, wantOK: false},
		{name: "loopback with a listener is really dialed", address: "127.0.0.1", port: open, wantOK: true},
		{name: "loopback without a listener is really dialed", address: "127.0.0.1", port: closedPort, wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := dial(context.Background(), tc.address, tc.port)
			if (err == nil) != tc.wantOK {
				t.Errorf("dial = %v, want ok=%v", err, tc.wantOK)
			}
		})
	}
}

func TestReason(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "none", err: nil, want: ""},
		{name: "refused", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, want: "connection refused"},
		{name: "no route", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}, want: "no route to host"},
		{name: "timeout", err: context.DeadlineExceeded, want: "timed out"},
		{name: "dns", err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "db.lan", IsNotFound: true}}, want: "name does not resolve"},
		{name: "other", err: errors.New("boom"), want: "boom"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Reason(tc.err); got != tc.want {
				t.Errorf("Reason = %q, want %q", got, tc.want)
			}
		})
	}
}
