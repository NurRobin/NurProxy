package main

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestListenAddrs(t *testing.T) {
	for _, tc := range []struct {
		spec    string
		want    []string
		wantErr bool
	}{
		{spec: "", want: []string{":8080"}},
		{spec: "  ", want: []string{":8080"}},
		{spec: "127.0.0.1", want: []string{"127.0.0.1:8080"}},
		{spec: "127.0.0.1, 10.253.197.248", want: []string{"127.0.0.1:8080", "10.253.197.248:8080"}},
		{spec: "127.0.0.1:9000,10.0.0.1", want: []string{"127.0.0.1:9000", "10.0.0.1:8080"}},
		{spec: ":9000", want: []string{":9000"}},
		{spec: "::1", want: []string{"[::1]:8080"}},
		{spec: "[::1]", want: []string{"[::1]:8080"}},
		{spec: "[fd00::5]:9000", want: []string{"[fd00::5]:9000"}},
		{spec: "localhost,localhost:8080", want: []string{"localhost:8080"}},
		{spec: "ob1.netbird.selfhosted", want: []string{"ob1.netbird.selfhosted:8080"}},
		{spec: "127.0.0.1:http", wantErr: true},
		{spec: "127.0.0.1:0", wantErr: true},
		{spec: "127.0.0.1:70000", wantErr: true},
		{spec: ",", wantErr: true},
		{spec: "10.0.0.0/8", wantErr: true},
	} {
		got, err := listenAddrs(tc.spec, 8080)
		if tc.wantErr {
			if err == nil {
				t.Errorf("listenAddrs(%q) = %v, want an error", tc.spec, got)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("listenAddrs(%q) = %v, %v; want %v", tc.spec, got, err, tc.want)
		}
	}
}

type fakeListener struct {
	net.Listener
	addr   string
	closed *[]string
}

func (f fakeListener) Close() error { *f.closed = append(*f.closed, f.addr); return nil }

func TestBindAllRetriesMissingAddress(t *testing.T) {
	var closed []string
	attempts := map[string]int{}
	listen := func(addr string) (net.Listener, error) {
		attempts[addr]++
		if addr == "10.253.0.1:8080" && attempts[addr] < 3 {
			return nil, &net.OpError{Op: "listen", Err: syscall.EADDRNOTAVAIL}
		}
		return fakeListener{addr: addr, closed: &closed}, nil
	}
	got, err := bindAll(context.Background(), []string{"127.0.0.1:8080", "10.253.0.1:8080"}, time.Second, time.Millisecond, listen)
	if err != nil {
		t.Fatalf("bindAll: %v", err)
	}
	if len(got) != 2 || attempts["10.253.0.1:8080"] != 3 {
		t.Fatalf("listeners %d, attempts %v; want 2 listeners after 3 tries", len(got), attempts)
	}
}

func TestBindAllGivesUpWithoutFallback(t *testing.T) {
	var closed []string
	var tried []string
	listen := func(addr string) (net.Listener, error) {
		tried = append(tried, addr)
		if addr == "10.253.0.1:8080" {
			return nil, &net.OpError{Op: "listen", Err: syscall.EADDRNOTAVAIL}
		}
		return fakeListener{addr: addr, closed: &closed}, nil
	}
	_, err := bindAll(context.Background(), []string{"127.0.0.1:8080", "10.253.0.1:8080"}, 5*time.Millisecond, time.Millisecond, listen)
	if err == nil || !strings.Contains(err.Error(), "10.253.0.1:8080") || !strings.Contains(err.Error(), "NP_LISTEN_WAIT") {
		t.Fatalf("err = %v, want a clear error naming the address", err)
	}
	if !reflect.DeepEqual(closed, []string{"127.0.0.1:8080"}) {
		t.Fatalf("closed %v, want the already opened listener closed", closed)
	}
	for _, addr := range tried {
		if strings.HasPrefix(addr, ":") || strings.HasPrefix(addr, "0.0.0.0") {
			t.Fatalf("fell back to all addresses: %v", tried)
		}
	}
}

func TestBindAllFailsAtOnceOnPortInUse(t *testing.T) {
	calls := 0
	listen := func(addr string) (net.Listener, error) {
		calls++
		return nil, &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}
	}
	_, err := bindAll(context.Background(), []string{"127.0.0.1:8080"}, time.Minute, time.Millisecond, listen)
	if err == nil || !errors.Is(err, syscall.EADDRINUSE) || calls != 1 {
		t.Fatalf("err = %v after %d calls; want EADDRINUSE without retry", err, calls)
	}
}

func TestBindAllRealListener(t *testing.T) {
	lns, err := bindAll(context.Background(), []string{"127.0.0.1:0"}, 0, time.Millisecond, func(addr string) (net.Listener, error) {
		return net.Listen("tcp", addr)
	})
	if err != nil {
		t.Fatalf("bindAll: %v", err)
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
}

func TestListenWait(t *testing.T) {
	if d, err := listenWait(""); err != nil || d != defaultListenWait {
		t.Fatalf("default: %v %v", d, err)
	}
	if d, err := listenWait("30s"); err != nil || d != 30*time.Second {
		t.Fatalf("30s: %v %v", d, err)
	}
	for _, bad := range []string{"soon", "-1s"} {
		if _, err := listenWait(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
