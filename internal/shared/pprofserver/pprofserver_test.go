package pprofserver

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestValidateAddr(t *testing.T) {
	tests := []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:6060", true},
		{"127.0.0.1:0", true},
		{"127.10.20.30:6060", true},
		{"[::1]:6060", true},
		{"localhost:6060", true},
		{"LOCALHOST:6060", true},
		{":6060", false},
		{"0.0.0.0:6060", false},
		{"[::]:6060", false},
		{"192.168.1.10:6060", false},
		{"10.0.0.1:6060", false},
		{"[fe80::1%lo]:6060", false},
		{"[::1%lo]:6060", false},
		{"example.com:6060", false},
		{"localhost.example.com:6060", false},
		{"127.0.0.1", false},
		{"127.0.0.1:http", false},
		{"127.0.0.1:-1", false},
		{"127.0.0.1:65536", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			err := ValidateAddr(tt.addr)
			if tt.ok && err != nil {
				t.Fatalf("ValidateAddr(%q) = %v, want nil", tt.addr, err)
			}
			if !tt.ok && err == nil {
				t.Fatalf("ValidateAddr(%q) = nil, want error", tt.addr)
			}
		})
	}
}

func TestStartOffWithoutAddress(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{"unset", map[string]string{}},
		{"empty", map[string]string{EnvVar: ""}},
		{"blank", map[string]string{EnvVar: "  "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := StartFromEnv(func(k string) string { return tt.env[k] })
			if err != nil || s != nil {
				t.Fatalf("StartFromEnv = (%v, %v), want (nil, nil)", s, err)
			}
			if err := s.Shutdown(context.Background()); err != nil {
				t.Fatalf("Shutdown on nil server: %v", err)
			}
		})
	}
}

func TestStartRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		t.Run(addr, func(t *testing.T) {
			s, err := StartFromEnv(func(string) string { return addr })
			if err == nil {
				_ = s.Shutdown(context.Background())
				t.Fatalf("StartFromEnv(%q) started a server on %v", addr, s.Addr())
			}
			if !strings.Contains(err.Error(), EnvVar) {
				t.Fatalf("error %q does not name %s", err, EnvVar)
			}
		})
	}
}

func TestStartServesProfilesOnLoopback(t *testing.T) {
	s, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })

	tcp, ok := s.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		t.Fatalf("bound to %v, want loopback", s.Addr())
	}
	tests := []struct {
		path string
		want string
	}{
		{"/debug/pprof/", "goroutine"},
		{"/debug/pprof/goroutine?debug=1", "goroutine profile: total"},
		{"/debug/pprof/heap?debug=1", "# HeapAlloc = "},
		{"/debug/pprof/cmdline", ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			resp, err := http.Get("http://" + s.Addr().String() + tt.path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if !strings.Contains(string(body), tt.want) {
				t.Fatalf("body does not contain %q", tt.want)
			}
		})
	}
}
