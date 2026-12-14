package api

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
)

// TestStartReportsTakenPort: a second agent on the same host with the default
// API port used to log the bind failure only from a goroutine. Start must
// return it so startup can log it at ERROR and keep it in the health status.
func TestStartReportsTakenPort(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	port := held.Addr().(*net.TCPAddr).Port

	s := New(port, caddy.NewMockClient(), testToken)
	err = s.Start(context.Background())
	if err == nil {
		_ = s.Stop(context.Background())
		t.Fatal("Start on a taken port returned nil")
	}
	if !strings.Contains(err.Error(), "127.0.0.1:") {
		t.Fatalf("error does not name the address: %v", err)
	}
}

func TestStartServesOnFreePort(t *testing.T) {
	s := New(0, caddy.NewMockClient(), testToken)
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestStartAcceptsIPv6BindWithAndWithoutBrackets(t *testing.T) {
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	_ = probe.Close()
	for _, bind := range []string{"::1", "[::1]"} {
		s := New(0, caddy.NewMockClient(), testToken).WithBind(bind)
		if err := s.Start(context.Background()); err != nil {
			t.Fatalf("bind %q: %v", bind, err)
		}
		_ = s.Stop(context.Background())
	}
}
