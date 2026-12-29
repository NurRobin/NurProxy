// Package pprofserver runs an optional, loopback-only net/http/pprof endpoint
// for the orchestrator and the agent daemon. It is off unless an address is
// configured (NP_PPROF_ADDR) and refuses every address that is not loopback,
// so a profiling endpoint can never be reachable from the network.
package pprofserver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"strconv"
	"strings"
	"time"
)

// EnvVar names the environment variable that enables the endpoint.
const EnvVar = "NP_PPROF_ADDR"

// Server is a running pprof endpoint.
type Server struct {
	srv *http.Server
	ln  net.Listener
}

// ValidateAddr accepts only host:port addresses whose host is a loopback IP
// (127.0.0.0/8, ::1) or "localhost". An empty host (":6060") would bind every
// interface and is rejected, as are zones, hostnames and service names.
func ValidateAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s=%q: want host:port on loopback, e.g. 127.0.0.1:6060: %w", EnvVar, addr, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("%s=%q: port must be a number between 0 and 65535", EnvVar, addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s=%q: host must be a loopback address (127.0.0.1, ::1 or localhost); pprof is never exposed to the network", EnvVar, addr)
	}
	return nil
}

// Start validates addr, listens on it and serves the pprof handlers in the
// background. An empty addr means "off" and returns (nil, nil). The bound
// address is checked again after Listen, so a "localhost" that resolves to a
// non-loopback address is refused too.
func Start(addr string) (*Server, error) {
	if addr == "" {
		return nil, nil
	}
	if err := ValidateAddr(addr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: listen on %s: %w", EnvVar, addr, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return nil, fmt.Errorf("%s=%q resolved to non-loopback address %s; refusing to serve pprof", EnvVar, addr, ln.Addr())
	}

	s := &Server{
		ln: ln,
		srv: &http.Server{
			Handler: Handler(),
			// No WriteTimeout: CPU profiles and traces stream for ?seconds=N.
			ReadHeaderTimeout: 10 * time.Second,
		},
	}
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("pprof endpoint on %s stopped: %v", ln.Addr(), err)
		}
	}()
	log.Printf("pprof endpoint listening on http://%s/debug/pprof/ (loopback only)", ln.Addr())
	return s, nil
}

// StartFromEnv starts the endpoint from NP_PPROF_ADDR; unset means off.
func StartFromEnv(getenv func(string) string) (*Server, error) {
	return Start(strings.TrimSpace(getenv(EnvVar)))
}

// Handler returns a mux with the pprof handlers on its own ServeMux. Importing
// net/http/pprof also registers them on http.DefaultServeMux; no NurProxy
// server uses that mux, so they stay off the API and agent ports.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

// Addr is the address the endpoint is bound to.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Shutdown stops the endpoint. Safe on a nil Server (endpoint off).
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}
