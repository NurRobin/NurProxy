package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// defaultListenWait is how long the orchestrator waits at start for a listen
// address that does not exist on the host yet (a VPN interface coming up after
// the orchestrator). NP_LISTEN_WAIT overrides it.
const defaultListenWait = 2 * time.Minute

// listenAddrs turns the -listen / NP_LISTEN value into listen addresses.
// Entries are comma-separated; each is "host:port", a bare host or IP (gets
// port), or ":port". An empty spec keeps the old behavior: every address on
// port.
func listenAddrs(spec string, port int) ([]string, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if strings.TrimSpace(spec) == "" {
		return []string{net.JoinHostPort("", strconv.Itoa(port))}, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(spec, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(entry)
		if err != nil {
			// No port: a hostname, an IPv4 address or an IPv6 address with or
			// without brackets.
			host, portStr = strings.TrimSuffix(strings.TrimPrefix(entry, "["), "]"), strconv.Itoa(port)
		}
		if strings.ContainsAny(host, "[]/ ") {
			return nil, fmt.Errorf("invalid listen address %q", entry)
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port in listen address %q", entry)
		}
		addr := net.JoinHostPort(host, strconv.Itoa(p))
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("listen address list %q is empty", spec)
	}
	return out, nil
}

// addressNotThereYet reports whether a bind error means the address is not
// configured on this host (yet) rather than taken or forbidden: the interface
// carrying it is down, or its name does not resolve.
func addressNotThereYet(err error) bool {
	var dnsErr *net.DNSError
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.As(err, &dnsErr)
}

// bindAll opens a listener for every address. An address that is not on the
// host yet is retried every retry until wait has passed; any other error
// (port in use, permission) fails at once. On failure every listener opened so
// far is closed: the orchestrator never serves on only part of what was asked,
// and never falls back to all addresses.
func bindAll(ctx context.Context, addrs []string, wait, retry time.Duration, listen func(string) (net.Listener, error)) ([]net.Listener, error) {
	deadline := time.Now().Add(wait)
	var opened []net.Listener
	closeAll := func() {
		for _, ln := range opened {
			_ = ln.Close()
		}
	}
	for _, addr := range addrs {
		warned := false
		for {
			ln, err := listen(addr)
			if err == nil {
				if warned {
					log.Printf("listen address %s is available now", addr)
				}
				opened = append(opened, ln)
				break
			}
			if !addressNotThereYet(err) {
				closeAll()
				return nil, fmt.Errorf("cannot listen on %s: %w", addr, err)
			}
			if !time.Now().Before(deadline) {
				closeAll()
				return nil, fmt.Errorf("cannot listen on %s: %w (the address did not appear on this host within %s; is the VPN or interface up? NP_LISTEN_WAIT sets how long to wait)", addr, err, wait)
			}
			if !warned {
				log.Printf("WARNING: listen address %s is not available on this host yet (%v); retrying for up to %s", addr, err, time.Until(deadline).Round(time.Second))
				warned = true
			}
			select {
			case <-ctx.Done():
				closeAll()
				return nil, ctx.Err()
			case <-time.After(retry):
			}
		}
	}
	return opened, nil
}

// listenWait reads NP_LISTEN_WAIT (a Go duration such as "30s" or "5m"; 0
// disables waiting).
func listenWait(value string) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return defaultListenWait, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid NP_LISTEN_WAIT %q (want a duration such as 30s or 5m)", value)
	}
	return d, nil
}
