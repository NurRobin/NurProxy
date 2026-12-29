// Package proxyenv keeps the outbound proxy configured with --proxy (the
// HTTPS_PROXY/HTTP_PROXY/NO_PROXY variables in the service environment) away
// from traffic that must not take it.
//
// The proxy is meant for the daemon's own outbound calls (orchestrator, update
// downloads, DNS provider and ACME APIs). Two kinds of traffic must stay direct:
// what the built-in Caddy proxies to backends (Caddy's reverse_proxy transport
// reads the same variables), and public IP detection, which would otherwise
// report the proxy's egress address and get it published as the agent's A/AAAA
// record.
package proxyenv

import (
	"net/http"
	"strings"
	"time"
)

// Vars are the environment variables Go's (and Caddy's) HTTP transport reads
// for proxy selection. Matching is case-insensitive, as both spellings work.
var Vars = []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}

// IsProxyVar reports whether name is one of Vars, in any case.
func IsProxyVar(name string) bool {
	for _, v := range Vars {
		if strings.EqualFold(name, v) {
			return true
		}
	}
	return false
}

// Strip returns environ (KEY=value entries, as from os.Environ) without the
// proxy variables, for a child process that must connect directly.
func Strip(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if IsProxyVar(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// Present returns the names of the proxy variables set in environ, in order,
// for a log line saying what Strip removed. Values are left out on purpose:
// a proxy URL may carry a password.
func Present(environ []string) []string {
	var names []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if IsProxyVar(name) {
			names = append(names, name)
		}
	}
	return names
}

// DirectClient returns an HTTP client that never uses a proxy, whatever the
// environment says. Use it where going through a proxy gives a wrong answer
// rather than just a slower one, such as public IP detection.
func DirectClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{Timeout: timeout, Transport: tr}
}
