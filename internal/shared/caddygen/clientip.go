package caddygen

import (
	"slices"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ServerClientIP is the part of Caddy's http server config that resolves the
// client_ip of every request: the peers whose header is believed and the
// header to read. Caddy only has these per server, not per route, so the
// built-in agent sets them on srv0 from all of its routes. The zero value
// means neither key is set, which is how srv0 looked before ClientIP existed.
//
// A raw route counts like a structured one: its content may match on client_ip.
//
// A route without ClientIP is not affected: it matches IP lists on remote_ip
// and sends the TCP peer as X-Real-IP and rate-limit key. Only Caddy's own
// access log (client_ip) and its X-Forwarded-For passthrough follow the server
// setting for every host, and both only for a peer in the trusted ranges.
// Routes of different sources on one server share the union of their trusted
// proxies: next to a tunnel route, a Cloudflare route also believes the
// header from loopback. An agent serves one source in practice (a tunnel edge
// or an edge with proxied domains), and nginx and Apache trust per vhost.
type ServerClientIP struct {
	TrustedProxies  *TrustedProxies `json:"trusted_proxies,omitempty"`
	ClientIPHeaders []string        `json:"client_ip_headers,omitempty"`
}

// TrustedProxies is Caddy's static trusted_proxies module.
type TrustedProxies struct {
	Source string   `json:"source"`
	Ranges []string `json:"ranges"`
}

// IsZero reports whether no route asks for a client address from a header.
func (s ServerClientIP) IsZero() bool {
	return s.TrustedProxies == nil && len(s.ClientIPHeaders) == 0
}

// GenerateServerClientIP merges the trusted proxies and headers of every
// route with an active ClientIP. Ranges and headers are sorted and
// unique, so the same route set always yields the same config.
func GenerateServerClientIP(routes []proxymodel.Route) ServerClientIP {
	var ranges, headers []string
	for _, r := range routes {
		if !r.ClientIP.Active() {
			continue
		}
		ranges = append(ranges, r.ClientIP.TrustedProxies()...)
		headers = append(headers, r.ClientIP.Header())
	}
	if len(ranges) == 0 {
		return ServerClientIP{}
	}
	slices.Sort(ranges)
	slices.Sort(headers)
	return ServerClientIP{
		TrustedProxies:  &TrustedProxies{Source: "static", Ranges: slices.Compact(ranges)},
		ClientIPHeaders: slices.Compact(headers),
	}
}
