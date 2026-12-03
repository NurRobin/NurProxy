package proxymodel

import (
	"fmt"
	"slices"
)

// ClientIPSource names where a route's traffic arrives from when the TCP peer
// is not the visitor. Each source fixes which header carries the visitor's
// address and which peers may set it; neither is configurable per route, so a
// pushed route can never widen the set of trusted peers.
type ClientIPSource string

const (
	// ClientIPSourceCloudflare is a Cloudflare-proxied DNS record: the peer is
	// a Cloudflare edge (CloudflareNetworks) and the visitor is in
	// CF-Connecting-IP.
	ClientIPSourceCloudflare ClientIPSource = "cloudflare"
	// ClientIPSourceTunnel is a tunnel connector on the same host (cloudflared):
	// the peer is loopback and the visitor is in CF-Connecting-IP.
	ClientIPSourceTunnel ClientIPSource = "tunnel"
)

// ClientIPHeaderCloudflare is the header Cloudflare (and cloudflared) sets to
// the visitor's address.
const ClientIPHeaderCloudflare = "CF-Connecting-IP"

// cloudflareNetworks are Cloudflare's published edge ranges
// (https://www.cloudflare.com/ips-v4/ and /ips-v6/, checked 2026-12-03).
var cloudflareNetworks = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// loopbackNetworks are the peers of a connector running on the edge itself.
var loopbackNetworks = []string{"127.0.0.1/32", "::1/128"}

// CloudflareNetworks returns a copy of Cloudflare's edge ranges.
func CloudflareNetworks() []string { return slices.Clone(cloudflareNetworks) }

// ClientIP tells the renderers to take the visitor's address from a header
// instead of the TCP peer, but only when the peer is one of the source's
// trusted proxies. IP allow and block lists, the rate-limit key, the access
// log and the X-Real-IP / X-Forwarded-For sent upstream then use the visitor's
// address. A request from any other peer keeps its TCP address and its
// header is ignored.
type ClientIP struct {
	Source ClientIPSource
}

// Validate checks that the source is one the renderers know.
func (c *ClientIP) Validate() error {
	if c == nil {
		return nil
	}
	switch c.Source {
	case ClientIPSourceCloudflare, ClientIPSourceTunnel:
		return nil
	default:
		return fmt.Errorf("client IP source %q must be %q or %q", c.Source, ClientIPSourceCloudflare, ClientIPSourceTunnel)
	}
}

// Header returns the header that carries the visitor's address, or "" for a
// nil or unknown source.
func (c *ClientIP) Header() string {
	if !c.Active() {
		return ""
	}
	return ClientIPHeaderCloudflare
}

// TrustedProxies returns the peers whose header is believed, as CIDR ranges.
// It is empty for a nil or unknown source.
func (c *ClientIP) TrustedProxies() []string {
	if c == nil {
		return nil
	}
	switch c.Source {
	case ClientIPSourceCloudflare:
		return CloudflareNetworks()
	case ClientIPSourceTunnel:
		return slices.Clone(loopbackNetworks)
	default:
		return nil
	}
}

// Active reports whether c is set to a known source, so a renderer should
// read the visitor's address from Header.
func (c *ClientIP) Active() bool { return c != nil && c.Validate() == nil }
