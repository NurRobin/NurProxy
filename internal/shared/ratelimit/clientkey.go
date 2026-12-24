package ratelimit

import (
	"net"
	"net/netip"
)

// ClientKey is the limiter key of the peer behind remoteAddr
// (http.Request.RemoteAddr): its IPv4 address, or the /64 its IPv6 address is
// in. One connection usually has a whole /64, so a key per IPv6 address would
// give an attacker a fresh budget for every attempt. An IPv4-mapped IPv6
// address counts as the IPv4 address.
func ClientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}
