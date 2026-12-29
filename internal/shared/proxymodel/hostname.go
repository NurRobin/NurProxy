package proxymodel

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// HostNameSuffix tells apart hosts that become the same name once every
// character outside [a-z0-9] is replaced by one separator, as the renderers do
// for Caddy route IDs and nginx zone names: "example.com" and "*.example.com",
// or "a-b.example.com" and "a.b.example.com". It returns a hash of the whole
// host for a host with any character besides letters, digits and dots, and ""
// for every other host. Two such plain hosts never share a name, so they keep
// the one they always had.
func HostNameSuffix(host string) string {
	host = strings.ToLower(host)
	plain := strings.IndexFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.'
	}) < 0
	if plain {
		return ""
	}
	sum := sha256.Sum256([]byte(host))
	return hex.EncodeToString(sum[:8])
}
