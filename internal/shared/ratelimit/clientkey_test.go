package ratelimit

import "testing"

func TestClientKey(t *testing.T) {
	tests := []struct{ name, remoteAddr, want string }{
		{"ipv4", "192.0.2.7:4711", "192.0.2.7"},
		{"ipv4-mapped", "[::ffff:192.0.2.7]:4711", "192.0.2.7"},
		{"ipv6", "[2001:db8:1:2:3:4:5:6]:4711", "2001:db8:1:2::/64"},
		{"ipv6, same /64", "[2001:db8:1:2:ffff::1]:80", "2001:db8:1:2::/64"},
		{"ipv6, next /64", "[2001:db8:1:3::1]:80", "2001:db8:1:3::/64"},
		{"ipv6 with zone", "[fe80::1%eth0]:80", "fe80::/64"},
		{"no port", "192.0.2.7", "192.0.2.7"},
		{"not an address", "pipe", "pipe"},
	}
	for _, tc := range tests {
		if got := ClientKey(tc.remoteAddr); got != tc.want {
			t.Errorf("%s: ClientKey(%q) = %q, want %q", tc.name, tc.remoteAddr, got, tc.want)
		}
	}
}
