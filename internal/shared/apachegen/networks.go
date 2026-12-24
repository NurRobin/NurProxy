package apachegen

import "net/netip"

// everyAddress maps a /0 range to the two halves of its address family.
// httpd refuses a /0 mask in Require ip and in the -R expression operator.
var everyAddress = map[bool][]string{
	true:  {"0.0.0.0/1", "128.0.0.0/1"},
	false: {"::/1", "8000::/1"},
}

// httpdNetworks rewrites the IP list entries httpd refuses to start with into
// equivalent ones: a /0 range becomes two /1 ranges, and an IPv4-mapped IPv6
// address or range its IPv4 form, which is what httpd compares a mapped
// client address with. Every other entry is returned as written.
func httpdNetworks(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if addr, err := netip.ParseAddr(entry); err == nil {
			if addr.Is4In6() {
				entry = addr.Unmap().String()
			}
			out = append(out, entry)
			continue
		}
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			out = append(out, entry)
			continue
		}
		if p.Addr().Is4In6() {
			if p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			} else {
				// Wider than the mapped addresses; masked, its base address
				// is no longer a mapped one.
				p = p.Masked()
			}
			entry = p.String()
		}
		if p.Bits() == 0 {
			out = append(out, everyAddress[p.Addr().Is4()]...)
			continue
		}
		out = append(out, entry)
	}
	return out
}
