package nginxgen

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// MaintenanceVariable is the name (without "$") of the geo variable a route
// of host in maintenance sets to 1 for the requests that get the maintenance
// 503. geo variables are global to nginx's http context, so the name is
// derived from a hash of the whole host: two hosts that differ only in
// punctuation must not share one.
func MaintenanceVariable(host string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(host)))
	return "nurproxy_maintenance_" + hex.EncodeToString(sum[:8])
}

// writeMaintenanceGeo renders the http-context geo block that decides, per
// client address, whether a request of the route gets the maintenance 503
// (value 1) or goes on to the access phase (value 0).
//
// nginx's `return` runs in the rewrite phase, before allow/deny, so the
// route's own IP rules are folded into the geo: a client the IP blocklist
// denies, or one outside a non-empty IP allowlist, gets 0 and so still its
// 403, as on Caddy where the IP guards come before maintenance. A client in
// the maintenance allow list gets 0 and reaches the upstream.
//
// geo picks the most specific network that contains the address, so every
// listed network gets the value of the addresses whose most specific listed
// network it is. Those addresses lie in exactly the listed networks that
// contain the whole network, which makes the value exact. The catch-alls
// 0.0.0.0/0 and ::/0 take the place of `default`. geo matches the address
// realip already replaced, so ClientIP applies here as it does to allow/deny.
func writeMaintenanceGeo(b *strings.Builder, route proxymodel.Route, variable string) {
	block := parsePrefixes(route.IPBlocklist)
	allow := parsePrefixes(route.IPAllowlist)
	maint := parsePrefixes(route.Maintenance.Allow)

	seen := map[netip.Prefix]bool{}
	networks := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, p := range networks {
		seen[p] = true
	}
	for _, list := range [][]netip.Prefix{block, allow, maint} {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				networks = append(networks, p)
			}
		}
	}
	sort.Slice(networks, func(i, j int) bool {
		a, c := networks[i], networks[j]
		if a.Addr().Is4() != c.Addr().Is4() {
			return a.Addr().Is4()
		}
		if cmp := a.Addr().Compare(c.Addr()); cmp != 0 {
			return cmp < 0
		}
		return a.Bits() < c.Bits()
	})

	fmt.Fprintf(b, "geo $%s {\n", variable)
	for _, p := range networks {
		value := 0
		if !within(p, block) && (len(allow) == 0 || within(p, allow)) && !within(p, maint) {
			value = 1
		}
		fmt.Fprintf(b, "    %s %d;\n", p, value)
	}
	b.WriteString("}\n")
}

// parsePrefixes reads IP addresses and CIDR ranges as masked prefixes. An
// IPv4-mapped IPv6 address becomes its IPv4 form, the tree nginx's geo looks
// a mapped client address up in. proxymodel already validated the entries;
// one that still does not parse is left out.
func parsePrefixes(entries []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(entries))
	for _, e := range entries {
		var p netip.Prefix
		if addr, err := netip.ParseAddr(e); err == nil {
			p = netip.PrefixFrom(addr, addr.BitLen())
		} else if p, err = netip.ParsePrefix(e); err != nil {
			continue
		}
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				// A range wider than ::ffff:0:0/96 is not only mapped
				// addresses; keep it as IPv6.
				out = append(out, p.Masked())
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		out = append(out, p.Masked())
	}
	return out
}

// within reports whether every address of p lies in one of the networks.
func within(p netip.Prefix, networks []netip.Prefix) bool {
	for _, n := range networks {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
