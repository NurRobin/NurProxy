package nginxparse

import (
	"fmt"
	"strconv"

	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maintenance reports whether a rendered config may carry the maintenance
// directives: the helper wrote a maintenance page for the route.
func (p policyScope) maintenance() bool { return !p.raw && p.MaintenancePagePath != "" }

// isGeoBlock reports whether a top-level block is a geo block, which only a
// rendered config of a route in maintenance may hold.
func isGeoBlock(b block) bool {
	return len(b.tokens) > 0 && plainName(b.tokens[0]) && b.tokens[0].value == "geo"
}

// validateMaintenanceGeo checks the geo block nginxgen renders for a route in
// maintenance: `geo $<nginxgen.MaintenanceVariable(host)> { <network> 0|1; }`
// with nothing but IP addresses or CIDR ranges as keys. geo's own parameters
// (default, include, ranges, proxy, delete) are refused, so the block can
// neither read a file nor set a value other than 0 or 1.
func validateMaintenanceGeo(b block, scope policyScope) error {
	if !scope.maintenance() {
		return fmt.Errorf("line %d: nginx block \"geo\" is only allowed for a route in maintenance", scope.line(b.offset))
	}
	if !header(b, "geo", "$"+nginxgen.MaintenanceVariable(scope.Host)) {
		return fmt.Errorf("line %d: the maintenance geo block must set the route's maintenance variable", scope.line(b.offset))
	}
	if len(b.blocks) != 0 {
		return fmt.Errorf("line %d: nginx block %s is not allowed inside the maintenance geo block", scope.line(b.blocks[0].offset), blockName(b.blocks[0]))
	}
	if len(b.directives) == 0 {
		return fmt.Errorf("line %d: the maintenance geo block lists no network", scope.line(b.offset))
	}
	seen := map[string]bool{}
	for _, d := range b.directives {
		if d.comment || len(d.tokens) != 2 || !plainMatch(d.tokens[:1], cidrRe) || !ipOrCIDR(d.tokens[0].value) || !plainOneOf(d.tokens[1:], "0", "1") {
			return fmt.Errorf("line %d: the maintenance geo block may only map an IP address or CIDR range to 0 or 1", scope.line(d.offset))
		}
		if seen[d.tokens[0].value] {
			return fmt.Errorf("line %d: the maintenance geo block lists a network twice", scope.line(d.offset))
		}
		seen[d.tokens[0].value] = true
	}
	return nil
}

// maintenanceIf reports whether a block is the check nginxgen puts at the top
// of every proxying location of a route in maintenance:
// `if ($<variable>) { return 503; }`.
func maintenanceIf(b block, scope policyScope) bool {
	if !header(b, "if", "($"+nginxgen.MaintenanceVariable(scope.Host)+")") || len(b.blocks) != 0 || len(b.directives) != 1 {
		return false
	}
	d := b.directives[0]
	return !d.comment && plainName(d.tokens[0]) && d.tokens[0].value == "return" &&
		plainExact(d.tokens[1:], strconv.Itoa(proxymodel.MaintenanceStatus))
}
