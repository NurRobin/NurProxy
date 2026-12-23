package apacheparse

import (
	"regexp"
	"strconv"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maintenanceExprRe is the client address test apachegen renders in a
// maintenance condition: `-R '<address or range>'`, negated with "! ".
var maintenanceExprRe = regexp.MustCompile(`^(! )?-R '([0-9A-Fa-f:.]+(?:/[0-9]{1,3})?)'$`)

// maintenanceCond accepts `RewriteCond expr "! -R '<cidr>'"` and
// `RewriteCond expr "-R '<cidr>'" [OR]`, the conditions that keep the route's
// blocked and allow-listed clients out of the maintenance rule. ap_expr can
// read files and run functions, so nothing but an address test of one
// literal IP address or CIDR range is allowed, and [OR] only on the positive
// form apachegen chains for the IP allowlist.
func maintenanceCond(a []word) bool {
	if len(a) < 2 || len(a) > 3 || !plainExact(a[:1], "expr") || a[1].quote != '"' || a[1].source != `"`+a[1].value+`"` {
		return false
	}
	m := maintenanceExprRe.FindStringSubmatch(a[1].value)
	if len(m) != 3 || !ipOrCIDR(m[2]) {
		return false
	}
	return len(a) == 2 || (m[1] == "" && plainExact(a[2:], "[OR]"))
}

// maintenanceRule accepts `RewriteRule ^ - [R=503]`, which answers the
// request with the maintenance status and proxies nothing.
func maintenanceRule(a []word) bool {
	return len(a) == 3 && plainExact(a[:1], "^") && plainExact(a[1:2], "-") &&
		plainExact(a[2:], "[R="+strconv.Itoa(proxymodel.MaintenanceStatus)+"]")
}

// retryAfterDate reports whether v is a Retry-After date in the exact form
// proxymodel renders. mod_headers would read "%" and "\" in it as format
// specifiers, which this form has none of.
func retryAfterDate(v string) bool {
	t, err := time.Parse(proxymodel.RetryAfterLayout, v)
	return err == nil && proxymodel.RetryAfterValue(t) == v
}
