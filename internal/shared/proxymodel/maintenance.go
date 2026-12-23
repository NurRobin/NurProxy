package proxymodel

import (
	"fmt"
	"time"
)

// MaintenanceStatus is the status a route in maintenance mode answers with.
const MaintenanceStatus = 503

// MaxMaintenanceAllow bounds the addresses and ranges that still reach the
// upstream while a route is in maintenance.
const MaxMaintenanceAllow = 512

// RetryAfterLayout is the HTTP-date format (IMF-fixdate, RFC 9110) of
// Maintenance.RetryAfter.
const RetryAfterLayout = "Mon, 02 Jan 2006 15:04:05 GMT"

// RetryAfterValue formats the end of a maintenance as a Retry-After value.
func RetryAfterValue(t time.Time) string {
	return t.UTC().Format(RetryAfterLayout)
}

// Maintenance puts a route in maintenance mode: every request whose client is
// not in Allow gets MaintenanceStatus with the page PageDigest names instead
// of reaching the upstream.
type Maintenance struct {
	// PageDigest names the page served in maintenance, carried once per push
	// in IntentSet.ErrorPages like a custom error page.
	PageDigest string
	// RetryAfter is the Retry-After header value: the HTTP-date the
	// maintenance ends (RetryAfterLayout). Empty sends no Retry-After, for a
	// maintenance without an end time.
	RetryAfter string `json:",omitempty"`
	// Allow are the IP addresses and CIDR ranges whose requests still reach
	// the upstream.
	Allow []string `json:",omitempty"`
}

// Validate checks the page digest, the Retry-After date and the allow list.
// A nil Maintenance is valid.
func (m *Maintenance) Validate() error {
	if m == nil {
		return nil
	}
	if !validDigest(m.PageDigest) {
		return fmt.Errorf("maintenance page digest %q is not a lowercase hex SHA-256", m.PageDigest)
	}
	if m.RetryAfter != "" {
		t, err := time.Parse(RetryAfterLayout, m.RetryAfter)
		if err != nil || RetryAfterValue(t) != m.RetryAfter {
			return fmt.Errorf("maintenance Retry-After %q is not an HTTP date like %q", m.RetryAfter, RetryAfterLayout)
		}
	}
	if len(m.Allow) > MaxMaintenanceAllow {
		return fmt.Errorf("maintenance allow list has more than %d entries", MaxMaintenanceAllow)
	}
	for _, entry := range m.Allow {
		if !validIPOrCIDR(entry) {
			return fmt.Errorf("maintenance allow list entry %q is not an IP address or CIDR range", entry)
		}
	}
	return nil
}
