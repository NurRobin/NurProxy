package models

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// DomainMaintenance is a domain's maintenance mode (REQ-775). While it is
// active, an agent that can render it answers every request with 503 and the
// maintenance page, except for the clients in Allow.
type DomainMaintenance struct {
	Enabled bool `json:"enabled"`
	// Until is when the reconciler switches maintenance off again, and the
	// date the Retry-After header names. Nil keeps maintenance on until it
	// is switched off, without Retry-After.
	Until *time.Time `json:"until,omitempty"`
	// Allow are the IP addresses and CIDR ranges whose requests still reach
	// the backend.
	Allow []string `json:"allow,omitempty"`
}

// Active reports whether the domain is in maintenance at now: switched on
// and its end time, if any, not reached.
func (m DomainMaintenance) Active(now time.Time) bool {
	return m.Enabled && (m.Until == nil || now.Before(*m.Until))
}

// MaintenanceFieldError is an invalid MaintenanceUpdate field, named so the
// dashboard can show the message next to it.
type MaintenanceFieldError struct {
	Field   string
	Message string
}

func (e *MaintenanceFieldError) Error() string { return e.Message }

// MaintenancePageChange says what a MaintenanceUpdate does to the domain's own
// maintenance page.
type MaintenancePageChange int

const (
	// MaintenancePageKeep leaves the own page as it is.
	MaintenancePageKeep MaintenancePageChange = iota
	// MaintenancePageSet stores a new own page.
	MaintenancePageSet
	// MaintenancePageRemove removes the own page: the domain shows the
	// standard maintenance page again.
	MaintenancePageRemove
)

// MaintenanceUpdate changes a domain's maintenance mode: the body of
// PUT /api/v1/domains/{id}/maintenance and the arguments of the MCP tool.
// A field left out keeps its value.
type MaintenanceUpdate struct {
	Enabled *bool `json:"enabled"`
	// Until is an RFC 3339 time; null or "" removes the end time.
	Until json.RawMessage `json:"until"`
	// Allow replaces the allow list; [] empties it.
	Allow *[]string `json:"allow"`
	// HTML is the domain's own maintenance page; null removes it, so the
	// domain shows the standard maintenance page.
	HTML json.RawMessage `json:"html"`
}

// Apply merges u into cur and checks the result. It returns the new mode,
// what happens to the own page and, for MaintenancePageSet, its HTML. An
// invalid field is a *MaintenanceFieldError.
func (u MaintenanceUpdate) Apply(cur DomainMaintenance, now time.Time) (DomainMaintenance, MaintenancePageChange, string, error) {
	next := cur
	next.Allow = append([]string(nil), cur.Allow...)
	if u.Enabled != nil {
		next.Enabled = *u.Enabled
	}
	untilGiven := len(u.Until) > 0
	if untilGiven {
		until, err := parseMaintenanceUntil(u.Until)
		if err != nil {
			return cur, MaintenancePageKeep, "", err
		}
		next.Until = until
	}
	if next.Enabled && next.Until != nil && (untilGiven || !cur.Enabled) && !next.Until.After(now) {
		return cur, MaintenancePageKeep, "", &MaintenanceFieldError{"until", "the end of the maintenance must be in the future"}
	}
	if !next.Enabled {
		// An end time belongs to a running maintenance. A new one sent for a
		// maintenance that ends up off would be dropped without a word, so it
		// is refused; sending back the stored end time while switching off is
		// fine.
		if untilGiven && next.Until != nil && (cur.Until == nil || !cur.Until.Equal(*next.Until)) {
			return cur, MaintenancePageKeep, "", &MaintenanceFieldError{"until", "an end time needs maintenance switched on; switch it on in the same change"}
		}
		next.Until = nil
	}
	if u.Allow != nil {
		allow, err := CleanMaintenanceAllow(*u.Allow)
		if err != nil {
			return cur, MaintenancePageKeep, "", err
		}
		next.Allow = allow
	}
	if len(next.Allow) == 0 {
		next.Allow = nil
	}

	change, html := MaintenancePageKeep, ""
	if len(u.HTML) > 0 {
		if isNull(u.HTML) {
			change = MaintenancePageRemove
		} else {
			if err := json.Unmarshal(u.HTML, &html); err != nil {
				return cur, MaintenancePageKeep, "", &MaintenanceFieldError{"html", "html must be a string or null"}
			}
			if err := ValidateMaintenancePageHTML(html); err != nil {
				return cur, MaintenancePageKeep, "", &MaintenanceFieldError{"html", err.Error()}
			}
			change = MaintenancePageSet
		}
	}
	return next, change, html, nil
}

func parseMaintenanceUntil(raw json.RawMessage) (*time.Time, error) {
	if isNull(raw) {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, &MaintenanceFieldError{"until", "until must be an RFC 3339 time like 2026-12-24T18:00:00Z, or null"}
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, &MaintenanceFieldError{"until", fmt.Sprintf("until %q is not an RFC 3339 time like 2026-12-24T18:00:00Z", s)}
	}
	// Stored and compared as RFC 3339 text in UTC, and sent as an HTTP date:
	// both have whole seconds.
	t = t.UTC().Truncate(time.Second)
	return &t, nil
}

// CleanMaintenanceAllow trims the entries of an allow list, drops empty and
// repeated ones and checks that each is an IP address or CIDR range.
func CleanMaintenanceAllow(list []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" || seen[entry] {
			continue
		}
		if net.ParseIP(entry) == nil {
			if _, _, err := net.ParseCIDR(entry); err != nil {
				return nil, &MaintenanceFieldError{"allow", fmt.Sprintf("%q is not an IP address or CIDR range like 192.168.1.0/24", entry)}
			}
		}
		seen[entry] = true
		out = append(out, entry)
	}
	if len(out) > proxymodel.MaxMaintenanceAllow {
		return nil, &MaintenanceFieldError{"allow", fmt.Sprintf("at most %d entries", proxymodel.MaxMaintenanceAllow)}
	}
	return out, nil
}

// ValidateMaintenancePageHTML checks a domain's own maintenance page: not
// empty, valid UTF-8 and at most proxymodel.MaxErrorPageBytes.
func ValidateMaintenancePageHTML(html string) error {
	if strings.TrimSpace(html) == "" {
		return fmt.Errorf("maintenance page HTML is empty")
	}
	if len(html) > proxymodel.MaxErrorPageBytes {
		return fmt.Errorf("maintenance page HTML is larger than %d KiB", proxymodel.MaxErrorPageBytes>>10)
	}
	if !utf8.ValidString(html) {
		return fmt.Errorf("maintenance page HTML is not valid UTF-8")
	}
	return nil
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}
