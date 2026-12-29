// Package httpenc reads the Accept-Encoding request header for the
// orchestrator's compressed responses (embedded dashboard and JSON API).
package httpenc

import (
	"strconv"
	"strings"
)

// Accepts reports whether an Accept-Encoding header value allows the content
// coding (e.g. "gzip", "br"). Codings match case-insensitively; a q-value of 0
// refuses one, and "*" stands for every coding not listed by name.
func Accepts(header, coding string) bool {
	wildcard := false
	for _, part := range strings.Split(header, ",") {
		name, q := parse(part)
		switch {
		case name == "":
			continue
		case strings.EqualFold(name, coding):
			// An explicit entry wins over the wildcard either way.
			return q > 0
		case name == "*":
			wildcard = q > 0
		}
	}
	return wildcard
}

// parse splits one list element ("gzip;q=0.5") into coding and weight. A
// missing or unparsable weight counts as 1, the RFC 9110 default.
func parse(part string) (string, float64) {
	name, params, _ := strings.Cut(part, ";")
	name = strings.TrimSpace(name)
	q := 1.0
	for _, p := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			q = f
		}
	}
	return name, q
}
