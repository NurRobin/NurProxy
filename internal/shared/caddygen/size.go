package caddygen

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// bodyLimit converts a Route.MaxBodySize ("10m", "1GB", "512") into the bytes
// Caddy's request_body handler takes. Units are binary, as in nginx's
// client_max_body_size, so the same setting allows the same upload on both.
// 0 means no limit: an empty size, "unlimited" or "0". A size too large for an
// int64 is capped there.
func bodyLimit(size string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(size))
	if s == "" || s == "unlimited" {
		return 0, nil
	}
	s = strings.TrimSuffix(s, "b")
	unit := uint64(1)
	for suffix, factor := range map[string]uint64{"k": 1 << 10, "m": 1 << 20, "g": 1 << 30} {
		if rest, ok := strings.CutSuffix(s, suffix); ok {
			s, unit = rest, factor
			break
		}
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, fmt.Errorf("max body size %q is not a whole size like 10m, 1GB, 0 or unlimited", size)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > math.MaxInt64/unit {
		return math.MaxInt64, nil
	}
	return int64(n * unit), nil
}
