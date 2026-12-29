package nginxgen

import (
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// StripPages returns a rendered config without its custom error page and
// maintenance parts. Both need files or http-context blocks that only a
// rendered route brings along, so a config that goes live as raw text (a
// restored version) cannot carry them. Only the lines Render writes are
// removed; everything else is kept as is, including a rate limit, which
// maintenance moves into the proxying locations.
func StripPages(config string) string {
	const geo, check = "geo $nurproxy_maintenance_", "        if ($nurproxy_maintenance_"
	lines := strings.Split(config, "\n")
	var out []string
	dropBlank := func() {
		if len(out) > 0 && out[len(out)-1] == "" {
			out = out[:len(out)-1]
		}
	}
	// skipTo returns the index of the line that ends the block opened at i.
	skipTo := func(i int, end string) int {
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == end {
				return j
			}
		}
		return i
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "    error_page ") && strings.HasSuffix(line, " "+proxymodel.ErrorPageURI+";"):
			dropBlank()
		case line == "    location = "+proxymodel.ErrorPageURI+" {":
			dropBlank()
			i = skipTo(i, "    }")
		case strings.HasPrefix(line, geo):
			i = skipTo(i, "}")
			// The blank line between the preamble and the servers goes too
			// when the geo block was the whole preamble.
			if i+1 < len(lines) && lines[i+1] == "" && !hasPreamble(out) {
				i++
			}
		case strings.HasPrefix(line, check):
			i = skipTo(i, "        }")
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// hasPreamble reports whether lines hold an http-context directive, not only
// comments such as the managed-file marker.
func hasPreamble(lines []string) bool {
	for _, line := range lines {
		if line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}
	return false
}
