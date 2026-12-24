package apachegen

import (
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// StripPages returns a rendered vhost without its custom error page and
// maintenance parts, byte-identical to rendering the same route without them.
// Both need page files that only a rendered route brings along, so a config
// that goes live as raw text (a restored version) cannot carry them. Only the
// lines Render writes are removed; everything else is kept as is.
func StripPages(vhost string) string {
	const (
		engineOn   = "    RewriteEngine On"
		directCond = "    RewriteCond %{ENV:REDIRECT_STATUS} ^$"
		directRule = "    RewriteRule " + proxymodel.ErrorPageApacheDirectPattern + " - [R=404]"
		maintRule  = "    RewriteRule ^ - [R=503]"
		pageCond   = "    RewriteCond %{REQUEST_URI} !=" + proxymodel.ErrorPageURI
		exclusion  = "    ProxyPass " + proxymodel.ErrorPageURI + " !"
		alias      = "    Alias " + proxymodel.ErrorPageURI + " "
		location   = "    <Location " + proxymodel.ErrorPageURI + ">"
	)
	var out []string
	last := func(back int) string {
		if len(out) < back {
			return ""
		}
		return out[len(out)-back]
	}
	dropBlank := func() {
		if len(out) > 0 && out[len(out)-1] == "" {
			out = out[:len(out)-1]
		}
	}
	lines := strings.Split(vhost, "\n")
	// skipTo returns the index of the line that ends the section opened at i.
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
		case strings.HasPrefix(line, "    ErrorDocument ") && strings.HasSuffix(line, " "+proxymodel.ErrorPageURI):
			dropBlank()
		case strings.HasPrefix(line, alias):
			if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "    <Directory ") {
				i = skipTo(i+1, "    </Directory>")
			}
		case line == location:
			i = skipTo(i, "    </Location>")
		case line == directRule && last(1) == directCond && last(2) == engineOn:
			out = out[:len(out)-2]
		case line == maintRule:
			for strings.HasPrefix(last(1), "    RewriteCond ") {
				out = out[:len(out)-1]
			}
			// Without a page the maintenance rule turned the engine on itself.
			if last(1) == engineOn && last(2) == "" {
				out = out[:len(out)-1]
				dropBlank()
			}
		case line == exclusion:
			dropBlank()
		case line == pageCond:
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}
