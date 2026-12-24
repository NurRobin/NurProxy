package apachegen

import (
	"fmt"
	"strings"
)

// Rendered parts of a wildcard host's :80 redirect vhost. apacheparse admits
// exactly these.
const (
	WildcardRedirectPattern = "^"
	WildcardRedirectTarget  = "https://%{SERVER_NAME}%{REQUEST_URI}"
	WildcardRedirectFlags   = "[R=301,L]"
)

// IsWildcardHost reports whether host is a wildcard name such as
// "*.example.com".
func IsWildcardHost(host string) bool { return strings.HasPrefix(host, "*.") }

// ServerName is the ServerName of host's vhosts. httpd refuses a "*" there
// and takes wildcards only in ServerAlias, so a wildcard host gets a name
// that no domain can have (subdomain labels carry no underscore) and that the
// wildcard and its certificate still cover.
func ServerName(host string) string {
	if IsWildcardHost(host) {
		return "_wildcard." + strings.TrimPrefix(host, "*.")
	}
	return host
}

func writeServerName(b *strings.Builder, host string) {
	fmt.Fprintf(b, "    ServerName %s\n", ServerName(host))
	if IsWildcardHost(host) {
		fmt.Fprintf(b, "    ServerAlias %s\n", host)
	}
}

// writeHTTPSRedirect renders the body of the :80 redirect vhost. Redirect has
// a fixed target, so a wildcard host redirects through mod_rewrite to the
// name the client asked for; UseCanonicalName Off makes SERVER_NAME that name
// (without its port) whatever the server's own setting is.
func writeHTTPSRedirect(b *strings.Builder, host string) {
	if !IsWildcardHost(host) {
		fmt.Fprintf(b, "    Redirect permanent / https://%s/\n", host)
		return
	}
	b.WriteString("    UseCanonicalName Off\n")
	b.WriteString("    RewriteEngine On\n")
	fmt.Fprintf(b, "    RewriteRule %s %s %s\n", WildcardRedirectPattern, WildcardRedirectTarget, WildcardRedirectFlags)
}
