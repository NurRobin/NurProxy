package apacheparse

import (
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ManagedPolicy names the values an Apache vhost must use verbatim before the
// privileged helper writes it: the route's host and the helper-owned
// certificate, key, htpasswd and error page paths. An empty path refuses
// the directive that would name it.
type ManagedPolicy struct {
	Host     string
	CertPath string
	KeyPath  string
	AuthPath string
	// ErrorPagePath is the helper-written custom error page file. When set,
	// the vhost may serve exactly that file at proxymodel.ErrorPageURI for
	// the statuses mod_proxy produces itself, in the form apachegen renders.
	ErrorPagePath string
	// MaintenancePagePath is the helper-written maintenance page file of a
	// route in maintenance. It takes the error page's place at
	// proxymodel.ErrorPageURI, and only when it is set may the vhost carry
	// the maintenance rule (RewriteRule ^ - [R=503] with its client address
	// conditions) and the page's Retry-After header.
	MaintenancePagePath string
}

// pagePath is the file the vhost may serve at ErrorPageURI: the maintenance
// page while the route is in maintenance, else the error page.
func (p ManagedPolicy) pagePath() string {
	if p.MaintenancePagePath != "" {
		return p.MaintenancePagePath
	}
	return p.ErrorPagePath
}

// ValidateManaged reports whether an Apache config is a bounded single-route
// vhost the helper may write, raw or rendered by apachegen. Only
// <VirtualHost *:80> and <VirtualHost *:443> sections are allowed at the top
// level, and every directive and section inside them must match an explicit
// allowlist with argument rules for the forms apachegen renders. Anything
// else is refused, so a config cannot load modules, include files, run
// programs (piped logs, RewriteMap prg:, CGI handlers), write logs outside
// /dev/null, expose the filesystem with <Directory> or set variables.
func ValidateManaged(content string, policy ManagedPolicy) error {
	if strings.TrimSpace(policy.Host) == "" || !plainText(policy.Host) {
		return refuse(0, "", "managed Apache policy has no exact host")
	}
	directives, sections, err := parse(content)
	if err != nil {
		return err
	}
	for _, d := range directives {
		return refuse(d.line, d.name, "%s", notAllowedReason(d.name, "outside <VirtualHost>"))
	}
	if len(sections) == 0 {
		return refuse(0, "", "config has no <VirtualHost>")
	}
	if len(sections) > 2 {
		return refuse(sections[2].line, "<"+sections[2].name+">", "config has more than two <VirtualHost> sections")
	}
	proxied := 0
	for _, vhost := range sections {
		if !asciiEqualFold(vhost.name, "VirtualHost") {
			return refuse(vhost.line, "<"+vhost.name+">", "%s", notAllowedReason("<"+vhost.name+">", "at the top level"))
		}
		redirect, err := validateVirtualHost(vhost, policy)
		if err != nil {
			return err
		}
		if !redirect {
			proxied++
		}
	}
	if proxied != 1 {
		return refuse(0, "", "config must have exactly one proxied <VirtualHost>")
	}
	return nil
}

// argRule checks a directive's arguments (name excluded).
type argRule func(args []word, policy ManagedPolicy) bool

// vhostDirectives are the only directives allowed directly in a
// <VirtualHost>.
var vhostDirectives = map[string]argRule{
	"servername": func(a []word, p ManagedPolicy) bool { return plainExact(a, apachegen.ServerName(p.Host)) },
	// httpd takes a wildcard only here, never in ServerName.
	"serveralias": func(a []word, p ManagedPolicy) bool {
		return apachegen.IsWildcardHost(p.Host) && plainExact(a, p.Host)
	},
	// Only in a wildcard host's redirect vhost (validateVirtualHost).
	"usecanonicalname": func(a []word, p ManagedPolicy) bool {
		return apachegen.IsWildcardHost(p.Host) && plainFold(a, "off")
	},
	"sslengine": func(a []word, _ ManagedPolicy) bool { return plainFold(a, "on") },
	"sslcertificatefile": func(a []word, p ManagedPolicy) bool {
		return p.CertPath != "" && plainExact(a, p.CertPath)
	},
	"sslcertificatekeyfile": func(a []word, p ManagedPolicy) bool {
		return p.KeyPath != "" && plainExact(a, p.KeyPath)
	},
	"customlog": func(a []word, _ ManagedPolicy) bool {
		return len(a) == 2 && plainExact(a[:1], "/dev/null") && plainExact(a[1:], "common")
	},
	"loglevel":          func(a []word, _ ManagedPolicy) bool { return plainOneOf(a, proxymodel.ErrorLogLevels...) },
	"limitrequestbody":  func(a []word, _ ManagedPolicy) bool { return plainMatch(a, digitsRe) },
	"header":            headerRule(true),
	"requestheader":     headerRule(false),
	"proxypreservehost": func(a []word, _ ManagedPolicy) bool { return plainFold(a, "on", "off") },
	"rewriteengine":     func(a []word, _ ManagedPolicy) bool { return plainFold(a, "on", "off") },
	"rewritecond":       rewriteCondRule,
	"rewriterule":       rewriteRuleRule,
	"proxypass":         proxyPassRule,
	"proxypassmatch":    proxyPassMatchRule,
	"proxypassreverse":  proxyPassReverseRule,
	// Needed for https:// upstreams; it only enables TLS to the backend.
	"sslproxyengine": func(a []word, _ ManagedPolicy) bool { return plainFold(a, "on") },
	"redirect": func(a []word, p ManagedPolicy) bool {
		return !apachegen.IsWildcardHost(p.Host) && len(a) == 3 && plainFold(a[:1], "permanent", "301") && plainExact(a[1:2], "/") && plainExact(a[2:], "https://"+p.Host+"/")
	},
	"errordocument": func(a []word, p ManagedPolicy) bool {
		if p.pagePath() == "" || len(a) != 2 || !plainExact(a[1:], proxymodel.ErrorPageURI) {
			return false
		}
		for _, code := range proxymodel.ErrorPageStatuses {
			if plainExact(a[:1], strconv.Itoa(code)) {
				return true
			}
		}
		return false
	},
	"alias": func(a []word, p ManagedPolicy) bool {
		return p.pagePath() != "" && len(a) == 2 && plainExact(a[:1], proxymodel.ErrorPageURI) && plainExact(a[1:], p.pagePath())
	},
}

// locationDirectives are the only directives allowed in <Location />.
var locationDirectives = map[string]argRule{
	"authtype": func(a []word, _ ManagedPolicy) bool { return plainFold(a, "basic") },
	// httpd evaluates AuthName as an ap_expr string, so "%{file:...}" or
	// "%{ENV:...}" would send a file or variable to unauthenticated clients
	// in WWW-Authenticate. Only the realm apachegen renders is allowed.
	"authname": func(a []word, p ManagedPolicy) bool {
		want := "Restricted: " + p.Host
		return len(a) == 1 && a[0].quote == '"' && a[0].source == `"`+want+`"`
	},
	"authuserfile": func(a []word, p ManagedPolicy) bool {
		return p.AuthPath != "" && plainExact(a, p.AuthPath)
	},
	"require": requireRule,
}

// requireAllDirectives are the only directives allowed in <RequireAll>.
var requireAllDirectives = map[string]argRule{"require": requireRule}

// dangerReasons explains directives that are refused for a specific reason,
// so the operator sees why rather than only that the name is not listed.
var dangerReasons = map[string]string{
	"loadmodule":       "loads a module into the root-started server",
	"loadfile":         "loads a library into the root-started server",
	"include":          "reads another file into the config",
	"includeoptional":  "reads another file into the config",
	"errorlog":         "opens a log file or starts a program",
	"customlog":        "opens a log file or starts a program",
	"transferlog":      "opens a log file or starts a program",
	"globallog":        "opens a log file or starts a program",
	"scriptalias":      "runs programs as CGI scripts",
	"scriptaliasmatch": "runs programs as CGI scripts",
	"rewritemap":       "can run a program or read a file",
	"define":           "sets a config-time variable",
	"undefine":         "sets a config-time variable",
	"setenv":           "sets an environment variable",
	"setenvif":         "sets an environment variable",
	"setenvifnocase":   "sets an environment variable",
	"passenv":          "passes the server's environment to requests",
	"unsetenv":         "changes the environment",
	"<directory>":      "exposes a filesystem path",
	"<directorymatch>": "exposes a filesystem path",
	"<files>":          "exposes filesystem paths",
	"<filesmatch>":     "exposes filesystem paths",
	"documentroot":     "serves a filesystem path",
	"alias":            "serves a filesystem path",
	"aliasmatch":       "serves a filesystem path",
	"addhandler":       "assigns a handler that can run programs",
	"sethandler":       "assigns a handler that can run programs",
	"action":           "runs a program for requests",
	"user":             "changes the server's account",
	"group":            "changes the server's account",
	"listen":           "opens a listener for every vhost",
	"serveralias":      "claims other host names",
}

func notAllowedReason(name, scope string) string {
	if reason, ok := dangerReasons[strings.ToLower(name)]; ok {
		return "not allowed " + scope + " (" + reason + ")"
	}
	return "not allowed " + scope
}

// validateVirtualHost checks one <VirtualHost> and reports whether it is the
// port-80 redirect companion rather than the proxied vhost.
func validateVirtualHost(vhost section, policy ManagedPolicy) (bool, error) {
	if len(vhost.args) != 1 || !plain(vhost.args[0]) || (vhost.args[0].value != "*:80" && vhost.args[0].value != "*:443") {
		return false, refuse(vhost.line, "<VirtualHost>", "only *:80 and *:443 are allowed as the address")
	}
	if err := validateDirectives(vhost.directives, vhostDirectives, policy, "in <VirtualHost>"); err != nil {
		return false, err
	}
	count := map[string]int{}
	for _, d := range vhost.directives {
		count[strings.ToLower(d.name)]++
	}
	if count["servername"] != 1 {
		return false, refuse(vhost.line, "<VirtualHost>", "needs exactly one ServerName")
	}
	wildcard := apachegen.IsWildcardHost(policy.Host)
	if wildcard && count["serveralias"] != 1 {
		return false, refuse(vhost.line, "<VirtualHost>", "needs exactly one ServerAlias %s", policy.Host)
	}
	if wildcard {
		for _, d := range vhost.directives {
			if isRewriteRule(d) && wildcardRedirectRule(d.args, policy) {
				return true, validateWildcardRedirect(vhost, count)
			}
		}
		if count["usecanonicalname"] != 0 {
			return false, refuse(vhost.line, "<VirtualHost>", "UseCanonicalName is only allowed in the redirect vhost")
		}
	}
	redirect := count["redirect"] > 0
	if redirect {
		if vhost.args[0].value != "*:80" || count["redirect"] != 1 || len(vhost.sections) != 0 {
			return false, refuse(vhost.line, "<VirtualHost>", "a redirect vhost listens on *:80 and has exactly one Redirect")
		}
		for _, d := range vhost.directives {
			switch strings.ToLower(d.name) {
			case "servername", "redirect", "customlog", "loglevel":
			default:
				return false, refuse(d.line, d.name, "not allowed in a redirect vhost")
			}
		}
		return true, nil
	}
	if count["proxypass"] == 0 && count["rewriterule"] == 0 {
		return false, refuse(vhost.line, "<VirtualHost>", "the proxied vhost needs a ProxyPass or RewriteRule [P]")
	}
	locations, directories, remoteIP, pageAuth := 0, 0, 0, 0
	for _, s := range vhost.sections {
		if maintenancePageLocation(s, policy) {
			if pageAuth++; pageAuth > 1 {
				return false, refuse(s.line, "<"+s.name+">", "only one <Location %s> is allowed", proxymodel.ErrorPageURI)
			}
			if err := validateMaintenancePageLocation(s); err != nil {
				return false, err
			}
			continue
		}
		if asciiEqualFold(s.name, "IfModule") {
			if remoteIP++; remoteIP > 1 {
				return false, refuse(s.line, "<"+s.name+">", "only one <IfModule remoteip_module> is allowed")
			}
			if err := validateRemoteIP(s, policy); err != nil {
				return false, err
			}
			continue
		}
		if policy.pagePath() != "" && asciiEqualFold(s.name, "Directory") {
			if directories++; directories > 1 {
				return false, refuse(s.line, "<"+s.name+">", "only one <Directory> for the custom error page is allowed")
			}
			if err := validateErrorPageDirectory(s, policy); err != nil {
				return false, err
			}
			continue
		}
		if locations++; locations > 1 {
			return false, refuse(s.line, "<"+s.name+">", "only one <Location /> is allowed")
		}
		if err := validateLocation(s, policy); err != nil {
			return false, err
		}
	}
	if err := validateErrorPageSet(vhost, directories, count); err != nil {
		return false, err
	}
	return false, nil
}

// validateWildcardRedirect checks the port-80 redirect companion of a
// wildcard host: the redirect rule with its two switches, once each, and the
// route's logging overrides.
func validateWildcardRedirect(vhost section, count map[string]int) error {
	if vhost.args[0].value != "*:80" || len(vhost.sections) != 0 || count["rewriterule"] != 1 || count["rewriteengine"] != 1 || count["usecanonicalname"] != 1 {
		return refuse(vhost.line, "<VirtualHost>", "a redirect vhost listens on *:80 and has exactly one UseCanonicalName, RewriteEngine and RewriteRule")
	}
	for _, d := range vhost.directives {
		switch strings.ToLower(d.name) {
		case "servername", "serveralias", "usecanonicalname", "rewriterule", "customlog", "loglevel":
		case "rewriteengine":
			if !plainFold(d.args, "on") {
				return refuse(d.line, d.name, "must be on in a redirect vhost")
			}
		default:
			return refuse(d.line, d.name, "not allowed in a redirect vhost")
		}
	}
	return nil
}

// wildcardRedirectRule is the RewriteRule apachegen renders to redirect a
// wildcard host to HTTPS.
func wildcardRedirectRule(a []word, p ManagedPolicy) bool {
	return apachegen.IsWildcardHost(p.Host) && len(a) == 3 && plainExact(a[:1], apachegen.WildcardRedirectPattern) &&
		a[1].quote == 0 && a[1].source == apachegen.WildcardRedirectTarget && plainExact(a[2:], apachegen.WildcardRedirectFlags)
}

// ipOrCIDR reports whether v is an IP address or a CIDR range httpd parses.
// It refuses a /0 range and an IPv4-mapped IPv6 address, on which httpd does
// not start.
func ipOrCIDR(v string) bool {
	if addr, err := netip.ParseAddr(v); err == nil {
		return !addr.Is4In6()
	}
	p, err := netip.ParsePrefix(v)
	return err == nil && p.Bits() > 0 && !p.Addr().Is4In6()
}

// remoteIPDirectives are the only directives allowed in
// <IfModule remoteip_module>: the header that carries the visitor address and
// the proxies trusted to set it. Both only change which address httpd
// attributes the request to.
var remoteIPDirectives = map[string]argRule{
	"remoteipheader": func(a []word, _ ManagedPolicy) bool { return plainMatch(a, headerNameRe) },
	"remoteiptrustedproxy": func(a []word, _ ManagedPolicy) bool {
		if len(a) == 0 {
			return false
		}
		for _, w := range a {
			if !plainMatch([]word{w}, addressRe) || !ipOrCIDR(w.value) {
				return false
			}
		}
		return true
	},
}

// validateRemoteIP checks the <IfModule remoteip_module> section apachegen
// renders for a route's ClientIP: exactly one RemoteIPHeader, at least one
// RemoteIPTrustedProxy, nothing else.
func validateRemoteIP(s section, policy ManagedPolicy) error {
	name := "<" + s.name + ">"
	if len(s.args) != 1 || !plainExact(s.args, "remoteip_module") {
		return refuse(s.line, name, "only <IfModule remoteip_module> is allowed in <VirtualHost>")
	}
	if len(s.sections) != 0 {
		return refuse(s.sections[0].line, "<"+s.sections[0].name+">", "not allowed in <IfModule remoteip_module>")
	}
	if err := validateDirectives(s.directives, remoteIPDirectives, policy, "in <IfModule remoteip_module>"); err != nil {
		return err
	}
	headers, proxies := 0, 0
	for _, d := range s.directives {
		if strings.EqualFold(d.name, "RemoteIPHeader") {
			headers++
		} else {
			proxies++
		}
	}
	if headers != 1 || proxies == 0 {
		return refuse(s.line, name, "needs exactly one RemoteIPHeader and at least one RemoteIPTrustedProxy")
	}
	return nil
}

// validateErrorPageDirectory checks the grant apachegen renders for the
// custom error page: `<Directory <page dir>>` holding exactly one
// `<Files <page name>>` that only grants access and sets Cache-Control. It
// exposes that one file, nothing else in its directory.
func validateErrorPageDirectory(dir section, policy ManagedPolicy) error {
	if len(dir.args) != 1 || !plainExact(dir.args, path.Dir(policy.pagePath())) {
		return refuse(dir.line, "<"+dir.name+">", "only the custom error page directory is allowed")
	}
	if len(dir.directives) != 0 {
		return refuse(dir.directives[0].line, dir.directives[0].name, "not allowed in the error page <Directory>")
	}
	if len(dir.sections) != 1 {
		return refuse(dir.line, "<"+dir.name+">", "needs exactly one <Files> for the custom error page")
	}
	files := dir.sections[0]
	if !asciiEqualFold(files.name, "Files") || len(files.args) != 1 || !plainExact(files.args, path.Base(policy.pagePath())) {
		return refuse(files.line, "<"+files.name+">", "only <Files> naming the custom error page is allowed")
	}
	if len(files.sections) != 0 {
		return refuse(files.sections[0].line, "<"+files.sections[0].name+">", "not allowed in the error page <Files>")
	}
	if err := validateDirectives(files.directives, errorPageFilesDirectives, policy, "in the error page <Files>"); err != nil {
		return err
	}
	kinds := map[string]int{}
	for _, d := range files.directives {
		kind := strings.ToLower(d.name)
		if kind == "header" {
			kind += " " + strings.ToLower(d.args[2].value)
		}
		kinds[kind]++
	}
	if len(files.directives) != len(kinds) || kinds["require"] != 1 || kinds["header cache-control"] != 1 {
		return refuse(files.line, "<"+files.name+">", "needs exactly Require all granted and the Cache-Control header, and in maintenance at most the Retry-After header")
	}
	return nil
}

// errorPageFilesDirectives are the lines apachegen renders in the error page
// <Files>: the grant, Cache-Control and, for the maintenance page, its
// Retry-After date.
var errorPageFilesDirectives = map[string]argRule{
	"require": func(a []word, _ ManagedPolicy) bool {
		return len(a) == 2 && plainFold(a[:1], "all") && plainFold(a[1:], "granted")
	},
	"header": func(a []word, p ManagedPolicy) bool {
		if len(a) != 4 || !plainFold(a[:1], "always") || !plainFold(a[1:2], "set") || a[3].quote != '"' {
			return false
		}
		if plainFold(a[2:3], "Cache-Control") {
			return a[3].value == "no-store"
		}
		return p.MaintenancePagePath != "" && plainFold(a[2:3], "Retry-After") && retryAfterDate(a[3].value)
	},
}

// redirectStatusCond is `RewriteCond %{ENV:REDIRECT_STATUS} ^$`: true only
// for a client's own request, never for the ErrorDocument redirect.
func redirectStatusCond(a []word) bool {
	return len(a) == 2 && a[0].quote == 0 && a[0].source == "%{ENV:REDIRECT_STATUS}" && plainExact(a[1:], "^$")
}

// directPageRule is the rule that answers a client's own request for the
// error page URL with 404.
func directPageRule(a []word) bool {
	return len(a) == 3 && a[0].quote == 0 && a[0].source == proxymodel.ErrorPageApacheDirectPattern && plainExact(a[1:2], "-") && plainExact(a[2:], "[R=404]")
}

func isRewriteCond(d directive) bool { return strings.EqualFold(d.name, "RewriteCond") }
func isRewriteRule(d directive) bool { return strings.EqualFold(d.name, "RewriteRule") }

// validateErrorPageSet requires the custom error page's parts together:
// one ErrorDocument per status, one Alias and its <Directory> grant, the
// ProxyPass exclusion ahead of every other ProxyPass, and the 404 for a
// client's own request with RewriteEngine on. A part on its own is refused,
// so the page cannot be half-rendered or reachable from outside.
func validateErrorPageSet(vhost section, directories int, count map[string]int) error {
	documents, aliases := count["errordocument"], count["alias"]
	exclusions, guards, rules := 0, 0, 0
	for _, d := range vhost.directives {
		switch {
		case strings.EqualFold(d.name, "ProxyPass") && len(d.args) == 2 && plainExact(d.args[1:], "!"):
			exclusions++
		case isRewriteCond(d) && redirectStatusCond(d.args):
			guards++
		case isRewriteRule(d) && directPageRule(d.args):
			rules++
		}
	}
	if documents == 0 && aliases == 0 && directories == 0 && exclusions == 0 && guards == 0 && rules == 0 {
		return nil
	}
	if aliases != 1 || directories != 1 || documents != len(proxymodel.ErrorPageStatuses) || exclusions != 1 || guards != 1 || rules != 1 {
		return refuse(vhost.line, "<VirtualHost>", "a custom error page needs one ErrorDocument per status, one Alias, one <Directory>, one ProxyPass exclusion and the 404 for direct requests")
	}
	engineOn := false
	proxied := false
	for i, d := range vhost.directives {
		switch {
		case strings.EqualFold(d.name, "RewriteEngine"):
			// The last RewriteEngine wins for the whole vhost.
			engineOn = plainFold(d.args, "on")
		case strings.EqualFold(d.name, "ProxyPass") && len(d.args) == 2 && plainExact(d.args[1:], "!"):
			if proxied {
				return refuse(d.line, d.name, "the error page exclusion must come before every other ProxyPass")
			}
		case strings.EqualFold(d.name, "ProxyPass") || strings.EqualFold(d.name, "ProxyPassMatch"):
			proxied = true
		case isRewriteCond(d) && redirectStatusCond(d.args):
			if i+1 >= len(vhost.directives) || !isRewriteRule(vhost.directives[i+1]) || !directPageRule(vhost.directives[i+1].args) {
				return refuse(d.line, d.name, "must be followed by the error page's 404 rule")
			}
			if i > 0 && isRewriteCond(vhost.directives[i-1]) {
				return refuse(vhost.directives[i-1].line, vhost.directives[i-1].name, "no other condition may restrict the error page's 404 rule")
			}
		case isRewriteRule(d) && directPageRule(d.args):
			if i == 0 || !isRewriteCond(vhost.directives[i-1]) || !redirectStatusCond(vhost.directives[i-1].args) {
				return refuse(d.line, d.name, "the error page's 404 rule needs its REDIRECT_STATUS condition")
			}
		}
	}
	if !engineOn {
		return refuse(vhost.line, "<VirtualHost>", "a custom error page needs RewriteEngine On")
	}
	seen := map[string]bool{}
	for _, d := range vhost.directives {
		if strings.ToLower(d.name) == "errordocument" {
			if seen[d.args[0].value] {
				return refuse(d.line, d.name, "names a status twice")
			}
			seen[d.args[0].value] = true
		}
	}
	return nil
}

func validateLocation(location section, policy ManagedPolicy) error {
	name := "<" + location.name + ">"
	if !asciiEqualFold(location.name, "Location") {
		return refuse(location.line, name, "%s", notAllowedReason(name, "in <VirtualHost>"))
	}
	if len(location.args) != 1 || !plainExact(location.args, "/") {
		return refuse(location.line, name, "only <Location /> is allowed")
	}
	if err := validateDirectives(location.directives, locationDirectives, policy, "in <Location />"); err != nil {
		return err
	}
	if len(location.sections) > 1 {
		return refuse(location.sections[1].line, "<"+location.sections[1].name+">", "only one <RequireAll> is allowed")
	}
	for _, s := range location.sections {
		inner := "<" + s.name + ">"
		if !asciiEqualFold(s.name, "RequireAll") || len(s.args) != 0 {
			return refuse(s.line, inner, "%s", notAllowedReason(inner, "in <Location />"))
		}
		if len(s.sections) != 0 {
			return refuse(s.sections[0].line, "<"+s.sections[0].name+">", "not allowed in <RequireAll>")
		}
		if err := validateDirectives(s.directives, requireAllDirectives, policy, "in <RequireAll>"); err != nil {
			return err
		}
	}
	return nil
}

func validateDirectives(directives []directive, allowed map[string]argRule, policy ManagedPolicy, scope string) error {
	for _, d := range directives {
		rule, ok := allowed[strings.ToLower(d.name)]
		if !ok {
			return refuse(d.line, d.name, "%s", notAllowedReason(d.name, scope))
		}
		if !rule(d.args, policy) {
			return refuse(d.line, d.name, "has unsupported arguments")
		}
	}
	return nil
}

var (
	headerNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	digitsRe     = regexp.MustCompile(`^[0-9]+$`)
	addressRe    = regexp.MustCompile(`^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`)
	// partialIPv4Re is one to three octets, the shorthand Require ip reads as
	// a whole network.
	partialIPv4Re = regexp.MustCompile(`^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){0,2}\.?$`)
	secondsRe     = regexp.MustCompile(`^(connectiontimeout|timeout)=[0-9]+$`)
	condTestRe    = regexp.MustCompile(`^%\{HTTP:(Upgrade|Connection)\}$`)
	condPatRe     = regexp.MustCompile(`^=?[A-Za-z]+$`)
	upstreamRe    = regexp.MustCompile(`^(https?|wss?)://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}`)
)

// headerRule accepts `[always] set NAME VALUE` and `[always] unset NAME` for
// Header (withAlways) and the same without "always" for RequestHeader. No
// condition (env=, expr=) or extra argument is allowed.
func headerRule(withAlways bool) argRule {
	return func(a []word, _ ManagedPolicy) bool {
		if withAlways && len(a) > 0 && plainFold(a[:1], "always") {
			a = a[1:]
		}
		switch {
		case len(a) == 3 && plainFold(a[:1], "set"):
			return plainMatch(a[1:2], headerNameRe) && headerValue(a[2])
		case len(a) == 2 && plainFold(a[:1], "unset"):
			return plainMatch(a[1:], headerNameRe)
		}
		return false
	}
}

// headerValue accepts a mod_headers value that sets literal text: "%" only
// as "%%" (a lone "%" starts a format specifier such as %{NAME}e) and "\"
// only as "\\" (mod_headers resolves \n and \t), and no leading "expr=",
// which mod_headers evaluates as an expression.
func headerValue(w word) bool {
	if !quotedOrPlain(w) {
		return false
	}
	v := w.value
	for i := 0; i < len(v); i++ {
		if v[i] == '%' || v[i] == '\\' {
			if i+1 >= len(v) || v[i+1] != v[i] {
				return false
			}
			i++
		}
	}
	trimmed := strings.TrimLeft(v, ` "'`)
	return len(trimmed) < 5 || !asciiEqualFold(trimmed[:5], "expr=")
}

// rewriteCondRule accepts only the WebSocket upgrade test apachegen renders,
// its Connection-header variant, the path route exclusions and, with a
// custom error page, its exclusion from the catch-all RewriteRules.
func rewriteCondRule(a []word, p ManagedPolicy) bool {
	if routeExclusionCond(a) {
		return true
	}
	if p.pagePath() != "" && len(a) == 2 && a[0].quote == 0 && a[0].source == "%{REQUEST_URI}" && plainExact(a[1:], "!="+proxymodel.ErrorPageURI) {
		return true
	}
	if p.pagePath() != "" && redirectStatusCond(a) {
		return true
	}
	if p.MaintenancePagePath != "" && maintenanceCond(a) {
		return true
	}
	if len(a) != 2 && len(a) != 3 {
		return false
	}
	if a[0].quote != 0 || !condTestRe.MatchString(a[0].source) || !plainMatch(a[1:2], condPatRe) {
		return false
	}
	return len(a) == 2 || plainFold(a[2:], "[NC]")
}

// rewriteRuleRule accepts `RewriteRule PATTERN UPSTREAM-URL [FLAGS]` that
// proxies to an http(s) or ws(s) upstream. The flags must include P and may
// only add L, NC, QSA or NE: H= and T= set a handler that can run programs,
// E= sets environment variables.
func rewriteRuleRule(a []word, p ManagedPolicy) bool {
	if wildcardRedirectRule(a, p) {
		return true
	}
	if p.pagePath() != "" && directPageRule(a) {
		return true
	}
	if p.MaintenancePagePath != "" && maintenanceRule(a) {
		return true
	}
	if len(a) != 3 || !rewritePattern(a[0]) || !upstreamURL(a[1], true) || !plain(a[2]) {
		return false
	}
	flags := a[2].value
	if len(flags) < 3 || flags[0] != '[' || flags[len(flags)-1] != ']' {
		return false
	}
	proxy := false
	for _, f := range strings.Split(flags[1:len(flags)-1], ",") {
		switch strings.ToUpper(f) {
		case "P":
			proxy = true
		case "L", "NC", "QSA", "NE":
		default:
			return false
		}
	}
	return proxy
}

// proxyPassRule accepts `ProxyPass / URL [connectiontimeout=N] [timeout=N]`
// with an http(s) upstream. unix:, fcgi:, ajp: and balancer: targets are
// refused. With a custom error page it also accepts the exclusion
// `ProxyPass <ErrorPageURI> !`.
func proxyPassRule(a []word, p ManagedPolicy) bool {
	if p.pagePath() != "" && len(a) == 2 && plainExact(a[:1], proxymodel.ErrorPageURI) && plainExact(a[1:], "!") {
		return true
	}
	if len(a) < 2 || len(a) > 4 || !plainExact(a[:1], "/") || !upstreamURL(a[1], false) {
		return false
	}
	return timeoutParams(a[2:])
}

// requireRule accepts the authorization forms apachegen renders: valid-user,
// all granted/denied, and (not) ip with address or CIDR arguments.
func requireRule(a []word, _ ManagedPolicy) bool {
	switch {
	case len(a) == 1:
		return plainFold(a, "valid-user")
	case len(a) == 2 && plainFold(a[:1], "all"):
		return plainFold(a[1:], "granted", "denied")
	}
	if len(a) >= 2 && plainFold(a[:1], "not") {
		a = a[1:]
	}
	if len(a) < 2 || !plainFold(a[:1], "ip") {
		return false
	}
	for _, ip := range a[1:] {
		if !plainMatch([]word{ip}, addressRe) || !requireNetwork(ip.value) {
			return false
		}
	}
	return true
}

// requireNetwork accepts what ipOrCIDR does, plus the partial addresses
// (such as 10.1) Require ip also takes.
func requireNetwork(v string) bool {
	return ipOrCIDR(v) || partialIPv4Re.MatchString(v)
}

// upstreamURL accepts an http(s) URL (or ws(s) when ws is set) with a host
// and port, followed by an optional path without quotes, backslashes,
// braces or "%{" (a server variable lookup).
func upstreamURL(w word, ws bool) bool {
	if !plain(w) || strings.Contains(w.value, "%{") {
		return false
	}
	m := upstreamRe.FindStringSubmatch(w.value)
	if len(m) < 2 || (!ws && strings.HasPrefix(m[1], "ws")) {
		return false
	}
	rest := w.value[len(m[0]):]
	return rest == "" || rest[0] == '/'
}

// rewritePattern accepts an unquoted regex in which a backslash only escapes
// a regex metacharacter (the form apachegen's regexpEscape produces).
func rewritePattern(w word) bool {
	if w.quote != 0 || w.source == "" {
		return false
	}
	s := w.source
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) || strings.IndexByte(`.+*?()|[]{}^$`, s[i+1]) < 0 {
				return false
			}
			i++
			continue
		}
		if c <= ' ' || c == 0x7f || strings.IndexByte("\"'#{}%", c) >= 0 {
			return false
		}
	}
	return true
}

// plainText reports whether s is non-empty and has no character httpd's
// tokenizer treats specially: whitespace, quotes, backslash, '#', '<', '>',
// braces or '%'.
func plainText(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f || strings.IndexByte("\"'\\#<>{}%", c) >= 0 {
			return false
		}
	}
	return true
}

func plain(w word) bool { return w.quote == 0 && plainText(w.source) }

// quotedOrPlain accepts a plain word or a double-quoted word whose only
// escapes are \" and \\ and that has no control characters.
func quotedOrPlain(w word) bool {
	switch w.quote {
	case 0:
		return plain(w)
	case '"':
		inner := w.source[1 : len(w.source)-1]
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if (c < ' ' && c != '\t') || c == 0x7f {
				return false
			}
			if c == '\\' {
				if i+1 >= len(inner) || (inner[i+1] != '"' && inner[i+1] != '\\') {
					return false
				}
				i++
			}
		}
		return true
	}
	return false
}

func plainExact(args []word, want string) bool {
	return len(args) == 1 && plain(args[0]) && args[0].value == want
}

func plainOneOf(args []word, options ...string) bool {
	if len(args) != 1 || !plain(args[0]) {
		return false
	}
	for _, o := range options {
		if args[0].value == o {
			return true
		}
	}
	return false
}

// plainFold is plainOneOf with httpd's case-insensitive keyword matching.
func plainFold(args []word, options ...string) bool {
	if len(args) != 1 || !plain(args[0]) {
		return false
	}
	for _, o := range options {
		if asciiEqualFold(args[0].value, o) {
			return true
		}
	}
	return false
}

func plainMatch(args []word, re *regexp.Regexp) bool {
	return len(args) == 1 && plain(args[0]) && re.MatchString(args[0].value)
}

// asciiEqualFold compares like httpd's strcasecmp: ASCII letters only, so a
// Unicode case folding (such as "ſ" for "s") never makes two words equal.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
