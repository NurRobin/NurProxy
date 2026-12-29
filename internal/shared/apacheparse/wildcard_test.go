package apacheparse

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func wildcardVHosts(t *testing.T) string {
	t.Helper()
	res, err := apachegen.Render(apachegen.Input{CertPath: testCert, KeyPath: testKey, Route: proxymodel.Route{
		Host: "*.example.com", ForceHTTPS: true, AccessLog: proxymodel.AccessLogOff, ErrorLogLevel: "crit",
		Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyCentral},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return res.VHost
}

func TestValidateManagedWildcardHost(t *testing.T) {
	generated := wildcardVHosts(t)
	edit := func(old, new string) string {
		if !strings.Contains(generated, old) {
			t.Fatalf("generated config lacks %q:\n%s", old, generated)
		}
		return strings.Replace(generated, old, new, 1)
	}
	tests := []struct {
		name, content string
		ok            bool
	}{
		{"generated", generated, true},
		{"wildcard as ServerName", edit("ServerName _wildcard.example.com", "ServerName *.example.com"), false},
		{"other alias", edit("ServerAlias *.example.com", "ServerAlias *.example.org"), false},
		{"extra alias", edit("ServerAlias *.example.com\n", "ServerAlias *.example.com\n    ServerAlias *.example.com\n"), false},
		{"no alias", edit("    ServerAlias *.example.com\n", ""), false},
		{"redirect elsewhere", edit("https://%{SERVER_NAME}%{REQUEST_URI}", "https://evil.example.org/"), false},
		{"redirect to a file lookup", edit("%{REQUEST_URI}", "%{LA-U:REQUEST_FILENAME}"), false},
		{"redirect without canonical switch", edit("    UseCanonicalName Off\n", ""), false},
		{"redirect engine off", edit("RewriteEngine On", "RewriteEngine Off"), false},
		{"redirect vhost also proxies", edit("[R=301,L]\n", "[R=301,L]\n    ProxyPass / http://10.0.0.4:8080/\n"), false},
		{"redirect on 443", edit("<VirtualHost *:80>", "<VirtualHost *:443>"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := testPolicy
			policy.Host = "*.example.com"
			if err := ValidateManaged(tt.content, policy); (err == nil) != tt.ok {
				t.Fatalf("ValidateManaged() = %v, want ok=%v\n%s", err, tt.ok, tt.content)
			}
		})
	}
	if err := ValidateManaged(strings.Replace(proxiedVHost, "%s", "    ServerAlias *.example.com", 1), testPolicy); err == nil {
		t.Fatal("ServerAlias admitted for a plain host")
	}
}

// TestValidateManagedRefusesNetworksHTTPDRefuses: one such line in a raw
// config fails the config test of every vhost on the host.
func TestValidateManagedRefusesNetworksHTTPDRefuses(t *testing.T) {
	for network, ok := range map[string]bool{
		"10.0.0.0/8": true, "10.1": true, "2001:db8::/32": true, "0.0.0.0/1": true,
		"0.0.0.0/0": false, "::/0": false, "::ffff:1.2.3.4": false, "::ffff:1.2.3.0/120": false, "999.1.1.1": false, "10.0.0.0/33": false,
	} {
		vhost := strings.Replace(proxiedVHost, "%s", "    <Location />\n        Require ip "+network+"\n    </Location>", 1)
		if err := ValidateManaged(vhost, testPolicy); (err == nil) != ok {
			t.Errorf("Require ip %s: %v, want ok=%v", network, err, ok)
		}
	}
}
