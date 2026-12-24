//go:build integration

package apachegen

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const wildcardMainConf = `ServerRoot "/usr/local/apache2"
Listen 80
Listen 443
Listen 127.0.0.1:8081
Listen 127.0.0.1:8082
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule alias_module modules/mod_alias.so
LoadModule headers_module modules/mod_headers.so
LoadModule rewrite_module modules/mod_rewrite.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
LoadModule ssl_module modules/mod_ssl.so
User daemon
Group daemon
ServerName main.invalid
ErrorLog /proc/self/fd/2
<VirtualHost 127.0.0.1:8081>
    ErrorDocument 410 "wildcard"
    RewriteEngine On
    RewriteRule ^ - [R=410,L]
</VirtualHost>
<VirtualHost 127.0.0.1:8082>
    ErrorDocument 410 "exact"
    RewriteEngine On
    RewriteRule ^ - [R=410,L]
</VirtualHost>
IncludeOptional /vhosts/*.conf
`

// TestIntegration_httpdServesWildcardsAndEveryAddressRanges loads rendered
// vhosts the way a host does, one managed file per route from one directory:
// httpd accepts them, a host with its own vhost and a deeper wildcard win over
// the shallower wildcard, the HTTPS redirect goes to the requested name, and
// the /0 and IPv4-mapped list entries decide as written.
func TestIntegration_httpdServesWildcardsAndEveryAddressRanges(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "apachegen-wildcard-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	vhosts := filepath.Join(dir, "vhosts")
	for _, d := range []string{dir, vhosts} {
		_ = os.Mkdir(d, 0o755)
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	certPath, keyPath := writeSelfSignedCert(t, dir)
	add := func(host string, port int, mutate func(*proxymodel.Route)) {
		route := proxymodel.Route{Host: host, Upstream: proxymodel.Upstream{Addr: "127.0.0.1", Port: port}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}}
		if mutate != nil {
			mutate(&route)
		}
		res, err := Render(Input{Route: route, CertPath: certPath, KeyPath: keyPath})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(vhosts, "nurproxy-"+helperprotocol.ManagedApacheVhostKey(host)+".conf"), res.VHost)
	}
	lists := func(allow, block []string) func(*proxymodel.Route) {
		return func(r *proxymodel.Route) { r.IPAllowlist, r.IPBlocklist = allow, block }
	}
	add("*.example.com", 8081, nil)
	add("app.example.com", 8082, nil)
	add("*.sub.example.com", 8082, nil)
	add("*.example.net", 8081, func(r *proxymodel.Route) {
		r.TLS = proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyCentral}
		r.ForceHTTPS = true
	})
	add("allow4.example.org", 8082, lists([]string{"0.0.0.0/0"}, nil))
	add("allow6.example.org", 8082, lists([]string{"::/0"}, nil))
	add("block4.example.org", 8082, lists(nil, []string{"0.0.0.0/0"}))
	add("mapped.example.org", 8082, lists([]string{"::ffff:127.0.0.1"}, nil))
	add("maint.example.org", 8082, func(r *proxymodel.Route) {
		r.Maintenance = &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("x"), Allow: []string{"0.0.0.0/0", "::ffff:192.0.2.1"}}
	})
	add("maint6.example.org", 8082, func(r *proxymodel.Route) {
		r.Maintenance = &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("x"), Allow: []string{"::/0"}}
	})
	writeFile(t, filepath.Join(dir, "httpd.conf"), wildcardMainConf)

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--network", "none",
		"-v", dir+":"+dir+":ro", "-v", vhosts+":/vhosts:ro", "--entrypoint", "sleep", httpdImage, "120").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })
	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", container}, args...)...).CombinedOutput()
		return string(out), err
	}
	conf := filepath.Join(dir, "httpd.conf")
	if out, err := run("httpd", "-t", "-f", conf); err != nil || !strings.Contains(out, "Syntax OK") {
		t.Fatalf("httpd -t: %v\n%s", err, out)
	}
	if out, err := run("httpd", "-f", conf); err != nil {
		t.Fatalf("starting httpd: %v\n%s", err, out)
	}
	// nc talks from inside the container, which has no network.
	get := func(addr, host, target string) string {
		out, _ := run("sh", "-c", `(printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$2" "$1"; sleep 0.3) | nc "$0" 80`, addr, host, target)
		return out
	}
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(get("127.0.0.1", "app.example.com", "/"), "HTTP/1.1") {
		if time.Now().After(deadline) {
			t.Fatal("httpd did not start serving")
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, tt := range []struct{ name, addr, host, target, want string }{
		{"wildcard serves a name", "127.0.0.1", "x.example.com", "/", "\r\n\r\nwildcard"},
		{"exact host wins", "127.0.0.1", "app.example.com", "/", "\r\n\r\nexact"},
		{"deeper wildcard wins", "127.0.0.1", "x.sub.example.com", "/", "\r\n\r\nexact"},
		{"redirect to the requested name", "127.0.0.1", "x.example.net:80", "/a%20b?q=1", "Location: https://x.example.net/a%20b?q=1\r\n"},
		{"allow 0.0.0.0/0, IPv4", "127.0.0.1", "allow4.example.org", "/", "\r\n\r\nexact"},
		{"allow 0.0.0.0/0, IPv6", "::1", "allow4.example.org", "/", "403 Forbidden"},
		{"allow ::/0, IPv4", "127.0.0.1", "allow6.example.org", "/", "403 Forbidden"},
		{"allow ::/0, IPv6", "::1", "allow6.example.org", "/", "\r\n\r\nexact"},
		{"block 0.0.0.0/0, IPv4", "127.0.0.1", "block4.example.org", "/", "403 Forbidden"},
		{"block 0.0.0.0/0, IPv6", "::1", "block4.example.org", "/", "\r\n\r\nexact"},
		{"allow a mapped address", "127.0.0.1", "mapped.example.org", "/", "\r\n\r\nexact"},
		{"maintenance lets 0.0.0.0/0 through", "127.0.0.1", "maint.example.org", "/", "\r\n\r\nexact"},
		{"maintenance answers IPv6", "::1", "maint.example.org", "/", "503 Service Unavailable"},
		{"maintenance with ::/0 answers IPv4", "127.0.0.1", "maint6.example.org", "/", "503 Service Unavailable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.addr == "::1" {
				if _, err := run("sh", "-c", "grep -q 00000000000000000000000000000001 /proc/net/if_inet6"); err != nil {
					t.Skip("container has no IPv6 loopback")
				}
			}
			if got := get(tt.addr, tt.host, tt.target); !strings.Contains(got, tt.want) {
				t.Fatalf("answer lacks %q:\n%s", tt.want, got)
			}
		})
	}
}
