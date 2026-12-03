//go:build integration

package rfc2136

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
	"github.com/NurRobin/NurProxy/internal/provider/rfc2136/rfc2136test"
)

// The servers the integration tests run. Both run as an unprivileged user,
// listen on port 5300 in the container and are published on loopback only.
const (
	powerDNSImage = "powerdns/pdns-auth-49:4.9.20"
	bindImage     = "internetsystemsconsortium/bind9:9.20"
	testZone      = "rfc.test"
)

func needDocker(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
}

// runContainer starts a detached container and returns its ID and the
// loopback address its port 5300 is published on.
func runContainer(t *testing.T, args ...string) (string, string) {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"run", "-d", "--rm", "-p", "127.0.0.1::5300/tcp"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	portOut, err := exec.Command("docker", "port", id, "5300/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	addr := strings.TrimSpace(strings.Split(string(portOut), "\n")[0])
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatalf("docker port gave %q", addr)
	}
	return id, addr
}

// TestIntegration_PowerDNS runs against PowerDNS Authoritative set up the way
// wiki/rfc2136.md says: dnsupdate=yes, the key imported with pdnsutil,
// TSIG-ALLOW-DNSUPDATE and ALLOW-DNSUPDATE-FROM set on the zone.
func TestIntegration_PowerDNS(t *testing.T) {
	needDocker(t)
	secret := rfc2136test.NewSecret()
	id, addr := runContainer(t, powerDNSImage, "--local-port=5300", "--dnsupdate=yes",
		// Without the zone cache the zone created below is served at once
		// instead of after the next cache refresh.
		"--zone-cache-refresh-interval=0")
	pdnsutil := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("docker", append([]string{"exec", id, "pdnsutil"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("pdnsutil %s: %v\n%s", args[0], err, out)
		}
	}
	pdnsutil("create-zone", testZone, "ns1."+testZone)
	pdnsutil("import-tsig-key", "nurproxy", "hmac-sha256", secret)
	pdnsutil("import-tsig-key", "reader", "hmac-sha256", secret)
	pdnsutil("set-meta", testZone, "TSIG-ALLOW-DNSUPDATE", "nurproxy")
	// Updates arrive from the Docker bridge, not from loopback.
	pdnsutil("set-meta", testZone, "ALLOW-DNSUPDATE-FROM", "0.0.0.0/0", "::/0")

	// PowerDNS answers every key problem on an update with a bare REFUSED
	// and does not check signatures on queries.
	runServerChecks(t, addr, secret, serverBehaviour{
		wrongSecret: "REFUSED", unknownKey: "REFUSED", probeChecksKey: false,
	})
}

// TestIntegration_BIND runs against BIND 9 with the named.conf snippet from
// wiki/rfc2136.md.
func TestIntegration_BIND(t *testing.T) {
	needDocker(t)
	secret := rfc2136test.NewSecret()
	dir, err := os.MkdirTemp("", "rfc2136-bind-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	// named runs as the image's bind user and writes the journal next to the
	// zone file.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf(`options {
	directory "/work";
	listen-on port 5300 { any; };
	listen-on-v6 { none; };
	pid-file none;
	recursion no;
	dnssec-validation no;
};
key "nurproxy" { algorithm hmac-sha256; secret "%[1]s"; };
key "reader" { algorithm hmac-sha256; secret "%[1]s"; };
zone "%[2]s" {
	type primary;
	file "/work/%[2]s.zone";
	update-policy { grant nurproxy zonesub ANY; };
};
`, secret, testZone)
	zoneFile := "$TTL 300\n@ SOA ns1 hostmaster 1 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.53\n"
	for name, body := range map[string]string{"named.conf": conf, testZone + ".zone": zoneFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	_, addr := runContainer(t, "--user", "53:53", "-v", dir+":/work", "--entrypoint", "/usr/sbin/named",
		bindImage, "-g", "-c", "/work/named.conf")
	runServerChecks(t, addr, secret, serverBehaviour{
		wrongSecret: "BADSIG", unknownKey: "BADKEY", probeChecksKey: true,
	})
}

// serverBehaviour is what differs between servers.
type serverBehaviour struct {
	// wrongSecret and unknownKey are the codes an update with such a key gets.
	wrongSecret, unknownKey string
	// probeChecksKey says the server checks signatures on queries, so "Test"
	// without a zone already catches a wrong secret.
	probeChecksKey bool
}

func runServerChecks(t *testing.T, addr, secret string, want serverBehaviour) {
	t.Helper()
	waitForServer(t, addr, testZone)
	cfg := func(key, sec string, withZone bool) json.RawMessage {
		m := map[string]string{"server": addr, "tsig_key_name": key, "tsig_secret": sec}
		if withZone {
			m["zone_id"] = testZone
		}
		raw, _ := json.Marshal(m)
		return raw
	}
	p := New()
	ctx := context.Background()
	wrong := rfc2136test.NewSecret()

	t.Run("contract", func(t *testing.T) {
		providertest.Run(t, p, providertest.Options{Config: cfg("nurproxy", secret, true), Zone: testZone, CNAMEConflict: true})
	})
	t.Run("validate writes and removes the check record", func(t *testing.T) {
		if err := p.ValidateConfig(ctx, cfg("nurproxy", secret, true)); err != nil {
			t.Fatal(err)
		}
		recs, err := p.ListRecords(ctx, cfg("nurproxy", secret, true), checkLabel+"."+testZone, "")
		if err != nil || len(recs) != 0 {
			t.Fatalf("check record: %+v, %v", recs, err)
		}
	})
	t.Run("probe without zone", func(t *testing.T) {
		if err := p.ValidateConfig(ctx, cfg("nurproxy", secret, false)); err != nil {
			t.Fatalf("right secret: %v", err)
		}
		err := p.ValidateConfig(ctx, cfg("nurproxy", wrong, false))
		if want.probeChecksKey && (err == nil || !strings.Contains(err.Error(), "BADSIG")) {
			t.Errorf("wrong secret: err = %v, want BADSIG", err)
		}
	})
	for _, tt := range []struct {
		name, key, secret, want string
	}{
		{"wrong secret", "nurproxy", wrong, want.wrongSecret},
		{"unknown key", "nobody", secret, want.unknownKey},
		{"key without update rights", "reader", secret, "REFUSED"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := p.CreateRecord(ctx, cfg(tt.key, tt.secret, true), provider.Record{Type: "A", Name: "x." + testZone, Content: "192.0.2.1"})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %s", err, tt.want)
			}
			if tt.want == "REFUSED" && !strings.Contains(err.Error(), "secret") {
				t.Errorf("a REFUSED must name the secret as a possible cause: %v", err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), wrong) {
				t.Errorf("error contains a secret: %v", err)
			}
		})
	}
}

// waitForServer waits until the server answers SOA for the zone over TCP.
func waitForServer(t *testing.T, addr, zone string) {
	t.Helper()
	c := &dns.Client{Net: "tcp", Timeout: time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(zone), dns.TypeSOA)
	var last error
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		r, _, err := c.Exchange(m, addr)
		if err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
			return
		}
		last = err
		if err == nil {
			last = fmt.Errorf("rcode %s, %d answers", dns.RcodeToString[r.Rcode], len(r.Answer))
		}
	}
	t.Fatalf("server at %s did not answer: %v", addr, last)
}
