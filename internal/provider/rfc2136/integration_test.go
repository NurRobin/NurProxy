//go:build integration

package rfc2136

import (
	"context"
	"encoding/json"
	"errors"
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

// The servers the integration tests run. They run as an unprivileged user,
// listen on port 5300 in the container and are published on loopback only.
const (
	powerDNSImage = "powerdns/pdns-auth-49:4.9.20"
	bindImage     = "internetsystemsconsortium/bind9:9.20"
	knotImage     = "cznic/knot:v3.6.3"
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
	// Only stdout: pulling a missing image writes its progress to stderr.
	var stderr strings.Builder
	run := exec.Command("docker", append([]string{"run", "-d", "-p", "127.0.0.1::5300/tcp"}, args...)...)
	run.Stderr = &stderr
	out, err := run.Output()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, stderr.String())
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", id).Run() })
	portOut, err := exec.Command("docker", "port", id, "5300/tcp").Output()
	if err != nil { // the container is gone, its log says why
		logs, _ := exec.Command("docker", "logs", id).CombinedOutput()
		t.Fatalf("docker port: %v\n%s", err, logs)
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
		wrongSecret: "REFUSED", unknownKey: "REFUSED", noRights: "REFUSED", probeChecksKey: false,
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
key "narrow" { algorithm hmac-sha256; secret "%[1]s"; };
zone "%[2]s" {
	type primary;
	file "/work/%[2]s.zone";
	update-policy { grant nurproxy zonesub ANY; grant narrow zonesub A AAAA CNAME TXT; };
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
		wrongSecret: "BADSIG", unknownKey: "BADKEY", noRights: "REFUSED", probeChecksKey: true,
	})
	t.Run("narrow update policy", func(t *testing.T) {
		ctx, p := context.Background(), New()
		raw := func(key string) json.RawMessage {
			b, _ := json.Marshal(map[string]string{"server": addr, "tsig_key_name": key, "tsig_secret": secret, "zone_id": testZone})
			return b
		}
		c, err := withZone(raw("nurproxy"))
		if err != nil {
			t.Fatal(err)
		}
		add := c.update()
		for _, d := range []string{"A 192.0.2.1", `TXT "v=spf1 -all"`, "MX 10 mx.example.net."} {
			rr, err := dns.NewRR("narrow." + testZone + ". 300 IN " + d)
			if err != nil {
				t.Fatal(err)
			}
			add.Insert([]dns.RR{rr})
		}
		if _, err := p.exchange(ctx, c, add, kindUpdate); err != nil {
			t.Fatal(err)
		}
		recs, err := p.ListRecords(ctx, raw("narrow"), "narrow."+testZone, "")
		if err != nil || len(recs) != 3 {
			t.Fatalf("ListRecords = %+v, %v, want 3 records", recs, err)
		}
		for _, r := range recs {
			err := p.DeleteRecord(ctx, raw("narrow"), r.ID)
			if r.Type == "MX" && (err == nil || !strings.Contains(err.Error(), "REFUSED")) {
				t.Errorf("delete MX = %v, want REFUSED", err)
			}
			if r.Type != "MX" && err != nil {
				t.Errorf("delete %s: %v", r.Type, err)
			}
		}
	})
}

// TestIntegration_Knot runs against Knot DNS with the snippet from
// wiki/rfc2136.md.
func TestIntegration_Knot(t *testing.T) {
	needDocker(t)
	secret := rfc2136test.NewSecret()
	conf := fmt.Sprintf(`server:
    listen: 0.0.0.0@5300
    rundir: /tmp
database:
    storage: /tmp
key:
  - id: nurproxy
    algorithm: hmac-sha256
    secret: %[1]s
  - id: reader
    algorithm: hmac-sha256
    secret: %[1]s
acl:
  - id: nurproxy_update
    key: nurproxy
    action: update
zone:
  - domain: %[2]s
    storage: /tmp
    file: %[2]s.zone
    acl: nurproxy_update
`, secret, testZone)
	zoneFile := "$TTL 300\n@ SOA ns1 hostmaster 1 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.53\n"
	script := fmt.Sprintf("printf '%%s' \"$CONF\" > /tmp/knot.conf; printf '%%s' \"$ZONE\" > /tmp/%s.zone; exec knotd -c /tmp/knot.conf", testZone)
	_, addr := runContainer(t, "--user", "53:53", "-e", "CONF="+conf, "-e", "ZONE="+zoneFile, "--entrypoint", "/bin/sh",
		knotImage, "-c", script)
	// Knot answers an update whose key no ACL names with a plain NOTAUTH, and
	// a query outside its zones without looking at the key.
	runServerChecks(t, addr, secret, serverBehaviour{
		wrongSecret: "BADSIG", unknownKey: "NOTAUTH", noRights: "NOTAUTH", probeChecksKey: false,
	})
}

// serverBehaviour is what differs between servers.
type serverBehaviour struct {
	// wrongSecret and unknownKey are the codes an update with such a key gets.
	wrongSecret, unknownKey string
	// noRights is the code for a known key that may not update.
	noRights string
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
	t.Run("wildcard answers are not records", func(t *testing.T) {
		c := cfg("nurproxy", secret, true)
		id, err := p.CreateRecord(ctx, c, provider.Record{Type: "CNAME", Name: "*." + testZone, Content: "edge1.example.net"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.DeleteRecord(ctx, c, id) })
		for _, typ := range []string{"", "CNAME"} {
			if recs, err := p.ListRecords(ctx, c, "app."+testZone, typ); err != nil || len(recs) != 0 {
				t.Errorf("free name, type %q: %+v, %v", typ, recs, err)
			}
			if recs, err := p.ListRecords(ctx, c, "*."+testZone, typ); err != nil || len(recs) != 1 {
				t.Errorf("wildcard itself, type %q: %+v, %v", typ, recs, err)
			}
		}
		own, err := p.CreateRecord(ctx, c, provider.Record{Type: "CNAME", Name: "app." + testZone, Content: "edge1.example.net"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.GetRecord(ctx, c, own); err != nil {
			t.Errorf("own record beside the wildcard: %v", err)
		}
		if err := p.DeleteRecord(ctx, c, own); err != nil {
			t.Error(err)
		}
	})
	t.Run("foreign records are listed and deleted", func(t *testing.T) {
		raw := cfg("nurproxy", secret, true)
		c, err := withZone(raw)
		if err != nil {
			t.Fatal(err)
		}
		add := c.update()
		name := "mail." + testZone
		data := []string{"A 192.0.2.1", "MX 10 Mx.example.net.", `CAA 0 issue "ca.example.net"`,
			"SRV 1 2 443 host.example.net.", `HTTPS 1 . alpn="h2,h3"`, `TXT "v=DKIM1; " "p=a;b\"c"`}
		for _, d := range data {
			rr, err := dns.NewRR(name + ". 300 IN " + d)
			if err != nil {
				t.Fatal(err)
			}
			add.Insert([]dns.RR{rr})
		}
		if _, err := p.exchange(ctx, c, add, kindUpdate); err != nil {
			t.Fatal(err)
		}
		recs, err := p.ListRecords(ctx, raw, name, "")
		if err != nil || len(recs) != len(data) {
			t.Fatalf("ListRecords = %+v, %v, want %d records", recs, err, len(data))
		}
		for _, r := range recs {
			if err := p.DeleteRecord(ctx, raw, r.ID); err != nil {
				t.Errorf("delete %s: %v", r.Type, err)
			}
		}
		id, err := p.CreateRecord(ctx, raw, provider.Record{Type: "CNAME", Name: name, Content: "edge1." + testZone})
		if err != nil {
			t.Fatalf("the name is not free: %v", err)
		}
		if err := p.DeleteRecord(ctx, raw, id); err != nil {
			t.Error(err)
		}
	})
	t.Run("glue at a delegated name is not missed", func(t *testing.T) {
		raw := cfg("nurproxy", secret, true)
		c, err := withZone(raw)
		if err != nil {
			t.Fatal(err)
		}
		name := "sub." + testZone
		var rrs []dns.RR
		for _, d := range []string{"NS " + name + ".", "A 192.0.2.9"} {
			rr, err := dns.NewRR(name + ". 300 IN " + d)
			if err != nil {
				t.Fatal(err)
			}
			rrs = append(rrs, rr)
		}
		add, del := c.update(), c.update()
		add.Insert(rrs)
		del.RemoveName(rrs[:1])
		if _, err := p.exchange(ctx, c, add, kindUpdate); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = p.exchange(ctx, c, del, kindUpdate) })
		recs, err := p.ListRecords(ctx, raw, name, "")
		t.Logf("%+v, %v", recs, err)
		if errors.Is(err, provider.ErrUnreadableRecords) {
			return // the server answers with the delegation only
		}
		if err != nil || len(recs) != 2 {
			t.Errorf("ListRecords = %+v, %v, want NS and A or ErrUnreadableRecords", recs, err)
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
		{"key without update rights", "reader", secret, want.noRights},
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
