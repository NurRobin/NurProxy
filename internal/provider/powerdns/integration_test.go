//go:build integration

package powerdns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
)

const (
	powerDNSImage = "powerdns/pdns-auth-49:4.9.20"
	testZone      = "pdns.test"
)

// TestIntegration_PowerDNSAPI runs the provider against a real PowerDNS
// Authoritative with the HTTP API on, set up the way wiki/powerdns.md says.
// The container runs unprivileged and publishes the API on loopback only.
func TestIntegration_PowerDNSAPI(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	key := hex.EncodeToString(b)

	out, err := exec.Command("docker", "run", "-d", "--rm", "-p", "127.0.0.1::8081/tcp", powerDNSImage,
		"--api=yes", "--api-key="+key, "--webserver=yes", "--webserver-address=0.0.0.0",
		"--webserver-port=8081", "--webserver-allow-from=0.0.0.0/0,::/0",
		"--zone-cache-refresh-interval=0").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	portOut, err := exec.Command("docker", "port", id, "8081/tcp").Output()
	if err != nil {
		t.Fatalf("docker port: %v", err)
	}
	apiURL := "http://" + strings.TrimSpace(strings.Split(string(portOut), "\n")[0])
	if out, err := exec.Command("docker", "exec", id, "pdnsutil", "create-zone", testZone, "ns1."+testZone).CombinedOutput(); err != nil {
		t.Fatalf("pdnsutil create-zone: %v\n%s", err, out)
	}

	cfg := func(extra map[string]string) json.RawMessage {
		m := map[string]string{"api_url": apiURL, "api_key": key}
		for k, v := range extra {
			m[k] = v
		}
		raw, _ := json.Marshal(m)
		return raw
	}
	p := &Provider{client: &http.Client{Timeout: 10 * time.Second}}
	ctx := context.Background()
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := p.ValidateConfig(ctx, cfg(nil))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("API never came up: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}

	if err := p.ValidateConfig(ctx, cfg(map[string]string{"api_key": "wrong"})); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong key: %v", err)
	}
	zones, err := p.ListZones(ctx, cfg(nil))
	if err != nil || len(zones) != 1 || zones[0].ID != testZone+"." || zones[0].Name != testZone {
		t.Fatalf("ListZones = %+v, %v", zones, err)
	}
	zoneCfg := cfg(map[string]string{"zone_id": zones[0].ID})
	providertest.Run(t, p, providertest.Options{Config: zoneCfg, Zone: testZone, CNAMEConflict: true})

	t.Run("TXT and CNAME read back as written", func(t *testing.T) {
		for _, rec := range []provider.Record{
			{Type: "TXT", Name: "_acme-challenge.txt." + testZone, Content: `with "quotes" and a \ backslash`, TTL: 120},
			{Type: "CNAME", Name: "www." + testZone, Content: "edge." + testZone},
			{Type: "AAAA", Name: "v6." + testZone, Content: "2001:0db8::0001"},
		} {
			id, err := p.CreateRecord(ctx, zoneCfg, rec)
			if err != nil {
				t.Fatalf("CreateRecord %s: %v", rec.Type, err)
			}
			got, err := p.GetRecord(ctx, zoneCfg, id)
			if err != nil {
				t.Fatalf("GetRecord %s: %v", rec.Type, err)
			}
			recs, err := p.ListRecords(ctx, zoneCfg, rec.Name, rec.Type)
			if err != nil || len(recs) != 1 || recs[0].ID != id || recs[0].Content != got.Content {
				t.Errorf("ListRecords %s = %+v, %v; want ID %s", rec.Type, recs, err, id)
			}
			if err := p.DeleteRecord(ctx, zoneCfg, id); err != nil {
				t.Errorf("DeleteRecord %s: %v", rec.Type, err)
			}
		}
	})
	t.Run("missing zone", func(t *testing.T) {
		_, err := p.CreateRecord(ctx, cfg(map[string]string{"zone_id": "absent.test."}), provider.Record{Type: "A", Name: "a.absent.test", Content: "192.0.2.1"})
		if err == nil || !strings.Contains(err.Error(), "zone-cache-refresh-interval") {
			t.Errorf("err = %v", err)
		}
	})
}
