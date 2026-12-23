package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// TestCheckDomainTunnel: the exported check refuses what the REST domain
// endpoints refuse on a tunnel edge, with the same codes, and leaves domains
// of anchored agents alone.
func TestCheckDomainTunnel(t *testing.T) {
	srv, database, _, _, _ := tunnelTopology(t)
	if _, err := database.AssignAgentTunnel("agent-2", "tp-1"); err != nil {
		t.Fatal(err)
	}
	no := false
	tests := []struct {
		name      string
		dom       models.Domain
		zoneCheck bool
		failMode  string
		code      string
		warn      string
	}{
		{name: "wildcard", dom: models.Domain{Subdomain: "*", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto}, code: "tunnel_wildcard_unsupported"},
		{name: "force https without tls", dom: models.Domain{Subdomain: "plain", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeOff, ForceHTTPS: true}, code: "tunnel_force_https_without_tls"},
		{name: "dns only", dom: models.Domain{Subdomain: "dnsonly", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto, Proxied: &no}, code: codeTunnelProxiedRequired},
		{name: "zone at another dns provider", dom: models.Domain{Subdomain: "web", ZoneID: "zone-h", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto}, zoneCheck: true, code: "tunnel_zone_provider_unsupported"},
		{name: "zone in another account", dom: models.Domain{Subdomain: "web", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto}, zoneCheck: true, failMode: tunneldry.FailZoneAccount, code: "tunnel_zone_not_in_account"},
		{name: "zone check skipped", dom: models.Domain{Subdomain: "web", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto}, failMode: tunneldry.FailZoneAccount},
		{name: "multi-level warns", dom: models.Domain{Subdomain: "a.b", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto}, zoneCheck: true, warn: "Advanced Certificate"},
		{name: "anchored agent", dom: models.Domain{Subdomain: "*", ZoneID: "zone-h", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeOff, ForceHTTPS: true}, zoneCheck: true},
		{name: "unknown server", dom: models.Domain{Subdomain: "*", ZoneID: "zone-1", ServerID: "nope", Port: 80}, zoneCheck: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tunneldry.SetFailMode(tc.failMode)
			t.Cleanup(func() { tunneldry.SetFailMode("") })
			warnings, err := srv.CheckDomain(context.Background(), &tc.dom, tc.zoneCheck)
			if tc.code != "" {
				var te *TunnelDomainError
				if !errors.As(err, &te) || te.Code != tc.code {
					t.Fatalf("err = %v, want code %s", err, tc.code)
				}
				if !strings.Contains(err.Error(), tc.code) {
					t.Fatalf("error text %q lacks the code", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if tc.warn == "" && len(warnings) != 0 {
				t.Fatalf("warnings = %v", warnings)
			}
			if tc.warn != "" && (len(warnings) != 1 || !strings.Contains(warnings[0], tc.warn)) {
				t.Fatalf("warnings = %v, want one containing %q", warnings, tc.warn)
			}
		})
	}
}
