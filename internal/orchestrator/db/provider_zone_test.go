package db

import (
	"testing"

	_ "github.com/NurRobin/NurProxy/internal/provider/hetzner"
	_ "github.com/NurRobin/NurProxy/internal/provider/powerdns"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestSameProviderZoneSecrets: another secret for the same server is a replaced
// key, but where the secret is all there is it may be another account.
func TestSameProviderZoneSecrets(t *testing.T) {
	for _, tc := range []struct {
		name, typ, a, b string
		want            bool
	}{
		{"hetzner same token", "hetzner", `{"api_token":"one"}`, `{"api_token":"one"}`, true},
		{"hetzner other token", "hetzner", `{"api_token":"one"}`, `{"api_token":"two"}`, false},
		{"powerdns replaced key", "powerdns", `{"url":"https://dns.example","api_key":"one"}`, `{"url":"https://dns.example","api_key":"two"}`, true},
		{"powerdns other server", "powerdns", `{"url":"https://dns.example","api_key":"one"}`, `{"url":"https://other.example","api_key":"one"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			for id, config := range map[string]string{"a": tc.a, "b": tc.b} {
				if err := d.CreateProvider(&models.Provider{ID: "prov-" + id, Type: tc.typ, Name: id, Config: config}); err != nil {
					t.Fatal(err)
				}
				if err := d.CreateZone(&models.Zone{ID: "zone-" + id, ProviderID: "prov-" + id, ExternalID: "example.com", Name: "example.com"}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := d.SameProviderZone("zone-a", "zone-b", "", "")
			if err != nil || got != tc.want {
				t.Fatalf("same = %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}
