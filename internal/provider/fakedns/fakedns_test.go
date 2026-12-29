package fakedns

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/providertest"
)

func TestContract(t *testing.T) {
	providertest.Run(t, New(), providertest.Options{
		Config:        json.RawMessage(`{"server":"ns1.example.net:53","key_name":"k","secret":"s","zone_id":"example.test"}`),
		Zone:          "example.test",
		CNAMEConflict: true,
	})
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantErr bool
	}{
		{"complete", `{"server":"ns1:53","key_name":"k","secret":"s"}`, false},
		{"missing secret", `{"server":"ns1:53","key_name":"k"}`, true},
		{"blank server", `{"server":" ","key_name":"k","secret":"s"}`, true},
		{"rejected secret", `{"server":"ns1:53","key_name":"k","secret":"` + RejectedSecret + `"}`, true},
		{"not an object", `[]`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(context.Background(), json.RawMessage(tt.config))
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateConfig(%s) = %v, wantErr %v", tt.config, err, tt.wantErr)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	info := New().Info()
	if info.ListsZones || info.ApexCNAME || info.SupportsProxied {
		t.Fatalf("fake must not list zones, flatten the apex or proxy: %+v", info)
	}
	if _, err := New().ListZones(context.Background(), nil); err == nil {
		t.Fatal("ListZones succeeded on a provider without zone listing")
	}
	cfg := json.RawMessage(`{"zone_id":"example.test"}`)
	if _, err := New().CreateRecord(context.Background(), cfg, provider.Record{Type: "A", Name: "x.example.test", Content: "192.0.2.1", Proxied: true}); err == nil {
		t.Fatal("a proxied record was accepted")
	}
	if _, err := New().CreateRecord(context.Background(), cfg, provider.Record{Type: "A", Name: "x.other.test", Content: "192.0.2.1"}); err == nil {
		t.Fatal("a record outside the zone was accepted")
	}
}

func TestRegisterTwice(t *testing.T) {
	Register()
	Register()
	if _, err := provider.Get(ID); err != nil {
		t.Fatal(err)
	}
}
