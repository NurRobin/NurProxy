package provider

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

var testInfo = ProviderInfo{
	ID: "t",
	ConfigFields: []ConfigField{
		{Key: "server", Label: "Server", Required: true},
		{Key: "port", Label: "Port"},
		{Key: "secret", Label: "Secret", Secret: true, Required: true},
	},
}

func TestCheckRequiredConfig(t *testing.T) {
	tests := []struct {
		name      string
		config    string
		wantField string
		wantErr   bool
	}{
		{"all set", `{"server":"ns1","secret":"x"}`, "", false},
		{"optional left out", `{"server":"ns1","secret":"x"}`, "", false},
		{"missing", `{"server":"ns1"}`, "secret", true},
		{"blank string", `{"server":"  ","secret":"x"}`, "server", true},
		{"null", `{"server":null,"secret":"x"}`, "server", true},
		{"number counts as set", `{"server":1,"secret":"x"}`, "", false},
		{"empty config", ``, "server", true},
		{"not an object", `[1]`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckRequiredConfig(testInfo, json.RawMessage(tt.config))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			var mf *MissingFieldError
			if tt.wantField != "" && (!errors.As(err, &mf) || mf.Field != tt.wantField) {
				t.Fatalf("err = %v, want missing field %q", err, tt.wantField)
			}
		})
	}
}

func TestKeepSecrets(t *testing.T) {
	stored := json.RawMessage(`{"server":"old","secret":"s3cret","zone_id":"z"}`)
	tests := []struct {
		name     string
		incoming string
		want     map[string]any
	}{
		{"empty secret keeps stored", `{"server":"new","secret":""}`, map[string]any{"server": "new", "secret": "s3cret"}},
		{"absent secret keeps stored", `{"server":"new"}`, map[string]any{"server": "new", "secret": "s3cret"}},
		{"new secret replaces", `{"server":"new","secret":"fresh"}`, map[string]any{"server": "new", "secret": "fresh"}},
		{"non-secret is not carried over", `{"secret":"fresh"}`, map[string]any{"secret": "fresh"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := KeepSecrets(testInfo, stored, json.RawMessage(tt.incoming))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	if _, err := KeepSecrets(testInfo, stored, json.RawMessage(`"x"`)); err == nil {
		t.Fatal("a non-object config was accepted")
	}
}

func TestPublicConfig(t *testing.T) {
	got := PublicConfig(testInfo, json.RawMessage(`{"server":"ns1","port":53,"secret":"s","zone_id":"z","other":"o"}`))
	want := map[string]any{"server": "ns1", "port": float64(53)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := PublicConfig(testInfo, json.RawMessage(`garbage`)); len(got) != 0 {
		t.Fatalf("garbage config gave %v", got)
	}
}
