package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestZoneAddMessage(t *testing.T) {
	for _, tc := range []struct {
		name, raw     string
		want          []string
		wantElsewhere bool
	}{
		{"created", `{"id":"z1","name":"example.com"}`, []string{"zone created: z1"}, false},
		{"again", `{"id":"z1","name":"example.com","existing":true}`, []string{"already exists", "z1"}, false},
		{"other provider", `{"id":"z1","name":"example.com","existing":true,"provider_id":"p1","provider_name":"Old"}`,
			[]string{"not added", "example.com", `"Old"`, "p1"}, true},
	} {
		msg, elsewhere := zoneAddMessage([]byte(tc.raw))
		if elsewhere != tc.wantElsewhere {
			t.Errorf("%s: elsewhere = %t", tc.name, elsewhere)
		}
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: message %q lacks %q", tc.name, msg, w)
			}
		}
		if tc.wantElsewhere && strings.Contains(msg, "created") {
			t.Errorf("%s: message %q reads like success", tc.name, msg)
		}
	}
}

func TestAvailableZones(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		want         int
		wantErr      string
	}{
		{"listed", `{"valid":true,"zones":[{"id":"abc","name":"example.com","added":false}]}`, 1, ""},
		{"none", `{"valid":true,"zones":[]}`, 0, ""},
		{"cannot list", `{"valid":true,"lists_zones":false}`, 0, "zone add"},
		{"rejected", `{"valid":false,"message":"bad token"}`, 0, "bad token"},
		{"listing failed", `{"valid":true,"message":"failed to list zones: timeout"}`, 0, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, reqs := newTestServer(t, func(w http.ResponseWriter, _ *http.Request, _ *capturedReq) {
				_, _ = w.Write([]byte(tc.answer))
			})
			_, zones, err := availableZones(newClient(srv.URL, "key", "", false), "p1")
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
			if len(zones) != tc.want || (tc.want > 0 && zones[0].ID != "abc") {
				t.Errorf("zones = %+v", zones)
			}
			if r := (*reqs)[0]; r.method != http.MethodPost || r.path != "/api/v1/providers/p1/test" {
				t.Errorf("request = %s %s", r.method, r.path)
			}
		})
	}
}
