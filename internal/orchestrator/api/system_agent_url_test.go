package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAgentURLSettingValidated(t *testing.T) {
	for _, tt := range []struct {
		value, want string
		wantErr     bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"https://proxy.example.com", "https://proxy.example.com", false},
		{" https://proxy.example.com/ ", "https://proxy.example.com", false},
		{"http://10.0.0.2:8080", "http://10.0.0.2:8080", false},
		{"http://[fd00::2]:8080", "http://[fd00::2]:8080", false},
		{"https://proxy.example.com/nurproxy", "", true},
		{"https://proxy.example.com/?x=1", "", true},
		{"https://proxy.example.com?", "", true},
		{"https://proxy.example.com#top", "", true},
		{"https://proxy.example.com/#", "", true},
		{"https://user:pw@proxy.example.com", "", true},
		{"proxy.example.com", "", true},
		{"ftp://proxy.example.com", "", true},
		{"https://", "", true},
		{"https://:8080", "", true},
		{"https:proxy.example.com", "", true},
		{"https://proxy.example.com$(id)", "", true},
		{"https://proxy(1).example.com", "", true},
		{"https://proxy.example.com:80a", "", true},
		{"https://proxy.example.com:65535", "https://proxy.example.com:65535", false},
		{"https://proxy.example.com:99999", "", true},
		{"https://proxy.example.com:0", "", true},
		{"https://proxy.example.com:", "", true},
		{"https://proxy.example.com/.", "", true},
		{"https://proxy.example.com/..", "", true},
	} {
		t.Run(tt.value, func(t *testing.T) {
			got, err := validateSetting(agentURLSetting, tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("value = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAgentURLSettingRoundTrip(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodPut, "/api/v1/settings/agent_url", map[string]string{"value": "https://np.example.com:8443/"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("set agent_url: %d %s", w.Code, w.Body.String())
	}
	if got, _ := database.GetSetting(agentURLSetting); got != "https://np.example.com:8443" {
		t.Errorf("stored agent_url = %q, want the origin without trailing slash", got)
	}

	w = doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, cookie)
	var list []map[string]any
	_ = json.NewDecoder(w.Body).Decode(&list)
	found := false
	for _, s := range list {
		if s["key"] == agentURLSetting {
			found = true
			if s["value"] != "https://np.example.com:8443" {
				t.Errorf("listed agent_url = %v", s["value"])
			}
		}
	}
	if !found {
		t.Error("agent_url missing from GET /settings")
	}

	w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/agent_url", map[string]string{"value": "https://np.example.com/sub"}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("path accepted: %d %s", w.Code, w.Body.String())
	}
	var body map[string]string
	_ = json.NewDecoder(w.Body).Decode(&body)
	if body["field"] != agentURLSetting || body["error"] == "" {
		t.Errorf("error body %v, want field + message", body)
	}
	if got, _ := database.GetSetting(agentURLSetting); got != "https://np.example.com:8443" {
		t.Errorf("rejected write changed agent_url to %q", got)
	}
}
