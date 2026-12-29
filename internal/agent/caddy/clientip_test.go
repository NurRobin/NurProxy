package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestApplyClientIPAdminAPI drives a fake admin API that keeps srv0's keys:
// setting writes both keys (PUT, PATCH once they exist), clearing deletes only
// keys that are set.
func TestApplyClientIPAdminAPI(t *testing.T) {
	var mu sync.Mutex
	keys := map[string]string{}
	var calls []string
	const prefix = "/config/apps/http/servers/srv0/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, prefix)
		calls = append(calls, r.Method+" "+key)
		body, _ := io.ReadAll(r.Body)
		switch r.Method {
		case http.MethodGet:
			if v, ok := keys[key]; ok {
				_, _ = io.WriteString(w, v)
				return
			}
			_, _ = io.WriteString(w, "null\n")
		case http.MethodPut:
			if _, ok := keys[key]; ok {
				w.WriteHeader(http.StatusConflict)
				return
			}
			keys[key] = string(body)
		case http.MethodPatch:
			keys[key] = string(body)
		case http.MethodDelete:
			if _, ok := keys[key]; !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			delete(keys, key)
		}
	}))
	defer srv.Close()
	c := &Client{baseURL: srv.URL, http: srv.Client()}
	ctx := context.Background()

	if err := c.ApplyClientIP(ctx, nil, nil); err != nil {
		t.Fatalf("clearing unset keys: %v", err)
	}
	for _, call := range calls {
		if strings.HasPrefix(call, "DELETE") {
			t.Fatalf("deleted a key that was not set: %v", calls)
		}
	}
	trusted := json.RawMessage(`{"source":"static","ranges":["127.0.0.1/32"]}`)
	headers := json.RawMessage(`["CF-Connecting-IP"]`)
	for i := 0; i < 2; i++ {
		if err := c.ApplyClientIP(ctx, trusted, headers); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	if keys["trusted_proxies"] != string(trusted) || keys["client_ip_headers"] != string(headers) {
		t.Fatalf("keys after apply = %v", keys)
	}
	if err := c.ApplyClientIP(ctx, nil, json.RawMessage("null")); err != nil {
		t.Fatalf("clearing: %v", err)
	}
	if len(keys) != 0 {
		t.Fatalf("keys after clearing = %v", keys)
	}
}

func TestApplyClientIPMock(t *testing.T) {
	c := NewMockClient()
	ctx := context.Background()
	if err := c.ApplyClientIP(ctx, json.RawMessage(`{"source":"static","ranges":["::1/128"]}`), json.RawMessage(`["CF-Connecting-IP"]`)); err != nil {
		t.Fatal(err)
	}
	raw, _ := c.GetConfig(ctx)
	if !strings.Contains(string(raw), `"trusted_proxies"`) || !strings.Contains(string(raw), `"client_ip_headers"`) {
		t.Fatalf("mock config = %s", raw)
	}
	if err := c.ApplyClientIP(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	raw, _ = c.GetConfig(ctx)
	if strings.Contains(string(raw), "trusted_proxies") || strings.Contains(string(raw), "client_ip_headers") {
		t.Fatalf("mock config after clearing = %s", raw)
	}
	if !c.IsMock() {
		t.Fatal("mock client reports a live admin API")
	}
}
