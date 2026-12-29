package caddy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

// staleConnServer answers a PUT normally and keeps the connection open, then
// closes without answering when the next request arrives on that same
// connection, the way Caddy drops admin connections after a config reload.
func staleConnServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	putAddr := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		stale := r.Method != http.MethodPut && r.RemoteAddr == putAddr
		if r.Method == http.MethodPut {
			putAddr = r.RemoteAddr
		}
		mu.Unlock()
		if stale {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func adminPortOf(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestClientKeepAlivePostAfterAdminRestart(t *testing.T) {
	tests := []struct {
		name   string
		client func(port int) *Client
	}{
		{"NewClient", NewClient},
		{"NewMockClient+UseAdmin", func(port int) *Client {
			c := NewMockClient()
			c.UseAdmin(port)
			return c
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := staleConnServer(t)
			c := tt.client(adminPortOf(t, srv))
			ctx := context.Background()

			if _, err := c.doRequest(ctx, http.MethodPut, "/config/apps/http/servers/srv0", []byte(`{}`)); err != nil {
				t.Fatalf("PUT: %v", err)
			}
			if _, err := c.doRequest(ctx, http.MethodPost, "/config/apps/http/servers/srv0/routes", []byte(`{}`)); err != nil {
				t.Fatalf("POST after admin restart: %v", err)
			}
		})
	}
}
