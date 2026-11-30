package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NurRobin/NurProxy/internal/notifier"
)

func TestNotify_postsSignedJSON(t *testing.T) {
	var gotBody []byte
	var gotSig, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get(SignatureHeader)
		gotCT = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s := New(func() (string, string) { return srv.URL, "s3cret" })
	ev := notifier.Event{Action: "renewed", EntityType: "certificate", EntityID: "a.example.com"}
	if err := s.Notify(context.Background(), ev); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	var decoded notifier.Event
	if err := json.Unmarshal(gotBody, &decoded); err != nil || decoded.Action != "renewed" {
		t.Fatalf("body = %s (err %v), want the event JSON", gotBody, err)
	}
	if gotCT != "application/json" {
		t.Errorf("content-type = %q", gotCT)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(gotBody)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); gotSig != want {
		t.Errorf("signature = %q, want %q", gotSig, want)
	}
}

func TestNotify_noURLIsDisabled(t *testing.T) {
	s := New(func() (string, string) { return "", "" })
	if err := s.Notify(context.Background(), notifier.Event{Action: "renewed"}); err != nil {
		t.Fatalf("no URL must be a silent no-op, got %v", err)
	}
}

func TestNotify_retriesOn5xxThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := New(func() (string, string) { return srv.URL, "" })
	if err := s.Notify(context.Background(), notifier.Event{Action: "renewed"}); err != nil {
		t.Fatalf("Notify should succeed on retry: %v", err)
	}
	if calls.Load() != 2 {
		t.Errorf("calls = %d, want 2 (one failure, one success)", calls.Load())
	}
}

func TestNotify_noSecretNoSignature(t *testing.T) {
	var gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get(SignatureHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := New(func() (string, string) { return srv.URL, "" })
	if err := s.Notify(context.Background(), notifier.Event{Action: "renewed"}); err != nil {
		t.Fatal(err)
	}
	if gotSig != "" {
		t.Errorf("signature header should be absent without a secret, got %q", gotSig)
	}
}

func TestBuildPayload_formats(t *testing.T) {
	ev := notifier.Event{Action: "status_change", EntityType: "agent", EntityID: "edge1", Details: "marked offline: no heartbeat for > 1m30s"}
	tests := []struct {
		format      string
		contentType string
		wantKey     string // JSON key that must hold the message ("" = not JSON)
		wantHeader  string
	}{
		{FormatGeneric, "application/json", "action", ""},
		{"", "application/json", "action", ""},
		{FormatDiscord, "application/json", "content", ""},
		{FormatSlack, "application/json", "text", ""},
		{FormatNtfy, "text/plain; charset=utf-8", "", "Title"},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			p, err := buildPayload(tt.format, ev)
			if err != nil {
				t.Fatalf("buildPayload: %v", err)
			}
			if p.contentType != tt.contentType {
				t.Errorf("content type = %q, want %q", p.contentType, tt.contentType)
			}
			if tt.wantKey != "" {
				var m map[string]any
				if err := json.Unmarshal(p.body, &m); err != nil {
					t.Fatalf("body not JSON: %v", err)
				}
				if _, ok := m[tt.wantKey]; !ok {
					t.Errorf("body %s lacks key %q", p.body, tt.wantKey)
				}
			} else if string(p.body) == "" {
				t.Error("empty plain-text body")
			}
			if tt.wantHeader != "" && p.headers[tt.wantHeader] == "" {
				t.Errorf("missing header %s", tt.wantHeader)
			}
		})
	}
	if _, err := buildPayload("telegram", ev); err == nil {
		t.Error("unknown format must fail")
	}
}

func TestIsFailure(t *testing.T) {
	tests := []struct {
		ev   notifier.Event
		want bool
	}{
		{notifier.Event{Action: "status_change", Details: "marked offline: no heartbeat"}, true},
		{notifier.Event{Action: "status_change", Details: "agent came back online"}, false},
		{notifier.Event{Action: "dns_update_failed"}, true},
		{notifier.Event{Action: "renewed"}, false},
	}
	for _, tt := range tests {
		if got := IsFailure(tt.ev); got != tt.want {
			t.Errorf("IsFailure(%+v) = %v, want %v", tt.ev, got, tt.want)
		}
	}
}

func TestSend_reportsReceiverStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	err := Send(context.Background(), Config{URL: srv.URL, Format: FormatDiscord}, notifier.Event{Action: "test"})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("Send error = %v, want the 404", err)
	}
	if err := Send(context.Background(), Config{}, notifier.Event{Action: "test"}); err == nil {
		t.Fatal("Send without URL must fail")
	}
}

func TestNotify_usesConfiguredFormat(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	s := New(func() (string, string) { return srv.URL, "" }).WithFormat(func() string { return FormatSlack })
	if err := s.Notify(context.Background(), notifier.Event{Action: "renewed"}); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if _, ok := got["text"]; !ok {
		t.Fatalf("slack body = %v, want a text field", got)
	}
}

func TestTitle(t *testing.T) {
	tests := []struct {
		name string
		ev   notifier.Event
		want string
	}{
		{"offline agent by name", notifier.Event{Action: "status_change", EntityType: "agent", EntityID: "1f63", EntityName: "edge2", Details: "marked offline: no heartbeat for > 1m30s"}, "edge2 is offline"},
		{"agent back", notifier.Event{Action: "status_change", EntityType: "agent", EntityID: "1f63", EntityName: "edge2", Details: "agent came back online"}, "edge2 is back online"},
		{"unresolved falls back to id", notifier.Event{Action: "status_change", EntityType: "agent", EntityID: "1f63", Details: "marked offline"}, "1f63 is offline"},
		{"dns failure", notifier.Event{Action: "dns_update_failed", EntityType: "domain", EntityID: "3", EntityName: "app1.example.com"}, "app1.example.com: DNS update failed"},
		{"delete", notifier.Event{Action: "delete", EntityType: "domain", EntityID: "20", EntityName: "app4.example.com"}, "app4.example.com deleted"},
		{"ca unreachable has no subject", notifier.Event{Action: "cert_ca_unreachable", EntityType: "system", EntityID: "acme"}, "Let's Encrypt is not reachable"},
		{"unknown action", notifier.Event{Action: "zone_moved", EntityType: "zone", EntityName: "example.com"}, "example.com: zone moved"},
		{"test", notifier.Event{Action: "test", EntityType: "system", EntityID: "webhook"}, "NurProxy test notification"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Title(tt.ev); got != tt.want {
				t.Errorf("Title = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildPayload_link(t *testing.T) {
	ev := notifier.Event{Action: "status_change", EntityType: "agent", EntityID: "1f63", EntityName: "edge2",
		Details: "marked offline", Link: "https://np.example.com/agents?agent=edge2"}
	tests := []struct {
		format string
		check  func(t *testing.T, p payload)
	}{
		{FormatNtfy, func(t *testing.T, p payload) {
			if p.headers["Click"] != ev.Link {
				t.Errorf("Click = %q, want %q", p.headers["Click"], ev.Link)
			}
			if p.headers["Title"] != "edge2 is offline" {
				t.Errorf("Title = %q", p.headers["Title"])
			}
		}},
		{FormatGeneric, func(t *testing.T, p payload) {
			var m map[string]any
			_ = json.Unmarshal(p.body, &m)
			if m["link"] != ev.Link || m["entity_name"] != "edge2" || m["title"] != "edge2 is offline" {
				t.Errorf("generic body = %s", p.body)
			}
		}},
		{FormatDiscord, func(t *testing.T, p payload) {
			if !strings.Contains(string(p.body), ev.Link) {
				t.Errorf("discord body lacks link: %s", p.body)
			}
		}},
		{FormatSlack, func(t *testing.T, p payload) {
			if !strings.Contains(string(p.body), ev.Link) {
				t.Errorf("slack body lacks link: %s", p.body)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			p, err := buildPayload(tt.format, ev)
			if err != nil {
				t.Fatal(err)
			}
			tt.check(t, p)
		})
	}
	// Without a link no Click header is sent.
	ev.Link = ""
	if p, _ := buildPayload(FormatNtfy, ev); p.headers["Click"] != "" {
		t.Error("Click header without a link")
	}
}

// The built-in proxy stopping and a backend outage read as sentences, and
// only the bad news is urgent.
func TestProxyAndBackendEvents(t *testing.T) {
	const backendDetails = "10.0.0.5:9000 unreachable from edge1: dial tcp 10.0.0.5:9000: connect: connection refused"
	tests := []struct {
		name      string
		ev        notifier.Event
		wantTitle string
		wantText  string
		wantHigh  bool
	}{
		{"proxy stopped",
			notifier.Event{Action: "caddy_state", EntityType: "agent", EntityID: "1f63", EntityName: "edge2", Details: "caddy_running=false"},
			"Proxy on edge2 stopped", "The built-in proxy is not running. Domains on this agent are not served.", true},
		{"proxy running again",
			notifier.Event{Action: "caddy_state", EntityType: "agent", EntityID: "1f63", EntityName: "edge2", Details: "caddy_running=true"},
			"Proxy on edge2 is running again", "The built-in proxy is running again.", false},
		{"backend down",
			notifier.Event{Action: "backend_down", EntityType: "server", EntityID: "srv_9f2", EntityName: "app-vm", Details: backendDetails},
			"app-vm: backend not reachable", backendDetails, true},
		{"backend recovered",
			notifier.Event{Action: "backend_recovered", EntityType: "server", EntityID: "srv_9f2", EntityName: "app-vm", Details: "10.0.0.5:9000 reachable again from edge1 (down for 4m30s)"},
			"app-vm: backend reachable again", "10.0.0.5:9000 reachable again from edge1 (down for 4m30s)", false},
		{"backend outage closed because the target is no longer in use",
			notifier.Event{Action: "backend_recovered", EntityType: "server", EntityID: "srv_9f2", EntityName: "app-vm", Details: "10.0.0.5:9000 no longer checked from edge1 (was down for 4m30s)"},
			"app-vm: backend no longer checked", "10.0.0.5:9000 no longer checked from edge1 (was down for 4m30s)", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Title(tt.ev); got != tt.wantTitle {
				t.Errorf("Title = %q, want %q", got, tt.wantTitle)
			}
			if got := Body(tt.ev); got != tt.wantText {
				t.Errorf("Body = %q, want %q", got, tt.wantText)
			}
			p, err := buildPayload(FormatNtfy, tt.ev)
			if err != nil {
				t.Fatal(err)
			}
			if high := p.headers["Priority"] == "high"; high != tt.wantHigh {
				t.Errorf("ntfy Priority = %q, want high = %v", p.headers["Priority"], tt.wantHigh)
			}
			if p.headers["Title"] != tt.wantTitle || string(p.body) != tt.wantText {
				t.Errorf("ntfy = %q / %q", p.headers["Title"], p.body)
			}
			// The generic format keeps the raw details and adds the title.
			g, err := buildPayload(FormatGeneric, tt.ev)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			_ = json.Unmarshal(g.body, &m)
			if m["details"] != tt.ev.Details || m["title"] != tt.wantTitle || m["action"] != tt.ev.Action {
				t.Errorf("generic body = %s", g.body)
			}
		})
	}
}
