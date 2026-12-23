package agentclient

import (
	"net/http"
	"testing"
)

// TestNewBypassesProxy guards that the reconciler's inbound fallback talks to
// the agent directly: it targets LAN addresses only and sends the agent token
// in plain HTTP, so it must not go through the --proxy in the environment.
func TestNewBypassesProxy(t *testing.T) {
	tr, ok := New().http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("New() transport is %T, want *http.Transport", New().http.Transport)
	}
	if tr.Proxy != nil {
		t.Error("New() transport has a Proxy func; it must connect directly")
	}
}
