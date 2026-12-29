package adoption

import (
	"net/http"
	"testing"
)

// TestIPDetectClientBypassesProxy guards that public IP detection never goes
// through the --proxy in the service environment: the services would see the
// proxy's egress address and the agent would report it as its own.
func TestIPDetectClientBypassesProxy(t *testing.T) {
	tr, ok := ipDetectClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("ipDetectClient transport is %T, want *http.Transport", ipDetectClient.Transport)
	}
	if tr.Proxy != nil {
		t.Error("ipDetectClient has a Proxy func; it must connect directly")
	}
}
