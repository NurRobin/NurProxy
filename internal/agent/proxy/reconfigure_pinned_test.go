package proxy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
)

// A named instance is pinned to its own config dir: the network must not be
// able to switch it onto another operator's directory, where it would adopt
// and prune their vhosts.
func TestReconfigureRefusesConfigDirOutsidePinned(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}
	deps := proxy.ReconfigureDeps{Health: hs, PinnedConfigDir: "/etc/nginx/nurproxy-dwl/conf.d"}
	for _, dir := range []string{"/etc/nginx/sites-available", "", "/etc/nginx/nurproxy-dwl"} {
		res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "existing", Type: "nginx", ConfigDir: dir}, deps)
		if res.OK || !strings.Contains(res.Message, "only manages /etc/nginx/nurproxy-dwl/conf.d") {
			t.Fatalf("config dir %q: %+v", dir, res)
		}
	}
	if msg, _, _ := hs.snapshot(); !strings.Contains(msg, "reconfigure rejected") {
		t.Fatalf("health = %q", msg)
	}
	if got := h.Mode(); got != "built-in" {
		t.Fatalf("mode switched to %q", got)
	}
}

func TestReconfigureRefusesExistingForNamedInstanceWithoutDir(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	deps := proxy.ReconfigureDeps{Health: &fakeHealth{}, NamedInstance: true}
	for _, dir := range []string{"/etc/nginx/sites-available", ""} {
		res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "existing", Type: "nginx", ConfigDir: dir}, deps)
		if res.OK || !strings.Contains(res.Message, "needs its own NP_PROXY_CONFIG_DIR") {
			t.Fatalf("config dir %q: %+v", dir, res)
		}
	}
	if got := h.Mode(); got != "built-in" {
		t.Fatalf("mode switched to %q", got)
	}
}
