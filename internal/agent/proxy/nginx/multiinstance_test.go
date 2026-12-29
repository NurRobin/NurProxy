package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
)

// TestTwoAgentsOnOneNginxStayApart models two agent instances that share one
// nginx, as on orax (PAIN-118): instance A manages the Debian
// sites-available/sites-enabled pair, instance B its own conf.d that nginx.conf
// includes. Neither may adopt the other's vhosts (which would send their names
// to the other orchestrator as host config or drift), nor prune or flag them
// for recovery.
func TestTwoAgentsOnOneNginxStayApart(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()

	a := New(proxy.Config{Type: "nginx", ConfigDir: filepath.Join(root, "sites-available")})
	a.WithRunner(&fakeRunner{})
	b := New(proxy.Config{Type: "nginx", ConfigDir: filepath.Join(root, "nurproxy-dwl", "conf.d")})
	b.WithRunner(&fakeRunner{})

	if err := a.Apply(ctx, []proxy.Artifact{sampleArtifact(a, "private.example.org", "server { listen 80; }\n")}); err != nil {
		t.Fatalf("A apply: %v", err)
	}
	if err := b.Apply(ctx, []proxy.Artifact{sampleArtifact(b, "dwl.example.com", "server { listen 80; }\n")}); err != nil {
		t.Fatalf("B apply: %v", err)
	}
	// An operator vhost beside instance A, as nginx installs come with.
	if err := os.WriteFile(filepath.Join(root, "sites-available", "operator.conf"), []byte("server { server_name operator.example.org; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		backend *Backend
		own     string
		foreign string
	}{
		{name: "A", backend: a, own: filepath.Join(root, "sites-available"), foreign: "dwl.example.com"},
		{name: "B", backend: b, own: filepath.Join(root, "nurproxy-dwl", "conf.d"), foreign: "example.org"},
	} {
		arts, err := tc.backend.ReadManaged(ctx)
		if err != nil {
			t.Fatalf("%s ReadManaged: %v", tc.name, err)
		}
		if len(arts) == 0 {
			t.Fatalf("%s ReadManaged found nothing, not even its own vhost", tc.name)
		}
		for _, art := range arts {
			if filepath.Dir(art.Target.Path) != tc.own {
				t.Errorf("%s adopted %s outside its config dir %s", tc.name, art.Target.Path, tc.own)
			}
			if strings.Contains(art.Target.Path, tc.foreign) || strings.Contains(art.Content, tc.foreign) {
				t.Errorf("%s reports the other instance's vhost %s", tc.name, art.Target.Path)
			}
		}
		candidates, err := tc.backend.InspectRecovery(ctx, proxy.RecoveryDesired{})
		if err != nil {
			t.Fatalf("%s InspectRecovery: %v", tc.name, err)
		}
		for _, c := range candidates {
			if strings.Contains(c.Host, tc.foreign) {
				t.Errorf("%s offers recovery for the other instance's vhost %+v", tc.name, c)
			}
		}
	}

	// Each instance prunes everything it no longer wants; the other's file stays.
	if _, err := a.Prune(ctx, nil); err != nil {
		t.Fatalf("A prune: %v", err)
	}
	if _, err := os.Stat(b.layout.AvailablePath("dwl.example.com")); err != nil {
		t.Fatalf("A's prune touched B's vhost: %v", err)
	}
	if _, err := b.Prune(ctx, nil); err != nil {
		t.Fatalf("B prune: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "sites-available", "operator.conf")); err != nil {
		t.Fatalf("B's prune touched A's operator vhost: %v", err)
	}
}
