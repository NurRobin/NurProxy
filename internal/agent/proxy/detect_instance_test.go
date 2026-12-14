package proxy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
)

// A named agent instance (DEC-67) reads only its own config dir: the host-wide
// sources (conf.d, nginx.conf), which may hold another operator's vhosts, are
// neither scanned for upstreams nor for certificate references.
func TestDetectOwnConfigOnly(t *testing.T) {
	own := filepath.Join(t.TempDir(), "conf.d")
	if err := os.MkdirAll(own, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(own, "nurproxy-mine.example.com.conf"),
		[]byte(`server { server_name mine.example.com; location / { proxy_pass http://10.0.0.1:80; } }`), 0o644); err != nil {
		t.Fatal(err)
	}
	restore := stubFS(map[string]bool{"/etc/nginx": true}, map[string]bool{})
	defer restore()
	hostWide := false
	gatherNginxConfig = func(string) string {
		hostWide = true
		return `server { server_name theirs.example.org; ssl_certificate /etc/letsencrypt/live/theirs/fullchain.pem; ssl_certificate_key /etc/letsencrypt/live/theirs/privkey.pem; location / { proxy_pass http://10.9.9.9:80; } }`
	}

	newDetector := func(ownOnly bool) *Detector {
		return (&Detector{
			lookPath: func(name string) (string, error) {
				if name == "nginx" {
					return "/usr/sbin/nginx", nil
				}
				return "", exec.ErrNotFound
			},
			run:           func(context.Context, string, ...string) (string, error) { return "nginx version: nginx/1.24.0\n", nil },
			listListeners: func(context.Context) ([]listener, error) { return nil, nil },
		}).WithConfigDir(own).WithCertScanner(certdiscover.Scanner{}, true).WithOwnConfigOnly(ownOnly)
	}

	det, err := newDetector(true).Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if hostWide {
		t.Fatal("named instance read the host-wide nginx config")
	}
	if len(det.DiscoveredUpstreams) != 1 || det.DiscoveredUpstreams[0].Host != "10.0.0.1" {
		t.Fatalf("upstreams = %+v, want only the own vhost's 10.0.0.1", det.DiscoveredUpstreams)
	}
	s, _ := newDetector(true).CertScanner()
	for _, r := range s.Refs {
		if filepath.Dir(filepath.Dir(r.CertPath)) == "/etc/letsencrypt/live" {
			t.Fatalf("named instance reports a foreign certificate ref %+v", r)
		}
	}

	// Without an operator-set dir a named instance has no own dir: the
	// detected OS default belongs to the host's other operator.
	noOverride := (&Detector{
		lookPath: func(name string) (string, error) {
			if name == "nginx" {
				return "/usr/sbin/nginx", nil
			}
			return "", exec.ErrNotFound
		},
		run:           func(context.Context, string, ...string) (string, error) { return "nginx version: nginx/1.24.0\n", nil },
		listListeners: func(context.Context) ([]listener, error) { return nil, nil },
	}).WithOwnConfigOnly(true)
	if det, err := noOverride.Detect(context.Background()); err != nil || len(det.DiscoveredUpstreams) != 0 || hostWide {
		t.Fatalf("named instance without its own dir discovered %+v (host-wide read %v, err %v)", det.DiscoveredUpstreams, hostWide, err)
	}

	// The default instance keeps reading the host-wide config, as before.
	if _, err := newDetector(false).Detect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hostWide {
		t.Fatal("default instance no longer reads the host-wide config")
	}
}
