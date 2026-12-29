package proxy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/netdiscover"
	"github.com/NurRobin/NurProxy/internal/shared/nginxdiscover"
)

// detectCounts is how often each part of a detection ran.
type detectCounts struct {
	version, ports, networks, upstreams, certs int
}

type cacheFixture struct {
	t         *testing.T
	c         *CachedDetector
	clock     time.Time
	bin       string
	configDir string
	installed bool
	urgent    bool
	counts    detectCounts
}

func newCacheFixture(t *testing.T) *cacheFixture {
	t.Helper()
	dir := t.TempDir()
	f := &cacheFixture{t: t, clock: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC), installed: true,
		bin: filepath.Join(dir, "nginx"), configDir: filepath.Join(dir, "conf")}
	if err := os.WriteFile(f.bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.configDir, 0o755); err != nil {
		t.Fatal(err)
	}
	restore := collectNetworks
	collectNetworks = func() []netdiscover.Network { f.counts.networks++; return nil }
	t.Cleanup(func() { collectNetworks = restore })

	d := (&Detector{
		lookPath: func(name string) (string, error) {
			if name == "nginx" && f.installed {
				return f.bin, nil
			}
			return "", exec.ErrNotFound
		},
		run: func(context.Context, string, ...string) (string, error) {
			f.counts.version++
			return "nginx version: nginx/1.24.0\n", nil
		},
		listListeners: func(context.Context) ([]listener, error) { f.counts.ports++; return nil, nil },
	}).WithConfigDir(f.configDir)
	f.c = NewCachedDetector(d, func() bool { return f.urgent })
	f.c.now = func() time.Time { return f.clock }
	f.c.upstreams = func(string) []nginxdiscover.Upstream { f.counts.upstreams++; return nil }
	f.c.scanCerts = func() []models.DiscoveredCert { f.counts.certs++; return nil }
	return f
}

// beats runs n detections, 30 s apart like heartbeats.
func (f *cacheFixture) beats(n int) Detection {
	f.t.Helper()
	var det Detection
	for i := 0; i < n; i++ {
		var err error
		if det, err = f.c.Detect(context.Background()); err != nil {
			f.t.Fatal(err)
		}
		f.clock = f.clock.Add(30 * time.Second)
	}
	return det
}

func TestCachedDetector(t *testing.T) {
	tests := []struct {
		name string
		run  func(f *cacheFixture)
		want detectCounts
	}{
		{
			// 20 beats = 10 min: version once, 5-min parts twice, certs once.
			name: "steady host",
			run:  func(f *cacheFixture) { f.beats(20) },
			want: detectCounts{version: 1, ports: 2, networks: 2, upstreams: 2, certs: 1},
		},
		{
			name: "ports every beat while the built-in proxy is down",
			run:  func(f *cacheFixture) { f.urgent = true; f.beats(4) },
			want: detectCounts{version: 1, ports: 4, networks: 1, upstreams: 1, certs: 1},
		},
		{
			name: "replaced binary runs the version command again",
			run: func(f *cacheFixture) {
				f.beats(2)
				tmp := f.bin + ".new"
				if err := os.WriteFile(tmp, []byte("v2-longer"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, f.bin); err != nil {
					t.Fatal(err)
				}
				f.beats(2)
			},
			want: detectCounts{version: 2, ports: 1, networks: 1, upstreams: 1, certs: 1},
		},
		{
			name: "changed config dir rescans upstreams",
			run: func(f *cacheFixture) {
				f.beats(2)
				later := f.clock.Add(time.Hour)
				if err := os.Chtimes(f.configDir, later, later); err != nil {
					t.Fatal(err)
				}
				f.beats(2)
			},
			want: detectCounts{version: 1, ports: 1, networks: 1, upstreams: 2, certs: 1},
		},
		{
			name: "invalidate redoes everything, but at most every 10 s",
			run: func(f *cacheFixture) {
				f.beats(1)
				f.c.Invalidate()
				f.beats(1) // the clock moved 30 s, so the next one counts
				f.c.Invalidate()
				f.c.Invalidate()
				f.beats(1)
			},
			want: detectCounts{version: 3, ports: 3, networks: 3, upstreams: 3, certs: 3},
		},
		{
			name: "proxy removed and installed again",
			run: func(f *cacheFixture) {
				f.beats(1)
				f.installed = false
				if det := f.beats(1); det.Installed || det.Version != "" || det.DiscoveredUpstreams != nil {
					t.Fatalf("removed proxy still reported: %+v", det)
				}
				f.installed = true
				if det := f.beats(1); !det.Installed || det.Version != "1.24.0" {
					t.Fatalf("reinstalled proxy not reported: %+v", det)
				}
			},
			// Certs depend on the proxy's config, so a proxy change rescans them.
			want: detectCounts{version: 2, ports: 1, networks: 1, upstreams: 2, certs: 3},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCacheFixture(t)
			tt.run(f)
			if f.counts != tt.want {
				t.Fatalf("counts = %+v, want %+v", f.counts, tt.want)
			}
		})
	}
}

func TestCachedDetectorReportsLikeDetector(t *testing.T) {
	f := newCacheFixture(t)
	det := f.beats(1)
	if !det.Installed || det.Kind != KindNginx || det.BinaryPath != f.bin || det.Version != "1.24.0" || det.ConfigDir != f.configDir {
		t.Fatalf("detection = %+v", det)
	}
}
