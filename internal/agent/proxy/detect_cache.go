package proxy

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/nginxdiscover"
)

// How long each part of a cached detection is reused. A part is also redone
// when what it reads visibly changed (see CachedDetector).
const (
	detectUpstreamsEvery = 5 * time.Minute
	detectCertsEvery     = 10 * time.Minute
	detectPortsEvery     = 5 * time.Minute
	detectNetworksEvery  = 5 * time.Minute
	// detectInvalidateEvery throttles Invalidate, which an operator-facing
	// dialog may call every few seconds.
	detectInvalidateEvery = 10 * time.Second
)

// CachedDetector runs a Detector for every heartbeat but redoes each part
// only as often as it changes:
//
//   - binary lookup: every call (a PATH lookup); the version command only when
//     the binary's path, inode, size or mtime changed
//   - nginx upstreams: every 5 min, or when the config dir's mtime changed
//   - certificates on disk: every 10 min
//   - port holders of :80/:443: every 5 min, and on every call while urgent
//     reports true (the built-in proxy is down)
//   - networks: every 5 min
//
// A change of the detected proxy redoes everything that depends on it.
// Invalidate makes the next call redo everything.
type CachedDetector struct {
	d *Detector
	// urgentPorts, when it reports true, makes every call re-check the ports.
	urgentPorts func() bool

	now       func() time.Time
	stat      func(string) (os.FileInfo, error)
	upstreams func(configDir string) []nginxdiscover.Upstream
	scanCerts func() []models.DiscoveredCert

	mu            sync.Mutex
	det           Detection
	kind          Kind
	bin           string
	binInfo       os.FileInfo
	configDir     string
	configDirMod  time.Time
	upstreamsAt   time.Time
	certsAt       time.Time
	portsAt       time.Time
	networksAt    time.Time
	invalidatedAt time.Time
}

// NewCachedDetector wraps d. urgentPorts may be nil.
func NewCachedDetector(d *Detector, urgentPorts func() bool) *CachedDetector {
	return &CachedDetector{
		d:           d,
		urgentPorts: urgentPorts,
		now:         time.Now,
		stat:        os.Stat,
		upstreams: func(configDir string) []nginxdiscover.Upstream {
			return nginxdiscover.Discover(d.gatherConfig(KindNginx, configDir))
		},
		scanCerts: func() []models.DiscoveredCert {
			if s, ok := d.CertScanner(); ok {
				return s.Scan()
			}
			return nil
		},
	}
}

// Invalidate drops the cache, so the next Detect redoes every part. Calls
// within 10 s of the last one are ignored.
func (c *CachedDetector) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !c.invalidatedAt.IsZero() && now.Sub(c.invalidatedAt) < detectInvalidateEvery {
		return
	}
	c.invalidatedAt = now
	c.kind, c.bin, c.binInfo = KindUnknown, "", nil
	c.configDir, c.configDirMod = "", time.Time{}
	c.upstreamsAt, c.certsAt, c.portsAt, c.networksAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
}

// Detect returns the current detection, redoing only the parts that are due.
func (c *CachedDetector) Detect(ctx context.Context) (Detection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	due := func(at time.Time, every time.Duration) bool { return at.IsZero() || now.Sub(at) >= every }

	cand, bin, found := c.d.findProxy()
	proxyChanged := cand.kind != c.kind || bin != c.bin
	if proxyChanged {
		c.det = Detection{PortConflicts: c.det.PortConflicts, Networks: c.det.Networks, DiscoveredCerts: c.det.DiscoveredCerts}
		c.kind, c.bin, c.binInfo = cand.kind, bin, nil
		c.upstreamsAt, c.certsAt = time.Time{}, time.Time{}
	}
	if found {
		c.det.Installed, c.det.Kind, c.det.BinaryPath = true, cand.kind, bin
		info, err := c.stat(bin)
		if err != nil || c.binInfo == nil || !sameBinary(c.binInfo, info) {
			c.det.Version = c.d.version(ctx, cand, bin)
			c.binInfo = info
			if err != nil {
				c.binInfo = nil
			}
		}
		c.det.ConfigDir, c.det.LogPaths = c.d.paths(cand.kind)
		if cand.kind == KindNginx {
			var mod time.Time
			if info, err := c.stat(c.det.ConfigDir); err == nil {
				mod = info.ModTime()
			}
			if due(c.upstreamsAt, detectUpstreamsEvery) || c.det.ConfigDir != c.configDir || !mod.Equal(c.configDirMod) {
				c.det.DiscoveredUpstreams = c.upstreams(c.det.ConfigDir)
				c.upstreamsAt, c.configDir, c.configDirMod = now, c.det.ConfigDir, mod
			}
		}
	}

	if due(c.certsAt, detectCertsEvery) {
		c.det.DiscoveredCerts = c.scanCerts()
		c.certsAt = now
	}
	if due(c.portsAt, detectPortsEvery) || (c.urgentPorts != nil && c.urgentPorts()) {
		c.det.PortConflicts = c.d.detectPortConflicts(ctx)
		c.portsAt = now
	}
	if due(c.networksAt, detectNetworksEvery) {
		c.det.Networks = collectNetworks()
		c.networksAt = now
	}
	return c.det, nil
}

// sameBinary reports whether two stats describe the same unchanged file.
func sameBinary(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
