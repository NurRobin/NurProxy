// Package dryrun simulates a tunnel provider for the sandbox: it keeps the
// real type's description (form, DNS mode, connector feature) and answers
// every call from memory, so tunnel accesses, tunnel edges and their routes
// work without a provider account. Switched on by NP_TUNNEL_DRY_RUN or
// NP_DRY_RUN.
package dryrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/tunnel"
)

// FailZoneAccount, set as the fail mode (NP_DRY_RUN_FAIL=tunnel_account),
// makes CheckHostname report every zone as belonging to another account.
const FailZoneAccount = "tunnel_account"

// Store holds the simulated tunnels. One store is shared by every wrapped
// provider of a process, so the API and the reconciler see the same tunnels.
type Store struct {
	mu       sync.Mutex
	tunnels  map[string]*simTunnel
	failMode string
}

type simTunnel struct {
	id, name, access string
	routes           []tunnel.Route
	state            tunnel.State
	connections      int
	deleted          bool
}

// NewStore returns an empty store with the given fail mode ("" for none).
func NewStore(failMode string) *Store {
	return &Store{tunnels: map[string]*simTunnel{}, failMode: failMode}
}

var (
	defaultMu    sync.Mutex
	defaultStore = NewStore("")
)

// Default returns the process-wide store.
func Default() *Store {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	return defaultStore
}

// SetFailMode sets the fail mode of the process-wide store.
func SetFailMode(mode string) {
	s := Default()
	s.mu.Lock()
	s.failMode = mode
	s.mu.Unlock()
}

// SetConnected sets what Status reports for a tunnel, standing in for a
// connector coming up or going away.
func (s *Store) SetConnected(tunnelID string, state tunnel.State, connections int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tunnels[tunnelID]
	if !ok || t.deleted {
		return false
	}
	t.state, t.connections = state, connections
	return true
}

// Routes returns the routes last set on a tunnel.
func (s *Store) Routes(tunnelID string) []tunnel.Route {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tunnels[tunnelID]; ok && !t.deleted {
		return append([]tunnel.Route(nil), t.routes...)
	}
	return nil
}

// Wrap returns p with every provider call simulated in store (nil for the
// process-wide one). Info and ConfigSchema stay p's own.
func Wrap(p tunnel.Provider, store *Store) tunnel.Provider {
	if store == nil {
		store = Default()
	}
	return &dry{inner: p, store: store}
}

type dry struct {
	inner tunnel.Provider
	store *Store
}

func (d *dry) Info() tunnel.Info             { return d.inner.Info() }
func (d *dry) ConfigSchema() json.RawMessage { return d.inner.ConfigSchema() }

// ValidateConfig checks only that the required fields are set.
func (d *dry) ValidateConfig(_ context.Context, config json.RawMessage) error {
	if err := provider.CheckRequiredConfig(d.Info().FormInfo(), config); err != nil {
		return err
	}
	log.Printf("dry-run tunnel: would validate %s credentials", d.Info().ID)
	return nil
}

// accessKey ties a simulated tunnel to the credentials it was created with,
// so two tunnel accesses never see each other's tunnels. It is a digest, the
// config itself is not kept.
func accessKey(providerType string, config json.RawMessage) string {
	sum := sha256.Sum256(append([]byte(providerType+"\x00"), config...))
	return hex.EncodeToString(sum[:8])
}

func (d *dry) EnsureTunnel(_ context.Context, config json.RawMessage, spec tunnel.Spec) (tunnel.Tunnel, error) {
	if err := provider.CheckRequiredConfig(d.Info().FormInfo(), config); err != nil {
		return tunnel.Tunnel{}, err
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return tunnel.Tunnel{}, fmt.Errorf("dry-run tunnel: tunnel name is required")
	}
	key := accessKey(d.Info().ID, config)
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tunnels[spec.ExistingID]; ok && !t.deleted && t.access == key {
		return d.tunnel(t), nil
	}
	for _, t := range s.tunnels {
		if t.name == name && !t.deleted && t.access == key {
			return d.tunnel(t), nil
		}
	}
	// Deterministic per access and name, shaped like a UUID.
	sum := sha256.Sum256([]byte(key + "\x00" + name + fmt.Sprint(len(s.tunnels))))
	h := hex.EncodeToString(sum[:16])
	id := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	t := &simTunnel{id: id, name: name, access: key, state: tunnel.StateInactive}
	s.tunnels[id] = t
	log.Printf("dry-run tunnel: would create %s tunnel %q (id %s)", d.Info().ID, name, id)
	return d.tunnel(t), nil
}

func (d *dry) tunnel(t *simTunnel) tunnel.Tunnel {
	target := t.id + ".dryrun-tunnel.invalid"
	if d.Info().ID == "cloudflare" {
		target = t.id + ".cfargotunnel.com"
	}
	return tunnel.Tunnel{ID: t.id, Target: target, ConnectorToken: "dryrun-connector-" + t.id}
}

func (d *dry) lookup(config json.RawMessage, id string) (*simTunnel, error) {
	t, ok := d.store.tunnels[id]
	if !ok || t.deleted || t.access != accessKey(d.Info().ID, config) {
		return nil, tunnel.ErrTunnelNotFound
	}
	return t, nil
}

func (d *dry) SetRoutes(_ context.Context, config json.RawMessage, tunnelID string, routes []tunnel.Route) error {
	if err := tunnel.ValidateRoutes(routes); err != nil {
		return err
	}
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	t, err := d.lookup(config, tunnelID)
	if err != nil {
		return err
	}
	sorted := append([]tunnel.Route(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Hostname < sorted[j].Hostname })
	t.routes = sorted
	names := make([]string, len(sorted))
	for i, r := range sorted {
		names[i] = r.Hostname + "→" + r.Service
	}
	log.Printf("dry-run tunnel: would set routes of %s: [%s]", tunnelID, strings.Join(names, ", "))
	return nil
}

func (d *dry) CheckHostname(_ context.Context, _ json.RawMessage, _ string, hostname string, zone tunnel.ZoneRef) error {
	if err := tunnel.CheckZoneProvider(d.Info(), hostname, zone); err != nil {
		return err
	}
	d.store.mu.Lock()
	fail := d.store.failMode
	d.store.mu.Unlock()
	if fail == FailZoneAccount {
		return &tunnel.ZoneError{Code: tunnel.CodeZoneNotInAccount, Hostname: hostname, Zone: zone.Name,
			Detail: "simulated (NP_DRY_RUN_FAIL=" + FailZoneAccount + ")"}
	}
	return nil
}

func (d *dry) Status(_ context.Context, config json.RawMessage, tunnelID string) (tunnel.Status, error) {
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	t, err := d.lookup(config, tunnelID)
	if err != nil {
		return tunnel.Status{}, err
	}
	return tunnel.Status{State: t.state, Connections: t.connections}, nil
}

func (d *dry) DeleteTunnel(_ context.Context, config json.RawMessage, tunnelID string) error {
	d.store.mu.Lock()
	defer d.store.mu.Unlock()
	t, err := d.lookup(config, tunnelID)
	if err != nil {
		return nil // already gone
	}
	t.deleted = true
	log.Printf("dry-run tunnel: would delete tunnel %s", tunnelID)
	return nil
}
