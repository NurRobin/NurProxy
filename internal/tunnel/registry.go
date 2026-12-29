package tunnel

import (
	"fmt"
	"sort"
	"sync"
)

var (
	mu        sync.RWMutex
	providers = make(map[string]Provider)
)

// Register adds a tunnel type. Providers call it from init(); a second
// registration with the same ID replaces the first.
func Register(p Provider) {
	mu.Lock()
	defer mu.Unlock()
	providers[p.Info().ID] = p
}

// Get returns the registered tunnel type with the given ID.
func Get(id string) (Provider, error) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := providers[id]
	if !ok {
		return nil, fmt.Errorf("tunnel type %q not registered", id)
	}
	return p, nil
}

// List returns the registered tunnel types' metadata, ordered by ID.
func List() []Info {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Info, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.Info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
