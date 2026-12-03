package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// SimulatedVersion is the version a dry-run connector reports.
const SimulatedVersion = "dry-run"

// Simulated stands in for cloudflared in dry-run: no process, no network.
// Its behavior comes from NP_DRY_RUN_TUNNEL_FAIL (see ParseSimulation).
type Simulated struct {
	mu        sync.Mutex
	failsLeft int
	down      bool
	starts    int
}

// ParseSimulation reads NP_DRY_RUN_TUNNEL_FAIL: empty connects at once; a
// number n makes the first n starts fail, after which the connector connects
// (a connector that recovers); "down" starts the connector but never lets it
// connect (a tunnel that stays down).
func ParseSimulation(v string) (*Simulated, error) {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return &Simulated{}, nil
	case strings.EqualFold(v, "down"):
		return &Simulated{down: true}, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return &Simulated{}, fmt.Errorf("NP_DRY_RUN_TUNNEL_FAIL=%q: want a number of failed starts or \"down\"", v)
	}
	return &Simulated{failsLeft: n}, nil
}

// Version reports SimulatedVersion.
func (s *Simulated) Version() string { return SimulatedVersion }

// Starts is how many starts were attempted.
func (s *Simulated) Starts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts
}

// Start "launches" a connector, failing while failsLeft lasts.
func (s *Simulated) Start(a models.TunnelAssignment) (Instance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts++
	if a.Token == "" {
		return nil, errors.New("the assignment carries no connector token")
	}
	if s.failsLeft > 0 {
		s.failsLeft--
		return nil, errors.New("connector failed to start (simulated in dry-run)")
	}
	conns := FullConnections
	if s.down {
		conns = 0
	}
	return &simInstance{conns: conns, done: make(chan struct{})}, nil
}

type simInstance struct {
	conns int
	once  sync.Once
	done  chan struct{}
}

func (i *simInstance) Ready(context.Context) (int, error) { return i.conns, nil }
func (i *simInstance) Done() <-chan struct{}              { return i.done }
func (i *simInstance) ExitErr() error                     { return nil }
func (i *simInstance) Stop() error {
	i.once.Do(func() { close(i.done) })
	return nil
}
