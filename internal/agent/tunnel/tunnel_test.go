package tunnel

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// fakeRunner hands out fakeInstances whose readiness the test sets.
type fakeRunner struct {
	mu       sync.Mutex
	failNext int
	conns    int
	readyErr error
	started  []models.TunnelAssignment
	insts    []*fakeInstance
}

func (r *fakeRunner) Version() string { return "test" }

func (r *fakeRunner) Start(a models.TunnelAssignment) (Instance, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = append(r.started, a)
	if r.failNext > 0 {
		r.failNext--
		return nil, errors.New("boom")
	}
	i := &fakeInstance{r: r, done: make(chan struct{})}
	r.insts = append(r.insts, i)
	return i, nil
}

func (r *fakeRunner) set(conns int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns, r.readyErr = conns, err
}

func (r *fakeRunner) starts() []models.TunnelAssignment {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]models.TunnelAssignment(nil), r.started...)
}

func (r *fakeRunner) last() *fakeInstance {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.insts) == 0 {
		return nil
	}
	return r.insts[len(r.insts)-1]
}

type fakeInstance struct {
	r       *fakeRunner
	once    sync.Once
	done    chan struct{}
	mu      sync.Mutex
	stopped bool
}

func (i *fakeInstance) Ready(context.Context) (int, error) {
	i.r.mu.Lock()
	defer i.r.mu.Unlock()
	return i.r.conns, i.r.readyErr
}
func (i *fakeInstance) Done() <-chan struct{} { return i.done }
func (i *fakeInstance) ExitErr() error        { return errors.New("exit status 1") }
func (i *fakeInstance) exit()                 { i.once.Do(func() { close(i.done) }) }
func (i *fakeInstance) Stop() error {
	i.mu.Lock()
	i.stopped = true
	i.mu.Unlock()
	i.exit()
	return nil
}
func (i *fakeInstance) wasStopped() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.stopped
}

// fakeStore records what the Manager stores.
type fakeStore struct {
	mu      sync.Mutex
	saved   *models.TunnelAssignment
	saves   int
	removes int
}

func (s *fakeStore) SaveTunnel(a models.TunnelAssignment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = &a
	s.saves++
	return nil
}

func (s *fakeStore) RemoveTunnel() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = nil
	s.removes++
	return nil
}

func (s *fakeStore) get() (*models.TunnelAssignment, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saved, s.saves, s.removes
}

var assignment = models.TunnelAssignment{Type: TypeCloudflare, TunnelID: "t1", Token: testToken}

// fastManager returns a running Manager with short intervals.
func fastManager(t *testing.T, r Runner, s Store) *Manager {
	t.Helper()
	m := NewManager(r, s)
	m.PollInterval = 10 * time.Millisecond
	m.FirstBackoff = 20 * time.Millisecond
	m.MaxBackoff = 80 * time.Millisecond
	m.StartGrace = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	t.Cleanup(func() {
		cancel()
		m.Shutdown(time.Second)
	})
	return m
}

func waitState(t *testing.T, m *Manager, state string) *models.TunnelReport {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := m.Report()
		if r != nil && r.State == state {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("state %q not reached, report %+v", state, r)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Nothing assigned: no report, nothing started.
func TestManagerIdle(t *testing.T) {
	r := &fakeRunner{conns: 4}
	m := fastManager(t, r, nil)
	time.Sleep(50 * time.Millisecond)
	if m.Report() != nil || len(r.starts()) != 0 {
		t.Fatalf("idle manager: report %+v, starts %d", m.Report(), len(r.starts()))
	}
}

// /ready decides the state: all connections connected, some degraded, none
// starting within the grace and down after it.
func TestManagerReadiness(t *testing.T) {
	r := &fakeRunner{}
	s := &fakeStore{}
	changes := make(chan struct{}, 100)
	m := NewManager(r, s)
	m.PollInterval, m.FirstBackoff, m.MaxBackoff, m.StartGrace = 10*time.Millisecond, 20*time.Millisecond, 80*time.Millisecond, 200*time.Millisecond
	m.OnChange = func() { changes <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	defer func() { cancel(); m.Shutdown(time.Second) }()

	m.Assign(assignment)
	if saved, saves, _ := s.get(); saved == nil || *saved != assignment || saves != 1 {
		t.Fatalf("assignment not stored: %+v (%d saves)", saved, saves)
	}
	rep := waitState(t, m, models.TunnelConnectorStarting)
	if rep.Type != TypeCloudflare || rep.TunnelID != "t1" || rep.Version != "test" {
		t.Fatalf("report %+v", rep)
	}
	rep = waitState(t, m, models.TunnelConnectorDown)
	if rep.Error == "" {
		t.Fatal("down without a reason")
	}
	r.set(2, nil)
	if rep = waitState(t, m, models.TunnelConnectorDegraded); rep.Connections != 2 {
		t.Fatalf("degraded report %+v", rep)
	}
	r.set(FullConnections, nil)
	if rep = waitState(t, m, models.TunnelConnectorConnected); rep.Connections != FullConnections || rep.Error != "" {
		t.Fatalf("connected report %+v", rep)
	}
	r.set(0, errors.New("connection refused"))
	if rep = waitState(t, m, models.TunnelConnectorDown); rep.Error == "" {
		t.Fatalf("down report %+v", rep)
	}
	if len(r.starts()) != 1 {
		t.Fatalf("a connector that runs was restarted: %d starts", len(r.starts()))
	}
	if len(changes) == 0 {
		t.Fatal("no change announced")
	}
}

// Failed starts are retried with a growing pause until one works.
func TestManagerRestartBackoff(t *testing.T) {
	r := &fakeRunner{failNext: 3, conns: 4}
	m := fastManager(t, r, nil)
	m.Assign(assignment)
	rep := waitState(t, m, models.TunnelConnectorConnected)
	if n := len(r.starts()); n != 4 {
		t.Fatalf("starts = %d, want 3 failed + 1", n)
	}
	if rep.Error != "" {
		t.Fatalf("error kept after recovery: %+v", rep)
	}

	// An exit is noticed at once and the connector started again.
	first := r.last()
	first.exit()
	waitFor(t, "a restart after the exit", func() bool { return len(r.starts()) == 5 })
	waitState(t, m, models.TunnelConnectorConnected)
}

func TestBackoff(t *testing.T) {
	m := NewManager(nil, nil)
	for n, want := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 3: 20 * time.Second, 5: 80 * time.Second, 6: 2 * time.Minute, 20: 2 * time.Minute} {
		if got := m.backoff(n); got != want {
			t.Errorf("backoff(%d) = %s, want %s", n, got, want)
		}
	}
}

// The same assignment again changes nothing; a new token restarts the
// connector; an empty type stops it and deletes the stored assignment.
func TestManagerAssignChangeAndWithdraw(t *testing.T) {
	r := &fakeRunner{conns: 4}
	s := &fakeStore{}
	m := fastManager(t, r, s)
	m.Assign(assignment)
	waitState(t, m, models.TunnelConnectorConnected)
	first := r.last()

	m.Assign(assignment)
	time.Sleep(50 * time.Millisecond)
	if len(r.starts()) != 1 || first.wasStopped() {
		t.Fatal("an unchanged assignment restarted the connector")
	}
	if _, saves, _ := s.get(); saves != 1 {
		t.Fatalf("an unchanged assignment was stored again (%d saves)", saves)
	}

	renewed := assignment
	renewed.Token = testToken + "-renewed"
	m.Assign(renewed)
	waitFor(t, "a restart with the new token", func() bool {
		st := r.starts()
		return len(st) == 2 && st[1] == renewed
	})
	if !first.wasStopped() {
		t.Fatal("the old connector kept running")
	}
	waitState(t, m, models.TunnelConnectorConnected)

	m.Assign(models.TunnelAssignment{})
	waitFor(t, "the connector to stop", func() bool { return r.last().wasStopped() })
	if m.Report() != nil {
		t.Fatalf("report after withdrawal: %+v", m.Report())
	}
	if saved, _, removes := s.get(); saved != nil || removes != 1 {
		t.Fatalf("stored assignment after withdrawal: %+v (%d removes)", saved, removes)
	}
}

// Restore runs a stored assignment without storing it again; Revoke stops
// it and deletes the file.
func TestManagerRestoreAndRevoke(t *testing.T) {
	r := &fakeRunner{conns: 4}
	s := &fakeStore{}
	m := fastManager(t, r, s)
	m.Restore(assignment)
	waitState(t, m, models.TunnelConnectorConnected)
	if _, saves, _ := s.get(); saves != 0 {
		t.Fatal("a restored assignment was stored again")
	}
	m.Revoke()
	waitFor(t, "the connector to stop", func() bool { return r.last().wasStopped() })
	if _, _, removes := s.get(); removes != 1 || m.Report() != nil {
		t.Fatalf("after revoke: %d removes, report %+v", removes, m.Report())
	}
}

// A type this agent has no connector for, or no connector at all, is
// reported as down with the reason, not started.
func TestManagerRefusesWhatItCannotRun(t *testing.T) {
	r := &fakeRunner{conns: 4}
	m := fastManager(t, r, nil)
	m.Assign(models.TunnelAssignment{Type: "ngrok", TunnelID: "x", Token: "y"})
	if rep := waitState(t, m, models.TunnelConnectorDown); rep.Error == "" || len(r.starts()) != 0 {
		t.Fatalf("report %+v, starts %d", rep, len(r.starts()))
	}

	none := fastManager(t, nil, nil)
	none.Assign(assignment)
	if rep := waitState(t, none, models.TunnelConnectorDown); rep.Error == "" || rep.Version != "" {
		t.Fatalf("report without a connector %+v", rep)
	}
}

// Shutdown waits until Run has stopped the connector.
func TestManagerShutdownStopsConnector(t *testing.T) {
	r := &fakeRunner{conns: 4}
	m := NewManager(r, nil)
	m.PollInterval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	m.Assign(assignment)
	waitState(t, m, models.TunnelConnectorConnected)
	cancel()
	m.Shutdown(time.Second)
	if !r.last().wasStopped() {
		t.Fatal("connector still running after Shutdown")
	}
}

// The dry-run connector: NP_DRY_RUN_TUNNEL_FAIL=<n> fails n starts and then
// connects, "down" never connects.
func TestSimulated(t *testing.T) {
	cases := []struct {
		env      string
		wantErr  bool
		state    string
		minStart int
	}{
		{"", false, models.TunnelConnectorConnected, 1},
		{"2", false, models.TunnelConnectorConnected, 3},
		{"down", false, models.TunnelConnectorDown, 1},
		{"DOWN", false, models.TunnelConnectorDown, 1},
		{"-1", true, models.TunnelConnectorConnected, 1},
		{"sometimes", true, models.TunnelConnectorConnected, 1},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			sim, err := ParseSimulation(tc.env)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseSimulation(%q) err = %v", tc.env, err)
			}
			m := fastManager(t, sim, nil)
			m.Assign(assignment)
			rep := waitState(t, m, tc.state)
			if rep.Version != SimulatedVersion || sim.Starts() < tc.minStart {
				t.Fatalf("report %+v after %d starts", rep, sim.Starts())
			}
		})
	}
}

// With the production poll interval (15 s) a failed start is still tried
// again once its pause is over, not on the next readiness tick.
func TestManagerRetryWakesAtBackoff(t *testing.T) {
	r := &fakeRunner{failNext: 1, conns: 4}
	m := NewManager(r, nil)
	m.FirstBackoff = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	go m.Run(ctx)
	defer func() { cancel(); m.Shutdown(time.Second) }()
	m.Assign(assignment)
	waitFor(t, "the second start", func() bool { return len(r.starts()) == 2 })
}

// failingStore fails its first save.
type failingStore struct {
	fakeStore
	failFirst bool
}

func (s *failingStore) SaveTunnel(a models.TunnelAssignment) error {
	s.mu.Lock()
	fail := s.failFirst
	s.failFirst = false
	s.mu.Unlock()
	if fail {
		return errors.New("disk full")
	}
	return s.fakeStore.SaveTunnel(a)
}

// A failed save is tried again when the orchestrator sends the same
// assignment again; a successful one is not repeated.
func TestManagerRetriesFailedSave(t *testing.T) {
	s := &failingStore{failFirst: true}
	m := fastManager(t, &fakeRunner{conns: 4}, s)
	m.Assign(assignment)
	if saved, _, _ := s.get(); saved != nil {
		t.Fatal("first save should have failed")
	}
	m.Assign(assignment)
	m.Assign(assignment)
	if saved, saves, _ := s.get(); saved == nil || saves != 1 {
		t.Fatalf("after resend: %+v, %d saves", saved, saves)
	}
}
