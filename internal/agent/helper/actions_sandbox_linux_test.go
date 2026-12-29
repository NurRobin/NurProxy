//go:build linux

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverypolicy"
)

type fakeSandboxHost struct {
	target   agentSandboxTarget
	facts    agentSandboxFacts
	installs int
	restores int
}

func (h *fakeSandboxHost) Inspect(context.Context) (agentSandboxFacts, error) { return h.facts, nil }
func (h *fakeSandboxHost) Install(context.Context) error {
	h.installs++
	h.facts.DropInExists = true
	h.facts.DropInDigest = h.target.digest
	h.facts.StateWritable = true
	h.facts.StagingWritable = true
	return nil
}
func (h *fakeSandboxHost) Restore(_ context.Context, snapshot agentSandboxFacts) error {
	h.restores++
	h.facts = snapshot
	return nil
}

func TestAgentSandboxActionPlansAppliesAndRollsBackExactDropIn(t *testing.T) {
	journalDir := t.TempDir()
	if err := os.Chmod(journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(journalDir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	target := mustSandboxTarget(t, "")
	host := &fakeSandboxHost{target: target, facts: agentSandboxFacts{Unit: target.unit, LoadState: "loaded", Active: true, DropInContent: []byte{}}}
	action, err := newAgentSandboxAction("nginx", target, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairAgentSandboxPaths, LogicalTarget: helperprotocol.LogicalTargetAgentUnit, DiagnosticReference: "diagnostic-1"}
	plan, err := action.Plan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	want := recoverypolicy.HardDiagnosticFingerprint(recoverymodel.CodeSystemdSandboxDenied, "nginx", "systemd_sandbox", nil)
	if plan.ResourceFingerprint != want || plan.RollbackCoverage != helperprotocol.RollbackCoverageFull {
		t.Fatalf("plan = %+v", plan)
	}
	helperPlan := helperprotocol.HelperPlan{Action: request.Action, ExecutionPlanHash: plan.ExecutionPlanHash}
	prepared, err := action.Prepare(context.Background(), "operation-1", helperPlan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := action.Execute(context.Background(), "operation-1", helperPlan, prepared)
	if err != nil || !result.Mutated || !result.Validated || host.installs != 1 {
		t.Fatalf("execute = %+v, %v installs=%d", result, err, host.installs)
	}
	if err := action.Rollback(context.Background(), "operation-1", helperPlan, prepared); err != nil || host.restores != 1 || host.facts.DropInExists {
		t.Fatalf("rollback err=%v restores=%d facts=%+v", err, host.restores, host.facts)
	}
}

func TestAgentSandboxActionRefusesAlreadySatisfiedOrForeignDropIn(t *testing.T) {
	journalDir := t.TempDir()
	if err := os.Chmod(journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(journalDir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairAgentSandboxPaths, LogicalTarget: helperprotocol.LogicalTargetAgentUnit, DiagnosticReference: "diagnostic-1"}
	target := mustSandboxTarget(t, "")
	for name, facts := range map[string]agentSandboxFacts{
		"satisfied": {Unit: target.unit, LoadState: "loaded", Active: true, DropInExists: true, DropInDigest: target.digest, StateWritable: true, StagingWritable: true},
		"foreign":   {Unit: target.unit, LoadState: "loaded", Active: true, DropInExists: true, DropInDigest: "foreign"},
	} {
		t.Run(name, func(t *testing.T) {
			action, _ := newAgentSandboxAction("nginx", target, journal, &fakeSandboxHost{target: target, facts: facts})
			if _, err := action.Plan(context.Background(), request); err == nil {
				t.Fatal("unsafe or stale sandbox repair was planned")
			}
		})
	}
}

func mustSandboxTarget(t *testing.T, name string) agentSandboxTarget {
	t.Helper()
	target, err := agentSandboxTargetFor(name)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestAgentSandboxTargetDefaultIsUnchanged(t *testing.T) {
	for _, name := range []string{"", instance.Default} {
		target := mustSandboxTarget(t, name)
		if target.unit != "nurproxy-agent.service" ||
			target.dropIn != "/etc/systemd/system/nurproxy-agent.service.d/50-nurproxy-recovery-paths.conf" ||
			target.stateDir != "/var/lib/nurproxy-agent/state" || target.stageDir != "/var/lib/nurproxy-agent/helper-staging" {
			t.Fatalf("default sandbox target = %+v", target)
		}
		wantContent := proxy.StampManagedArtifact("[Service]\nReadWritePaths=/var/lib/nurproxy-agent/state /var/lib/nurproxy-agent/helper-staging\n")
		digest := sha256.Sum256([]byte(wantContent))
		if string(target.content) != wantContent || target.digest != hex.EncodeToString(digest[:]) {
			t.Fatalf("default drop-in content = %q digest %s", target.content, target.digest)
		}
	}
}

func TestAgentSandboxTargetBindsNamedInstance(t *testing.T) {
	target := mustSandboxTarget(t, "alpha")
	if target.unit != "nurproxy-agent@alpha.service" ||
		target.dropIn != "/etc/systemd/system/nurproxy-agent@alpha.service.d/50-nurproxy-recovery-paths.conf" ||
		target.stateDir != "/var/lib/nurproxy-agent/instances/alpha/state" ||
		target.stageDir != "/var/lib/nurproxy-agent/instances/alpha/helper-staging" {
		t.Fatalf("alpha sandbox target = %+v", target)
	}
	want := "ReadWritePaths=/var/lib/nurproxy-agent/instances/alpha/state /var/lib/nurproxy-agent/instances/alpha/helper-staging\n"
	if !strings.Contains(string(target.content), want) || strings.Contains(string(target.content), "/var/lib/nurproxy-agent/state") {
		t.Fatalf("alpha drop-in content = %q", target.content)
	}
	if target.digest == mustSandboxTarget(t, "").digest || target.digest == mustSandboxTarget(t, "beta").digest {
		t.Fatal("instance drop-ins share a digest")
	}
	for _, name := range []string{"../alpha", "helper", "Alpha"} {
		if _, err := agentSandboxTargetFor(name); err == nil {
			t.Fatalf("invalid instance %q got a sandbox target", name)
		}
	}
}

func TestAgentSandboxActionNamedInstanceRepairsOnlyItsOwnUnit(t *testing.T) {
	journalDir := t.TempDir()
	if err := os.Chmod(journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(journalDir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairAgentSandboxPaths, LogicalTarget: helperprotocol.LogicalTargetAgentUnit, DiagnosticReference: "diagnostic-1"}
	target := mustSandboxTarget(t, "alpha")

	host := &fakeSandboxHost{target: target, facts: agentSandboxFacts{Unit: target.unit, LoadState: "loaded", Active: true, DropInContent: []byte{}}}
	action, err := newAgentSandboxAction("nginx", target, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := action.Plan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.Steps[2].Summary, "nurproxy-agent@alpha.service") {
		t.Fatalf("restart step = %q", plan.Steps[2].Summary)
	}
	helperPlan := helperprotocol.HelperPlan{Action: request.Action, ExecutionPlanHash: plan.ExecutionPlanHash}
	prepared, err := action.Prepare(context.Background(), "operation-alpha", helperPlan)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := action.Execute(context.Background(), "operation-alpha", helperPlan, prepared); err != nil || !result.Validated {
		t.Fatalf("execute = %+v, %v", result, err)
	}

	defaultTarget := mustSandboxTarget(t, "")
	for name, facts := range map[string]agentSandboxFacts{
		"default unit":    {Unit: defaultTarget.unit, LoadState: "loaded", Active: true},
		"other instance":  {Unit: "nurproxy-agent@beta.service", LoadState: "loaded", Active: true},
		"default drop-in": {Unit: target.unit, LoadState: "loaded", Active: true, DropInExists: true, DropInDigest: defaultTarget.digest},
	} {
		t.Run(name, func(t *testing.T) {
			action, _ := newAgentSandboxAction("nginx", target, journal, &fakeSandboxHost{target: target, facts: facts})
			if _, err := action.Plan(context.Background(), request); err == nil {
				t.Fatal("named helper planned a repair of a unit or drop-in that is not its own")
			}
		})
	}
	t.Run("default snapshot", func(t *testing.T) {
		defaultHost := &fakeSandboxHost{target: defaultTarget, facts: agentSandboxFacts{Unit: defaultTarget.unit, LoadState: "loaded", Active: true, DropInContent: []byte{}}}
		defaultAction, _ := newAgentSandboxAction("nginx", defaultTarget, journal, defaultHost)
		prepared, err := defaultAction.Prepare(context.Background(), "operation-default", helperprotocol.HelperPlan{Action: request.Action})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := action.loadSnapshot("operation-default", prepared); err == nil {
			t.Fatal("named helper accepted a snapshot of the default unit")
		}
	})
	if _, err := newAgentSandboxAction("nginx", agentSandboxTarget{}, journal, host); err == nil {
		t.Fatal("sandbox action accepted an empty target")
	}
}

// newSystemSandboxHost is the real systemd host against a stub systemctl. The
// stub's unit exposes what FILE unit-paths lists, plus the drop-in's paths once
// it was reloaded and restarted; a file no-effect hides those, and a file
// fail-restart makes every restart fail.
func newSystemSandboxHost(t *testing.T, unitPaths string) (systemAgentSandboxHost, string) {
	t.Helper()
	dir := t.TempDir()
	units := filepath.Join(dir, "system")
	if err := os.Mkdir(units, 0o755); err != nil {
		t.Fatal(err)
	}
	target := mustSandboxTarget(t, "")
	target.dropIn = filepath.Join(units, target.unit+".d", agentSandboxDropInName)
	if err := os.WriteFile(filepath.Join(dir, "unit-paths"), []byte(unitPaths), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
cd "` + dir + `" || exit 1
printf '%s\n' "$*" >> calls
case "$1" in
  show)
    extra=
    if [ -e loaded ] && [ ! -e no-effect ]; then extra=" $(cat loaded)"; fi
    echo "LoadState=loaded"
    echo "ActiveState=active"
    echo "ReadWritePaths=$(cat unit-paths)$extra"
    ;;
  daemon-reload)
    rm -f loaded
    if [ -e "` + target.dropIn + `" ]; then sed -n 's/^ReadWritePaths=//p' "` + target.dropIn + `" > loaded; fi
    ;;
  restart)
    if [ -e fail-restart ]; then exit 1; fi
    ;;
esac
`
	systemctl := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(systemctl, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return systemAgentSandboxHost{systemctl: systemctl, target: target, ownerUID: uint32(os.Getuid())}, dir
}

func TestSystemAgentSandboxHostReadsReadWritePaths(t *testing.T) {
	const state, staging = "/var/lib/nurproxy-agent/state", "/var/lib/nurproxy-agent/helper-staging"
	for name, test := range map[string]struct {
		paths                          string
		stateWritable, stagingWritable bool
	}{
		"packaged unit":  {state + " " + staging + " -/run/nurproxy-agent-locks", true, true},
		"prefixed":       {"-" + state + " -+" + staging, true, true},
		"staging absent": {state, true, false},
		"other instance": {"/var/lib/nurproxy-agent/instances/work/state", false, false},
		"none":           {"", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			host, _ := newSystemSandboxHost(t, test.paths)
			facts, err := host.Inspect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !facts.Active || facts.LoadState != "loaded" || facts.StateWritable != test.stateWritable || facts.StagingWritable != test.stagingWritable {
				t.Errorf("facts = %+v", facts)
			}
		})
	}
}

// The whole repair through the engine: only a rollback that cannot be proven
// may open the breaker, because it stops every later change on the host.
func TestEngineAgentSandboxRepair(t *testing.T) {
	for name, test := range map[string]struct {
		marker     string // file that makes the stub misbehave
		prepare    func(*testing.T, systemAgentSandboxHost)
		state      helperprotocol.JournalState
		dropIn     bool
		breaker    bool
		noRestarts bool
	}{
		"succeeds":                      {state: helperprotocol.JournalSucceeded, dropIn: true},
		"has no effect":                 {marker: "no-effect", state: helperprotocol.JournalRolledBack},
		"agent does not start again":    {marker: "fail-restart", state: helperprotocol.JournalRollbackFailed, breaker: true},
		"drop-in directory not trusted": {prepare: untrustedDropInDirectory, state: helperprotocol.JournalRolledBack, noRestarts: true},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newEngineFixture(t)
			host, dir := newSystemSandboxHost(t, "/var/lib/nurproxy-agent/state")
			if test.marker != "" {
				if err := os.WriteFile(filepath.Join(dir, test.marker), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if test.prepare != nil {
				test.prepare(t, host)
			}
			action, err := newAgentSandboxAction("nginx", host.target, fixture.journal, host)
			if err != nil {
				t.Fatal(err)
			}
			fixture.engine.actions[helperprotocol.ActionRepairAgentSandboxPaths] = action
			plan, err := fixture.engine.Plan(context.Background(), helperprotocol.PlanActionRequest{
				RequestID: "request-1", Action: helperprotocol.ActionRepairAgentSandboxPaths,
				LogicalTarget: helperprotocol.LogicalTargetAgentUnit, DiagnosticReference: "diagnostic-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := fixture.engine.Execute(context.Background(), fixture.executeRequest(t, plan.Envelope.Payload, nil))
			if err != nil {
				t.Fatal(err)
			}
			if got := receipt.Envelope.Payload; got.State != test.state {
				t.Errorf("state = %s (%s), want %s", got.State, got.SanitizedResult, test.state)
			}
			if got := fixture.journal.BreakerOpen(); got != test.breaker {
				t.Errorf("breaker open = %v, want %v", got, test.breaker)
			}
			if _, err := os.Lstat(host.target.dropIn); (err == nil) != test.dropIn {
				t.Errorf("drop-in: %v, want present %v", err, test.dropIn)
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			if test.noRestarts && strings.Contains(string(calls), "restart") {
				t.Errorf("agent restarted although nothing changed:\n%s", calls)
			}
		})
	}
}

func untrustedDropInDirectory(t *testing.T, host systemAgentSandboxHost) {
	t.Helper()
	dir := filepath.Dir(host.target.dropIn)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
}

// The request's deadline may be used up by the failed restart; the rollback
// must run all the same.
func TestAgentSandboxRollbackOutlivesRequest(t *testing.T) {
	fixture := newEngineFixture(t)
	host, _ := newSystemSandboxHost(t, "")
	action, err := newAgentSandboxAction("nginx", host.target, fixture.journal, host)
	if err != nil {
		t.Fatal(err)
	}
	plan := helperprotocol.HelperPlan{Action: helperprotocol.ActionRepairAgentSandboxPaths}
	prepared, err := action.Prepare(context.Background(), "operation-1", plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := host.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := action.Rollback(expired, "operation-1", plan, prepared); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(host.target.dropIn); !os.IsNotExist(err) {
		t.Errorf("drop-in still there: %v", err)
	}
}
