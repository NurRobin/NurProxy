//go:build linux

package helper

import (
	"context"
	"os"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverypolicy"
)

type fakeManagedAccessHost struct {
	facts    managedAccessFacts
	repaired int
	restored int
}

func (h *fakeManagedAccessHost) Inspect() (managedAccessFacts, error) { return h.facts, nil }
func (h *fakeManagedAccessHost) Repair(uid, gid uint32, mode uint32) error {
	h.repaired++
	h.facts.UID, h.facts.GID, h.facts.Mode = uid, gid, mode
	return nil
}
func (h *fakeManagedAccessHost) Restore(snapshot managedAccessFacts) error {
	h.restored++
	h.facts = snapshot
	return nil
}

func TestManagedAccessActionRepairsOnlyExclusiveStagingDirectory(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	journal, err := NewJournal(dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	stagingDir := instance.For("").HelperStagingDir
	host := &fakeManagedAccessHost{facts: managedAccessFacts{Path: stagingDir, Exists: true, Directory: true, UID: 0, GID: 0, Mode: 0o700}}
	action, err := newManagedAccessAction("nginx", stagingDir, 1001, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairManagedPathAccess, LogicalTarget: helperprotocol.LogicalTargetManagedPath, DiagnosticReference: "diagnostic-1"}
	material, err := action.Plan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	want := recoverypolicy.HardDiagnosticFingerprint(recoverymodel.CodePermissionDenied, "nginx", "permission_denied", nil)
	if material.ResourceFingerprint != want {
		t.Fatalf("fingerprint = %s, want %s", material.ResourceFingerprint, want)
	}
	plan := helperprotocol.HelperPlan{Action: request.Action, ExecutionPlanHash: material.ExecutionPlanHash}
	prepared, err := action.Prepare(context.Background(), "operation-1", plan)
	if err != nil {
		t.Fatal(err)
	}
	result, err := action.Execute(context.Background(), "operation-1", plan, prepared)
	if err != nil || !result.Validated || host.facts.GID != 1001 || host.facts.Mode != 0o770 {
		t.Fatalf("execute = %+v, %v facts=%+v", result, err, host.facts)
	}
	if err := action.Rollback(context.Background(), "operation-1", plan, prepared); err != nil || host.restored != 1 || host.facts.Mode != 0o700 {
		t.Fatalf("rollback err=%v facts=%+v", err, host.facts)
	}
}

func TestManagedAccessActionRefusesNonExclusiveOrAlreadyCorrectTarget(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	journal, _ := NewJournal(dir, uint32(os.Getuid()))
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairManagedPathAccess, LogicalTarget: helperprotocol.LogicalTargetManagedPath, DiagnosticReference: "diagnostic-1"}
	for name, facts := range map[string]managedAccessFacts{
		"shared":  {Path: "/etc/nginx/sites-available", Exists: true, Directory: true, UID: 0, GID: 1001, Mode: 0o770},
		"correct": {Path: instance.For("").HelperStagingDir, Exists: true, Directory: true, UID: 0, GID: 1001, Mode: 0o770},
	} {
		t.Run(name, func(t *testing.T) {
			action, _ := newManagedAccessAction("nginx", instance.For("").HelperStagingDir, 1001, journal, &fakeManagedAccessHost{facts: facts})
			if _, err := action.Plan(context.Background(), request); err == nil {
				t.Fatal("unsafe or stale access repair planned")
			}
		})
	}
}

func TestManagedAccessPathBindsInstanceStaging(t *testing.T) {
	for name, want := range map[string]string{
		"":               "/var/lib/nurproxy-agent/helper-staging",
		instance.Default: "/var/lib/nurproxy-agent/helper-staging",
		"alpha":          "/var/lib/nurproxy-agent/instances/alpha/helper-staging",
	} {
		got, err := managedAccessPathFor(name)
		if err != nil || got != want {
			t.Fatalf("managedAccessPathFor(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"../alpha", "helper", "Alpha"} {
		if _, err := managedAccessPathFor(name); err == nil {
			t.Fatalf("invalid instance %q got a staging path", name)
		}
	}
	if managedAccessTrustRoot != "/var/lib/nurproxy-agent" {
		t.Fatalf("managed access trust root = %q", managedAccessTrustRoot)
	}
}

func TestManagedAccessActionNamedInstanceRepairsOnlyItsOwnStaging(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	journal, err := NewJournal(dir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	stagingDir, err := managedAccessPathFor("alpha")
	if err != nil {
		t.Fatal(err)
	}
	request := helperprotocol.PlanActionRequest{RequestID: "request-1", Action: helperprotocol.ActionRepairManagedPathAccess, LogicalTarget: helperprotocol.LogicalTargetManagedPath, DiagnosticReference: "diagnostic-1"}
	host := &fakeManagedAccessHost{facts: managedAccessFacts{Path: stagingDir, Exists: true, Directory: true, UID: 0, GID: 0, Mode: 0o700}}
	action, err := newManagedAccessAction("nginx", stagingDir, 2001, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	material, err := action.Plan(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	plan := helperprotocol.HelperPlan{Action: request.Action, ExecutionPlanHash: material.ExecutionPlanHash}
	prepared, err := action.Prepare(context.Background(), "operation-alpha", plan)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := action.Execute(context.Background(), "operation-alpha", plan, prepared); err != nil || !result.Validated || host.facts.GID != 2001 {
		t.Fatalf("execute = %+v, %v facts=%+v", result, err, host.facts)
	}
	for name, path := range map[string]string{
		"default staging":        instance.For("").HelperStagingDir,
		"other instance staging": instance.For("beta").HelperStagingDir,
	} {
		t.Run(name, func(t *testing.T) {
			foreign := &fakeManagedAccessHost{facts: managedAccessFacts{Path: path, Exists: true, Directory: true, UID: 0, GID: 0, Mode: 0o700}}
			action, _ := newManagedAccessAction("nginx", stagingDir, 2001, journal, foreign)
			if _, err := action.Plan(context.Background(), request); err == nil {
				t.Fatal("named helper planned access repair outside its own staging")
			}
		})
	}
	for _, path := range []string{"", "relative/staging", "/var/lib/../etc"} {
		if _, err := newManagedAccessAction("nginx", path, 2001, journal, host); err == nil {
			t.Fatalf("access action accepted staging path %q", path)
		}
	}
}
