//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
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

// TestSystemManagedAccessHostChecksEveryAncestorUpToTrustRoot guards the
// ancestor check of the access action: a named instance's staging sits under
// instances/NAME, and if the agent could write to or swap any directory on
// that way it could redirect the path-following chown/chmod of Repair.
func TestSystemManagedAccessHostChecksEveryAncestorUpToTrustRoot(t *testing.T) {
	owner := uint32(os.Getuid())
	mkdir := func(t *testing.T, path string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name    string
		root    bool
		layout  func(t *testing.T, root string) string
		wantErr bool
	}{
		{name: "default staging directly below trust root", layout: func(t *testing.T, root string) string {
			staging := filepath.Join(root, "helper-staging")
			mkdir(t, staging, 0o770)
			return staging
		}},
		{name: "named staging below instances/NAME", layout: func(t *testing.T, root string) string {
			mkdir(t, filepath.Join(root, "instances"), 0o755)
			mkdir(t, filepath.Join(root, "instances", "dwl"), 0o755)
			staging := filepath.Join(root, "instances", "dwl", "helper-staging")
			mkdir(t, staging, 0o770)
			return staging
		}},
		{name: "group-writable instances directory", wantErr: true, layout: func(t *testing.T, root string) string {
			mkdir(t, filepath.Join(root, "instances", "dwl", "helper-staging"), 0o770)
			mkdir(t, filepath.Join(root, "instances", "dwl"), 0o755)
			mkdir(t, filepath.Join(root, "instances"), 0o775)
			return filepath.Join(root, "instances", "dwl", "helper-staging")
		}},
		{name: "world-writable instance directory", wantErr: true, layout: func(t *testing.T, root string) string {
			mkdir(t, filepath.Join(root, "instances", "dwl", "helper-staging"), 0o770)
			mkdir(t, filepath.Join(root, "instances"), 0o755)
			mkdir(t, filepath.Join(root, "instances", "dwl"), 0o757)
			return filepath.Join(root, "instances", "dwl", "helper-staging")
		}},
		{name: "group-writable trust root", wantErr: true, layout: func(t *testing.T, root string) string {
			staging := filepath.Join(root, "helper-staging")
			mkdir(t, staging, 0o770)
			mkdir(t, root, 0o775)
			return staging
		}},
		{name: "symlinked instance directory", wantErr: true, layout: func(t *testing.T, root string) string {
			elsewhere := filepath.Join(filepath.Dir(root), "elsewhere")
			mkdir(t, filepath.Join(elsewhere, "helper-staging"), 0o770)
			mkdir(t, filepath.Join(root, "instances"), 0o755)
			if err := os.Symlink(elsewhere, filepath.Join(root, "instances", "dwl")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "instances", "dwl", "helper-staging")
		}},
		{name: "staging outside trust root", wantErr: true, layout: func(t *testing.T, root string) string {
			staging := filepath.Join(filepath.Dir(root), "outside", "helper-staging")
			mkdir(t, staging, 0o770)
			return staging
		}},
		{name: "instance directory owned by another uid", root: true, wantErr: true, layout: func(t *testing.T, root string) string {
			mkdir(t, filepath.Join(root, "instances", "dwl", "helper-staging"), 0o770)
			mkdir(t, filepath.Join(root, "instances"), 0o755)
			if err := os.Chown(filepath.Join(root, "instances", "dwl"), 65534, 65534); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, "instances", "dwl", "helper-staging")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.root && os.Geteuid() != 0 {
				t.Skip("changing a directory's owner needs root")
			}
			base := t.TempDir()
			root := filepath.Join(base, "nurproxy-agent")
			mkdir(t, root, 0o755)
			staging := tt.layout(t, root)
			host := systemManagedAccessHost{path: staging, trustRoot: root, ownerUID: owner}
			facts, err := host.Inspect()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Inspect accepted %s: %#v", staging, facts)
				}
				return
			}
			if err != nil || !facts.Exists || !facts.Directory || facts.Path != staging || facts.UID != owner {
				t.Fatalf("Inspect = %#v, %v", facts, err)
			}
		})
	}
	t.Run("owner other than the expected uid", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "nurproxy-agent")
		mkdir(t, filepath.Join(root, "helper-staging"), 0o770)
		mkdir(t, root, 0o755)
		host := systemManagedAccessHost{path: filepath.Join(root, "helper-staging"), trustRoot: root, ownerUID: owner + 1}
		if _, err := host.Inspect(); err == nil {
			t.Fatal("Inspect accepted ancestors not owned by the expected uid")
		}
	})
	t.Run("zero value host refuses", func(t *testing.T) {
		if _, err := (systemManagedAccessHost{path: filepath.Join(t.TempDir(), "helper-staging")}).Inspect(); err == nil {
			t.Fatal("host without trust root accepted a path")
		}
	})
}
