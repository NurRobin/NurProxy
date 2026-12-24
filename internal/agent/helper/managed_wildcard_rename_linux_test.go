//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const (
	previousWildcardFile = "nurproxy-_wildcard.example.com.conf"
	currentWildcardFile  = "nurproxy-~997_wildcard.example.com.conf"
	// foreignWildcardRaw serves the wildcard through its own ServerName, which
	// the helper policy refuses for a new file.
	foreignWildcardRaw = `<VirtualHost *:80>
    ServerName wild.example.com
    ServerAlias *.example.com
    ProxyPass / http://10.0.0.2:8080/
</VirtualHost>
`
)

// newWildcardRenameTest is an Apache apply for *.example.com whose raw config
// is live under the file name from before the wildcard rename.
func newWildcardRenameTest(t *testing.T, live string) apacheApplyTest {
	t.Helper()
	test := newApacheManagedApplyTest(t)
	test.intent.Routes[0].Route.Host = "*.example.com"
	layout := test.action.layout
	path := filepath.Join(layout.AvailableDir, previousWildcardFile)
	if err := os.WriteFile(path, []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(layout.EnabledDir, previousWildcardFile)); err != nil {
		t.Fatal(err)
	}
	return test
}

// files lists the names in the available directory, failing when the enabled
// directory holds others.
func (a apacheApplyTest) files() string {
	a.t.Helper()
	list := func(dir string) string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			a.t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return strings.Join(names, " ")
	}
	available, enabled := list(a.action.layout.AvailableDir), list(a.action.layout.EnabledDir)
	if available != enabled {
		a.t.Fatalf("available = %q, enabled = %q", available, enabled)
	}
	return available
}

func (a apacheApplyTest) apply() (ActionResult, func()) {
	a.t.Helper()
	ctx, action, intent := context.Background(), a.action, *a.intent
	material, err := action.Plan(ctx, intent)
	if err != nil {
		a.t.Fatal(err)
	}
	plan := helperprotocol.ManagedApplyPlan{OperationID: intent.OperationID, CustomPolicyVersion: material.CustomPolicyVersion,
		ExecutionPlanHash: material.ExecutionPlanHash, ResourceFingerprint: material.ResourceFingerprint, RollbackCoverage: material.RollbackCoverage}
	prepared, err := action.Prepare(ctx, intent.OperationID, plan, intent)
	if err != nil {
		a.t.Fatal(err)
	}
	result, err := action.Execute(ctx, intent.OperationID, plan, intent, prepared)
	if err != nil {
		a.t.Fatal(err)
	}
	return result, func() {
		if err := action.Rollback(ctx, intent.OperationID, plan, intent, prepared); err != nil {
			a.t.Fatal(err)
		}
	}
}

func (a apacheApplyTest) deleteRoute() {
	a.intent.Resources = []string{}
	a.intent.Routes = []proxymodel.RouteIntent{}
	a.intent.DeletionSet = []helperprotocol.ManagedDeletion{{ResourceID: "domain-1", Backend: "apache", Host: "*.example.com"}}
}

// An update alone changes nothing: the unchanged raw config stays live under
// its previous name and is attested there.
func TestWildcardRenameKeepsUnchangedRawConfig(t *testing.T) {
	for name, live := range map[string]string{"marked": proxy.StampManagedArtifact(foreignWildcardRaw), "unmarked": foreignWildcardRaw} {
		t.Run(name, func(t *testing.T) {
			test := newWildcardRenameTest(t, live)
			test.set(foreignWildcardRaw)
			result, _ := test.apply()
			if result.Mutated || len(result.ManagedArtifacts) != 1 || filepath.Base(result.ManagedArtifacts[0].TargetPath) != previousWildcardFile {
				t.Fatalf("result = %+v, want the live file attested unchanged", result)
			}
			if strings.Contains(result.SanitizedResult, helperprotocol.ManagedLeftoverVhostsNote) || test.files() != previousWildcardFile {
				t.Fatalf("files = %q, result = %q", test.files(), result.SanitizedResult)
			}
		})
	}
}

// A new config or a deletion takes the marked previous file and its link with
// it, and a rollback brings both back.
func TestWildcardRenameRemovesPreviousFile(t *testing.T) {
	admitted := strings.Replace(foreignWildcardRaw, "wild.example.com", "_wildcard.example.com", 1)
	tests := []struct {
		name   string
		change func(apacheApplyTest)
		want   string
	}{
		{"reset to settings", func(a apacheApplyTest) { a.intent.Routes[0].Route.Raw = proxymodel.RawConfig{} }, currentWildcardFile},
		{"admitted raw config", func(a apacheApplyTest) { a.set(admitted) }, currentWildcardFile},
		{"domain deleted", apacheApplyTest.deleteRoute, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			live := proxy.StampManagedArtifact(foreignWildcardRaw)
			test := newWildcardRenameTest(t, live)
			tt.change(test)
			result, rollback := test.apply()
			if got := test.files(); got != tt.want || strings.Contains(result.SanitizedResult, helperprotocol.ManagedLeftoverVhostsNote) {
				t.Fatalf("files = %q, want %q; result %q", got, tt.want, result.SanitizedResult)
			}
			rollback()
			content, err := os.ReadFile(filepath.Join(test.action.layout.AvailableDir, previousWildcardFile))
			if got := test.files(); got != previousWildcardFile || err != nil || string(content) != live {
				t.Fatalf("after rollback: files = %q, content %q, %v", got, content, err)
			}
		})
	}
}

// A file without the NurProxy marker is never deleted; it is reported, and a
// deleted domain's basic-auth file stays for it.
func TestWildcardRenameLeavesUnmarkedFile(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		test := newWildcardRenameTest(t, foreignWildcardRaw)
		want := previousWildcardFile
		if deleted {
			test.deleteRoute()
		} else {
			want += " " + currentWildcardFile
		}
		result, _ := test.apply()
		if got := test.files(); got != want || !strings.Contains(result.SanitizedResult, helperprotocol.ManagedLeftoverVhostsNote+previousWildcardFile) {
			t.Fatalf("deleted=%v: files = %q, want %q; result %q", deleted, got, want, result.SanitizedResult)
		}
		if deleted {
			compilation, err := test.compile()
			if err != nil {
				t.Fatal(err)
			}
			if compilation.hasTarget(managedAuthFilePath(test.action.layout.AuthDir(), "*.example.com")) {
				t.Fatal("auth file of a vhost left in place is deleted")
			}
		}
	}
}

// A refused edit leaves the previous file serving and does not call it a
// leftover.
func TestWildcardRenameHoldsBackRefusedEdit(t *testing.T) {
	test := newWildcardRenameTest(t, proxy.StampManagedArtifact(foreignWildcardRaw))
	test.set(foreignWildcardRaw + "Include /etc/shadow\n")
	result, _ := test.apply()
	if _, ok := helperprotocol.ParseManagedWithheldRoutes(result.SanitizedResult); !ok || test.files() != previousWildcardFile ||
		strings.Contains(result.SanitizedResult, helperprotocol.ManagedLeftoverVhostsNote) {
		t.Fatalf("files = %q, result = %q", test.files(), result.SanitizedResult)
	}
}

// The previous wildcard name is also the current name of the literal host
// "_wildcard.example.com"; its file is not the wildcard's to delete.
func TestWildcardRenameSparesHostWithThatName(t *testing.T) {
	test := newApacheManagedApplyTest(t)
	literal := test.intent.Routes[0]
	literal.ArtifactID = "domain-2"
	literal.Route.Host = "_wildcard.example.com"
	test.intent.Routes[0].Route.Host = "*.example.com"
	test.intent.Routes = append(test.intent.Routes, literal)
	test.intent.Resources = append(test.intent.Resources, "domain-2")
	for _, operation := range []string{"apply-operation-1", "apply-operation-2"} {
		test.intent.OperationID = operation
		test.apply()
		if got, want := test.files(), previousWildcardFile+" "+currentWildcardFile; got != want {
			t.Fatalf("files = %q, want %q", got, want)
		}
	}
}
