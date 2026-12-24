//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// planOrWithheld plans intent and returns the plan's error, or for a raw route
// the helper held back its refusal, after checking that nothing is compiled
// for that route.
func planOrWithheld(t *testing.T, action *managedApplyAction, intent helperprotocol.ApplyIntent) error {
	t.Helper()
	if _, err := action.Plan(context.Background(), intent); err != nil {
		return err
	}
	compilation, err := action.compile(intent)
	if err != nil {
		t.Fatal(err)
	}
	if len(compilation.Withheld) == 0 {
		return nil
	}
	for _, file := range compilation.Files {
		if file.ResourceID == compilation.Withheld[0].ArtifactID {
			t.Fatalf("withheld route still compiled %s", file.Path)
		}
	}
	return refuseLocally("%s", compilation.Withheld[0].Reason)
}

// TestManagedApplyHoldsBackOnlyTheRefusedRawRoute restores a version that was
// generated with a custom error page, as an older orchestrator pushes it. The
// helper cannot write it, but the agent's other domain must still be applied,
// the refused domain keeps its live file, and the receipt says which route was
// held back and why.
func TestManagedApplyHoldsBackOnlyTheRefusedRawRoute(t *testing.T) {
	for _, kind := range []string{"nginx", "apache"} {
		t.Run(kind, func(t *testing.T) {
			action, intent, host := newManagedApplyTest(t)
			host.facts.Kind = kind
			action.agentUID = uint32(os.Getuid()) + 1
			action.target.Kind = kind
			other := intent.Routes[0]
			other.ArtifactID = "domain-2"
			other.Route.Host = "other.example.com"
			intent.Routes = append(intent.Routes, other)
			intent.Resources = append(intent.Resources, "domain-2")
			for i := range intent.Routes {
				intent.Routes[i].Backend = kind
			}
			page := filepath.Join(action.layout.ErrorPageDir(), proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>x</p>")))
			route := intent.Routes[0].Route
			route.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>x</p>")}
			old, err := action.renderRoute(route, "", "", "", page, "")
			if err != nil {
				t.Fatal(err)
			}
			intent.Routes[0].Route.Raw = proxymodel.RawConfig{Backend: kind, Content: old}

			live := filepath.Join(action.layout.AvailableDir, managedFileName(kind, "app.example.com"))
			const liveContent = "# the config in effect\n"
			if err := os.WriteFile(live, []byte(liveContent), 0o644); err != nil {
				t.Fatal(err)
			}
			material, err := action.Plan(context.Background(), intent)
			if err != nil {
				t.Fatalf("one refused raw route stopped the whole apply: %v", err)
			}
			plan := helperprotocol.ManagedApplyPlan{OperationID: intent.OperationID, CustomPolicyVersion: material.CustomPolicyVersion,
				ExecutionPlanHash: material.ExecutionPlanHash, ResourceFingerprint: material.ResourceFingerprint, RollbackCoverage: material.RollbackCoverage}
			prepared, err := action.Prepare(context.Background(), intent.OperationID, plan, intent)
			if err != nil {
				t.Fatal(err)
			}
			result, err := action.Execute(context.Background(), intent.OperationID, plan, intent, prepared)
			if err != nil || !result.Validated {
				t.Fatalf("Execute() = %+v, %v", result, err)
			}
			if _, err := os.Stat(filepath.Join(action.layout.AvailableDir, managedFileName(kind, "other.example.com"))); err != nil {
				t.Fatalf("the other domain was not applied: %v", err)
			}
			if got, err := os.ReadFile(live); err != nil || string(got) != liveContent {
				t.Fatalf("live file of the held-back route = %q, %v", got, err)
			}
			if len(result.ManagedArtifacts) != 1 || result.ManagedArtifacts[0].ArtifactID != "domain-2" {
				t.Fatalf("attested artifacts = %+v, want only domain-2", result.ManagedArtifacts)
			}
			withheld, ok := helperprotocol.ParseManagedWithheldRoutes(result.SanitizedResult)
			if !ok || len(withheld) != 1 || !strings.Contains(withheld["domain-1"].Reason, "app.example.com") || withheld["domain-1"].NoFile {
				t.Fatalf("withheld routes = %v, %v from %q", withheld, ok, result.SanitizedResult)
			}
			if strings.Contains(result.SanitizedResult, helperprotocol.ManagedLeftoverVhostsNote) {
				t.Fatalf("held-back route reported as a leftover: %q", result.SanitizedResult)
			}
		})
	}
}

// TestManagedApplyReportsHeldBackRenameWithoutFile renames a domain whose raw
// config still names the old host. The deletion of the old name goes through,
// so the receipt must not suggest that a previous config still serves the
// domain.
func TestManagedApplyReportsHeldBackRenameWithoutFile(t *testing.T) {
	test := newApacheManagedApplyTest(t)
	test.set(boundedApacheRaw)
	test.apply()
	if got, want := test.files(), managedFileName("apache", "app.example.com"); got != want {
		t.Fatalf("files before the rename = %q, want %q", got, want)
	}

	test.intent.OperationID = "apply-operation-2"
	test.intent.Routes[0].Route.Host = "new.example.com"
	test.intent.DeletionSet = []helperprotocol.ManagedDeletion{{ResourceID: "tombstone-1", Backend: "apache", Host: "app.example.com"}}
	result, _ := test.apply()
	withheld, _ := helperprotocol.ParseManagedWithheldRoutes(result.SanitizedResult)
	if route := withheld["domain-1"]; !route.NoFile || !strings.Contains(route.Reason, "new.example.com") || test.files() != "" {
		t.Fatalf("files = %q, withheld = %+v from %q", test.files(), withheld, result.SanitizedResult)
	}
}

// A structured route the renderer refuses is not a raw config: it still stops
// the apply, as the orchestrator holds such routes back itself.
func TestManagedApplyDoesNotHoldBackStructuredRoutes(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	intent.Routes[0].Route.MaxBodySize = "10 bananas"
	if _, err := action.Plan(context.Background(), intent); err == nil {
		t.Fatal("invalid structured route was planned")
	}
}

// TestRestoredVersionPassesRawPolicy: a version generated with an error page
// or in maintenance is admitted as raw config once its pages are stripped.
func TestRestoredVersionPassesRawPolicy(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	digest := proxymodel.ErrorPageDigest("<p>x</p>")
	page := filepath.Join(action.layout.ErrorPageDir(), proxymodel.ErrorPageFileName(digest))
	route := intent.Routes[0].Route
	route.ErrorPage = &proxymodel.ErrorPageRef{Digest: digest}
	route.Maintenance = &proxymodel.Maintenance{PageDigest: digest}
	old, err := action.renderRoute(route, "", "", "", page, page)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, content string
		refused       bool
	}{{"as stored", old, true}, {"stripped", nginxgen.StripPages(old), false}} {
		t.Run(tt.name, func(t *testing.T) {
			intent.Routes[0].Route.Raw = proxymodel.RawConfig{Backend: "nginx", Content: tt.content}
			if err := planOrWithheld(t, action, intent); (err != nil) != tt.refused {
				t.Fatalf("refusal = %v, want refused=%v\n%s", err, tt.refused, tt.content)
			}
		})
	}
}
