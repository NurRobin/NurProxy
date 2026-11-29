package db

import (
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestRollbackConfigArtifact_pinsAsManual covers the rollback that used to be
// undone by the next apply: the restored content must be pinned (manual) so the
// reconciler pushes it verbatim, and a later agent ACK of the same bytes must
// neither write a version nor hand the artifact back to the domain.
func TestRollbackConfigArtifact_pinsAsManual(t *testing.T) {
	d := testDB(t)
	createTestAgentRow(t, d, "agent-1")
	createTestArtifact(t, d, "dom-1", "agent-1") // v1 {"handle":[]}, generated
	if _, err := d.AppendConfigArtifactVersion("dom-1", `{"handle":["redirect"]}`, models.ArtifactSourceGenerated, "agent:agent-1", "apply"); err != nil {
		t.Fatal(err)
	}

	ver, err := d.RollbackConfigArtifact("dom-1", 1, "admin", "rollback to version 1")
	if err != nil {
		t.Fatalf("RollbackConfigArtifact: %v", err)
	}
	if ver.Version != 3 || ver.Source != models.ArtifactSourceManual {
		t.Fatalf("rollback version = %+v, want v3 manual", ver)
	}
	got, _ := d.GetConfigArtifact("dom-1")
	if got.Source != models.ArtifactSourceManual || got.ApplyState != models.ArtifactStateApplying {
		t.Fatalf("after rollback: source=%s state=%s, want manual/applying", got.Source, got.ApplyState)
	}

	// The agent applies the pinned bytes and ACKs them with the artifact's own source.
	if _, err := d.AppendConfigArtifactVersion("dom-1", `{"handle":[]}`, got.Source, "agent:agent-1", "apply"); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetConfigArtifact("dom-1")
	if got.LiveVersion != 3 || got.Source != models.ArtifactSourceManual || got.ApplyState != models.ArtifactStateLive {
		t.Fatalf("after ACK: v%d source=%s state=%s, want v3 manual live", got.LiveVersion, got.Source, got.ApplyState)
	}
}

func TestStageConfigArtifactVersion(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		source      models.ArtifactSource
		wantChanged bool
		wantVersion int
		wantSource  models.ArtifactSource
		wantState   models.ArtifactApplyState
	}{
		{"new content goes applying", `{"handle":["x"]}`, models.ArtifactSourceManual, true, 2, models.ArtifactSourceManual, models.ArtifactStateApplying},
		{"equal content and source is a no-op", `{ "handle": [] }`, models.ArtifactSourceGenerated, false, 1, models.ArtifactSourceGenerated, models.ArtifactStateLive},
		{"equal content with a new source only flips the source", `{"handle":[]}`, models.ArtifactSourceManual, true, 1, models.ArtifactSourceManual, models.ArtifactStateLive},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			createTestAgentRow(t, d, "agent-1")
			createTestArtifact(t, d, "dom-1", "agent-1")
			ver, changed, err := d.StageConfigArtifactVersion("dom-1", tc.content, tc.source, "admin", "edit")
			if err != nil {
				t.Fatal(err)
			}
			if changed != tc.wantChanged || ver.Version != tc.wantVersion {
				t.Errorf("changed=%t version=%d, want %t %d", changed, ver.Version, tc.wantChanged, tc.wantVersion)
			}
			got, _ := d.GetConfigArtifact("dom-1")
			if got.Source != tc.wantSource || got.ApplyState != tc.wantState {
				t.Errorf("source=%s state=%s, want %s %s", got.Source, got.ApplyState, tc.wantSource, tc.wantState)
			}
		})
	}
}

// TestReconcileArtifactChecksum_applyingIsNotDrift: until the agent applies an
// operator change it still reports the previous checksum, which must not be
// flagged as drift.
func TestReconcileArtifactChecksum_applyingIsNotDrift(t *testing.T) {
	d := testDB(t)
	createTestAgentRow(t, d, "agent-1")
	art := createTestArtifact(t, d, "dom-1", "agent-1")
	oldSum := ChecksumContent(art.Content)
	if _, _, err := d.StageConfigArtifactVersion("dom-1", `{"handle":["x"]}`, models.ArtifactSourceManual, "admin", "edit"); err != nil {
		t.Fatal(err)
	}
	drifted, changed, err := d.ReconcileArtifactChecksum("dom-1", "agent-1", oldSum, "")
	if err != nil {
		t.Fatal(err)
	}
	if drifted || changed {
		t.Errorf("drifted=%t changed=%t while applying, want false/false", drifted, changed)
	}
	got, _ := d.GetConfigArtifact("dom-1")
	if got.ApplyState != models.ArtifactStateApplying {
		t.Errorf("state = %s, want applying", got.ApplyState)
	}
}
