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

	ver, err := d.RollbackConfigArtifact("dom-1", 1, nil, "admin", "rollback to version 1")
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

// TestStageConfigArtifactVersion_equalContentResolvesOutOfSync: reset to
// model, rollback and raw edit stage content that can equal the stored one
// while the host holds something else (drift) or failed to apply it. Staging
// must then clear the drift or error and go applying, so the caller pushes.
func TestStageConfigArtifactVersion_equalContentResolvesOutOfSync(t *testing.T) {
	const stored = `{"handle":[]}`
	drift := func(t *testing.T, d *DB) {
		t.Helper()
		foreign := `{"handle":["changed on the host"]}`
		if _, _, err := d.ReconcileArtifactChecksum("dom-1", "agent-1", ChecksumContent(foreign), foreign); err != nil {
			t.Fatal(err)
		}
	}
	failed := func(t *testing.T, d *DB) {
		t.Helper()
		if err := d.SetConfigArtifactApplyState("dom-1", models.ArtifactStateApplyFailed, "reload failed"); err != nil {
			t.Fatal(err)
		}
	}
	stage := func(source models.ArtifactSource) func(*DB) error {
		return func(d *DB) error {
			_, changed, err := d.StageConfigArtifactVersion("dom-1", `{ "handle": [] }`, source, "admin", "edit")
			if err == nil && !changed {
				t.Errorf("changed = false, want true so the caller pushes")
			}
			return err
		}
	}
	rollback := func(d *DB) error {
		_, err := d.RollbackConfigArtifact("dom-1", 1, nil, "admin", "rollback to version 1")
		return err
	}
	tests := []struct {
		name       string
		breakIt    func(*testing.T, *DB)
		wantBroken models.ArtifactApplyState
		act        func(*DB) error
		wantSource models.ArtifactSource
	}{
		{"reset to model on a drifted artifact", drift, models.ArtifactStateDrifted, stage(models.ArtifactSourceGenerated), models.ArtifactSourceGenerated},
		{"raw edit with the stored bytes on a drifted artifact", drift, models.ArtifactStateDrifted, stage(models.ArtifactSourceManual), models.ArtifactSourceManual},
		{"rollback to the live version on a drifted artifact", drift, models.ArtifactStateDrifted, rollback, models.ArtifactSourceManual},
		{"reset to model after a failed apply", failed, models.ArtifactStateApplyFailed, stage(models.ArtifactSourceGenerated), models.ArtifactSourceGenerated},
		{"rollback to the live version after a failed apply", failed, models.ArtifactStateApplyFailed, rollback, models.ArtifactSourceManual},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			createTestAgentRow(t, d, "agent-1")
			createTestArtifact(t, d, "dom-1", "agent-1") // v1, generated, live
			tc.breakIt(t, d)
			if got, _ := d.GetConfigArtifact("dom-1"); got.ApplyState != tc.wantBroken {
				t.Fatalf("precondition: state = %s, want %s", got.ApplyState, tc.wantBroken)
			}
			if err := tc.act(d); err != nil {
				t.Fatal(err)
			}
			got, _ := d.GetConfigArtifact("dom-1")
			if got.Drifted || got.DriftContent != "" || got.LastError != "" || got.ApplyState != models.ArtifactStateApplying {
				t.Errorf("drifted=%t drift_content=%q last_error=%q state=%s, want cleared and applying",
					got.Drifted, got.DriftContent, got.LastError, got.ApplyState)
			}
			if got.Source != tc.wantSource || got.LiveVersion != 1 || got.Content != stored {
				t.Errorf("source=%s v%d content=%s, want %s v1 and the stored content", got.Source, got.LiveVersion, got.Content, tc.wantSource)
			}
		})
	}
}
