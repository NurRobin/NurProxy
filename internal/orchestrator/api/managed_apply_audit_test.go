package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

// A stored-convergence apply that found the host already converged is routine
// and leaves no audit entry; an apply that wrote, or failed, does.
func TestManagedApplyAuditsOnlyChangesAndFailures(t *testing.T) {
	cases := []struct {
		name      string
		state     helperprotocol.JournalState
		coverage  helperprotocol.RollbackCoverage
		snapshot  string
		wantAudit []string
	}{
		{name: "converged, nothing written", state: helperprotocol.JournalSucceeded, coverage: helperprotocol.RollbackCoverageNone},
		{name: "succeeded with changes", state: helperprotocol.JournalSucceeded, coverage: helperprotocol.RollbackCoveragePartial,
			snapshot: strings.Repeat("c", 64), wantAudit: []string{"succeeded"}},
		{name: "rolled back", state: helperprotocol.JournalRolledBack, coverage: helperprotocol.RollbackCoveragePartial,
			snapshot: strings.Repeat("c", 64), wantAudit: []string{"rolled_back"}},
		{name: "rollback failed", state: helperprotocol.JournalRollbackFailed, coverage: helperprotocol.RollbackCoveragePartial,
			snapshot: strings.Repeat("c", 64), wantAudit: []string{"rollback_failed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, database, handler, _ := recoveryFixture(t)
			authority, err := recoveryauth.New(make([]byte, ed25519.SeedSize))
			if err != nil {
				t.Fatal(err)
			}
			srv.SetRecoveryAuthority(authority)
			_, signedPlan, helperPrivate := managedApplyAPIFixture(t, database, authority)
			basePath := "/api/v1/agents/agent-1/recovery/applies/apply-operation-1"
			w := doRequestWithAuth(t, handler, http.MethodPost, basePath+"/plan", signedPlan, recoveryAgentToken)
			if w.Code != http.StatusCreated {
				t.Fatalf("managed plan = %d: %s", w.Code, w.Body.String())
			}
			var execution db.ManagedApplyExecution
			if err := json.Unmarshal(w.Body.Bytes(), &execution); err != nil || execution.SignedGrant == nil {
				t.Fatalf("managed plan response: %v", err)
			}
			grant := execution.SignedGrant.Envelope.Payload
			requestDigest, err := helperprotocol.Digest(helperprotocol.NewEnvelope(helperprotocol.MessageExecuteManagedApplyRequest, helperprotocol.ExecuteManagedApplyRequest{
				OperationID: grant.OperationID, HelperPlanID: grant.HelperPlanID, Grant: *execution.SignedGrant,
			}))
			if err != nil {
				t.Fatal(err)
			}
			receipt := helperprotocol.HelperReceipt{
				OperationID: grant.OperationID, CanonicalRequestDigest: requestDigest, HelperInstanceID: grant.HelperInstanceID,
				Action: helperprotocol.ActionApplyManagedProxyState, State: tc.state,
				RollbackCoverage: tc.coverage, SnapshotDigest: tc.snapshot,
				SanitizedResult: "managed apply ended as " + string(tc.state), UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
			}
			signedReceipt, err := helperprotocol.Sign("attestation-1", helperPrivate, helperprotocol.NewEnvelope(helperprotocol.MessageHelperReceipt, receipt))
			if err != nil {
				t.Fatal(err)
			}
			if w := doRequestWithAuth(t, handler, http.MethodPost, basePath+"/receipt", signedReceipt, recoveryAgentToken); w.Code != http.StatusNoContent {
				t.Fatalf("managed receipt = %d: %s", w.Code, w.Body.String())
			}

			entries, _, err := database.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"managed_apply"}, Limit: 50})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range entries {
				got = append(got, e.Action)
			}
			if strings.Join(got, ",") != strings.Join(tc.wantAudit, ",") {
				t.Errorf("managed_apply audit = %v, want %v", got, tc.wantAudit)
			}
		})
	}
}

// Routine managed apply rows were never delivered: no webhook default listens
// for them, so not writing them changes no notification.
func TestRoutineManagedApplyActionsAreNotNotified(t *testing.T) {
	for _, routine := range []string{"grant_issued", "succeeded"} {
		for _, ev := range notifier.DefaultEvents {
			if ev == routine {
				t.Errorf("notifier.DefaultEvents contains %q", routine)
			}
		}
	}
}
