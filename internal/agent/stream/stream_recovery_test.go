package stream

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/recovery"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// orchestratorDiagnostics persists every diagnostic snapshot the agent
// reports the way the orchestrator's recovery report handler does: upsert the
// reported diagnoses, resolve the agent's open ones the snapshot omits.
type orchestratorDiagnostics struct {
	t       *testing.T
	db      *db.DB
	agentID string
}

func newOrchestratorDiagnostics(t *testing.T) *orchestratorDiagnostics {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	agent := &models.Agent{ID: "agent-1", Name: "agent-1", FQDN: "agent-1.example.test", Status: models.AgentStatusAdopted}
	if err := database.CreateAgent(agent); err != nil {
		t.Fatal(err)
	}
	return &orchestratorDiagnostics{t: t, db: database, agentID: agent.ID}
}

func (o *orchestratorDiagnostics) Enqueue(report proxymodel.RecoveryReport) bool {
	if report.Diagnostics == nil {
		return true
	}
	if err := (proxymodel.RecoveryReportEnvelope{Report: report}).Validate(); err != nil {
		o.t.Errorf("agent reported an invalid snapshot: %v", err)
		return false
	}
	ids := make([]string, 0, len(report.Diagnostics))
	for _, diagnostic := range report.Diagnostics {
		if err := o.db.UpsertDiagnostic(o.agentID, diagnostic); err != nil {
			o.t.Errorf("persist diagnostic: %v", err)
			return false
		}
		ids = append(ids, diagnostic.ID)
	}
	if err := o.db.ResolveMissingDiagnostics(o.agentID, ids, time.Now().UTC().Add(time.Millisecond)); err != nil {
		o.t.Errorf("resolve diagnostics: %v", err)
		return false
	}
	return true
}

// only returns the one diagnosis the orchestrator holds for the agent.
func (o *orchestratorDiagnostics) only() recoverymodel.Diagnostic {
	o.t.Helper()
	all, err := o.db.ListDiagnostics(o.agentID, true)
	if err != nil {
		o.t.Fatal(err)
	}
	if len(all) != 1 {
		o.t.Fatalf("orchestrator holds %d diagnoses, want 1: %#v", len(all), all)
	}
	return all[0]
}

func (o *orchestratorDiagnostics) assertOpen() recoverymodel.Diagnostic {
	o.t.Helper()
	d := o.only()
	if d.ResolvedAt != nil {
		o.t.Fatalf("diagnosis %s is resolved (%s), want open", d.ID, d.ResolutionReason)
	}
	return d
}

func (o *orchestratorDiagnostics) assertResolved(id string) {
	o.t.Helper()
	d := o.only()
	if d.ID != id {
		o.t.Fatalf("diagnosis %s, want %s", d.ID, id)
	}
	if d.ResolvedAt == nil || d.ResolutionReason != recoverymodel.ResolutionReasonConditionNoLongerObserved {
		o.t.Fatalf("diagnosis %s: resolved_at=%v reason=%q, want resolved as %q",
			d.ID, d.ResolvedAt, d.ResolutionReason, recoverymodel.ResolutionReasonConditionNoLongerObserved)
	}
}

// sequencedApplier answers each managed apply with the next outcome; nil is
// a succeeded helper journal.
type sequencedApplier struct{ outcomes []error }

func (a *sequencedApplier) Apply(context.Context, helperprotocol.ManagedIntentSetEnvelope) (helperprotocol.Signed[helperprotocol.HelperReceipt], error) {
	err := a.outcomes[0]
	a.outcomes = a.outcomes[1:]
	if err != nil {
		return helperprotocol.Signed[helperprotocol.HelperReceipt]{}, err
	}
	receipt := helperprotocol.HelperReceipt{OperationID: "apply-1", State: helperprotocol.JournalSucceeded, SanitizedResult: "applied"}
	return helperprotocol.Signed[helperprotocol.HelperReceipt]{Envelope: helperprotocol.NewEnvelope(helperprotocol.MessageHelperReceipt, receipt)}, nil
}

// managedAgent is one agent process on the managed (root helper) path.
func managedAgent(sink *orchestratorDiagnostics, outcomes ...error) *Client {
	backend := &recoveryStreamBackend{info: proxy.Info{Kind: proxy.KindNginx}}
	coordinator := recovery.NewCoordinator(sink.agentID, backend, nil, nil, sink, nil, nil)
	coordinator.SetContext(recovery.Context{AgentID: sink.agentID, ProxyInfo: backend.info})
	return New("http://orchestrator.invalid", sink.agentID, "token", backend, health.New()).
		WithRecovery(coordinator).WithManagedApply(&sequencedApplier{outcomes: outcomes})
}

var errStagingAccess = fmt.Errorf("stage desired state: %w", recoverycontrol.ErrManagedStagingAccess)

func TestManagedApplySuccessResolvesEarlierApplyFailure(t *testing.T) {
	sink := newOrchestratorDiagnostics(t)
	client := managedAgent(sink, errStagingAccess, nil)
	client.applyManagedIntents(context.Background(), helperprotocol.ManagedIntentSetEnvelope{})
	failed := sink.assertOpen()
	client.applyManagedIntents(context.Background(), helperprotocol.ManagedIntentSetEnvelope{})
	sink.assertResolved(failed.ID)
	if active := client.recovery.ActiveDiagnostics(); len(active) != 0 {
		t.Fatalf("agent still holds %v", active)
	}
}

func TestManagedApplyAfterRestartResolvesPreviousProcessDiagnosis(t *testing.T) {
	sink := newOrchestratorDiagnostics(t)
	managedAgent(sink, errStagingAccess).applyManagedIntents(context.Background(), helperprotocol.ManagedIntentSetEnvelope{})
	failed := sink.assertOpen()
	// The restarted process starts with no diagnoses in memory.
	managedAgent(sink, nil).applyManagedIntents(context.Background(), helperprotocol.ManagedIntentSetEnvelope{})
	sink.assertResolved(failed.ID)
}

// uninspectableBackend fails its first EnsureServer calls, fails to render
// renderFails, and can never be inspected, as when the agent may not read the
// proxy's directories.
type uninspectableBackend struct {
	recoveryStreamBackend
	ensureErrs  []error
	renderFails string
}

func (b *uninspectableBackend) Render(_ context.Context, route proxymodel.Route) (proxy.Artifact, error) {
	if route.Host == b.renderFails {
		return proxy.Artifact{}, errReadOnly
	}
	return proxy.Artifact{}, nil
}

func (b *uninspectableBackend) InspectRecovery(context.Context, proxy.RecoveryDesired) ([]proxy.RecoveryCandidate, error) {
	return nil, errors.New("open /etc/nginx/sites-available: permission denied")
}

func (b *uninspectableBackend) EnsureServer(context.Context) error {
	if len(b.ensureErrs) == 0 {
		return nil
	}
	err := b.ensureErrs[0]
	b.ensureErrs = b.ensureErrs[1:]
	return err
}

func directAgent(sink *orchestratorDiagnostics, backend *uninspectableBackend) *Client {
	backend.info = proxy.Info{Kind: proxy.KindNginx}
	coordinator := recovery.NewCoordinator(sink.agentID, backend, nil, nil, sink, nil, nil)
	coordinator.SetContext(recovery.Context{AgentID: sink.agentID, ProxyInfo: backend.info})
	return New("http://orchestrator.invalid", sink.agentID, "token", backend, health.New()).WithRecovery(coordinator)
}

var errReadOnly = errors.New("open /etc/nginx/sites-available/nurproxy-app.example.test.conf.nurproxy-tmp: read-only file system")

func TestApplySuccessResolvesEarlierFailureWhenInspectionFails(t *testing.T) {
	sink := newOrchestratorDiagnostics(t)
	client := directAgent(sink, &uninspectableBackend{ensureErrs: []error{errReadOnly}})
	client.applyIntents(context.Background(), proxymodel.IntentSet{})
	failed := sink.assertOpen()
	client.applyIntents(context.Background(), proxymodel.IntentSet{})
	sink.assertResolved(failed.ID)
}

func TestApplyAfterRestartResolvesPreviousProcessDiagnosisWhenInspectionFails(t *testing.T) {
	sink := newOrchestratorDiagnostics(t)
	directAgent(sink, &uninspectableBackend{ensureErrs: []error{errReadOnly}}).applyIntents(context.Background(), proxymodel.IntentSet{})
	failed := sink.assertOpen()
	directAgent(sink, &uninspectableBackend{}).applyIntents(context.Background(), proxymodel.IntentSet{})
	sink.assertResolved(failed.ID)
}

func TestApplyWithRenderFailureKeepsDiagnosisWhenInspectionFails(t *testing.T) {
	sink := newOrchestratorDiagnostics(t)
	client := directAgent(sink, &uninspectableBackend{renderFails: "broken.example.test"})
	set := proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{
		{ArtifactID: "a-1", Backend: "nginx", Route: proxymodel.Route{Host: "broken.example.test"}},
		{ArtifactID: "a-2", Backend: "nginx", Route: proxymodel.Route{Host: "app.example.test"}},
	}}
	client.applyIntents(context.Background(), set)
	failed := sink.assertOpen()
	client.applyIntents(context.Background(), set)
	if d := sink.assertOpen(); d.ID != failed.ID {
		t.Fatalf("diagnosis %s, want %s still open", d.ID, failed.ID)
	}
	if active := client.recovery.ActiveDiagnostics(); len(active) != 1 {
		t.Fatalf("agent holds %v, want the render diagnosis", active)
	}
}
