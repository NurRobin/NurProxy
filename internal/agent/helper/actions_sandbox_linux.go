//go:build linux

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverypolicy"
)

// agentSandboxDropInName is the NurProxy drop-in inside an agent unit's
// drop-in directory.
const agentSandboxDropInName = "50-nurproxy-recovery-paths.conf"

// sandboxRollbackTimeout bounds a rollback on its own: the request that
// installed the drop-in may have run out of time by then.
const sandboxRollbackTimeout = 30 * time.Second

// agentSandboxTarget is the agent unit of one instance and the paths its
// sandbox must expose. It comes only from instance.For, never from a request.
type agentSandboxTarget struct {
	unit     string
	dropIn   string
	stateDir string
	stageDir string
	content  []byte
	digest   string
}

func agentSandboxTargetFor(name string) (agentSandboxTarget, error) {
	if err := instance.Validate(name); err != nil {
		return agentSandboxTarget{}, fmt.Errorf("invalid helper instance: %w", err)
	}
	paths := instance.For(name)
	content := []byte(proxy.StampManagedArtifact("[Service]\nReadWritePaths=" + paths.DataDir + " " + paths.HelperStagingDir + "\n"))
	digest := sha256.Sum256(content)
	return agentSandboxTarget{
		unit:     paths.AgentUnit,
		dropIn:   filepath.Join("/etc/systemd/system", paths.AgentUnit+".d", agentSandboxDropInName),
		stateDir: paths.DataDir,
		stageDir: paths.HelperStagingDir,
		content:  content,
		digest:   hex.EncodeToString(digest[:]),
	}, nil
}

type agentSandboxFacts struct {
	Unit            string `json:"unit"`
	LoadState       string `json:"load_state"`
	Active          bool   `json:"active"`
	StateWritable   bool   `json:"state_writable"`
	StagingWritable bool   `json:"staging_writable"`
	DropInExists    bool   `json:"drop_in_exists"`
	DropInDigest    string `json:"drop_in_digest"`
	DropInMode      uint32 `json:"drop_in_mode"`
	DropInUID       uint32 `json:"drop_in_uid"`
	DropInGID       uint32 `json:"drop_in_gid"`
	DropInContent   []byte `json:"drop_in_content"`
}

type agentSandboxHost interface {
	Inspect(context.Context) (agentSandboxFacts, error)
	Install(context.Context) error
	Restore(context.Context, agentSandboxFacts) error
}

type agentSandboxAction struct {
	backend string
	target  agentSandboxTarget
	journal *Journal
	host    agentSandboxHost
}

func newAgentSandboxAction(backend string, target agentSandboxTarget, journal *Journal, host agentSandboxHost) (*agentSandboxAction, error) {
	if (backend != "nginx" && backend != "apache" && backend != "caddy") || target.unit == "" || target.digest == "" || journal == nil || host == nil {
		return nil, fmt.Errorf("agent sandbox action is not safely configured")
	}
	return &agentSandboxAction{backend: backend, target: target, journal: journal, host: host}, nil
}

func (a *agentSandboxAction) Plan(ctx context.Context, request helperprotocol.PlanActionRequest) (PlanMaterial, error) {
	if request.Action != helperprotocol.ActionRepairAgentSandboxPaths || request.LogicalTarget != helperprotocol.LogicalTargetAgentUnit {
		return PlanMaterial{}, fmt.Errorf("sandbox request does not match compiled action")
	}
	facts, err := a.inspectRepairable(ctx)
	if err != nil {
		return PlanMaterial{}, err
	}
	executionHash, err := sandboxFactsDigest(facts)
	if err != nil {
		return PlanMaterial{}, err
	}
	return PlanMaterial{
		Steps: []helperprotocol.PlanStep{
			{Kind: "snapshot", Summary: "Snapshot the exact NurProxy agent systemd drop-in and unit state"},
			{Kind: "write", Summary: "Install the exact state and helper-staging write paths"},
			{Kind: "restart", Summary: "Reload systemd and restart " + a.target.unit},
			{Kind: "post_validate", Summary: "Verify the effective unit exposes only the required managed paths"},
		},
		ExecutionPlanHash: executionHash,
		ResourceFingerprint: recoverypolicy.HardDiagnosticFingerprint(
			recoverymodel.CodeSystemdSandboxDenied, a.backend, "systemd_sandbox", nil),
		RollbackCoverage: helperprotocol.RollbackCoverageFull,
	}, nil
}

func (a *agentSandboxAction) Rediscover(ctx context.Context, _ helperprotocol.HelperPlan) (string, string, error) {
	facts, err := a.inspectRepairable(ctx)
	if err != nil {
		return "", "", err
	}
	digest, err := sandboxFactsDigest(facts)
	return digest, recoverypolicy.HardDiagnosticFingerprint(recoverymodel.CodeSystemdSandboxDenied, a.backend, "systemd_sandbox", nil), err
}

func (a *agentSandboxAction) Prepare(ctx context.Context, operationID string, plan helperprotocol.HelperPlan) (PreparedAction, error) {
	facts, err := a.inspectRepairable(ctx)
	if err != nil {
		return PreparedAction{}, err
	}
	digest, err := sandboxFactsDigest(facts)
	if err != nil || (plan.ExecutionPlanHash != "" && digest != plan.ExecutionPlanHash) {
		return PreparedAction{}, fmt.Errorf("agent sandbox facts changed before snapshot")
	}
	snapshotDigest, err := a.journal.StoreSnapshot(operationID, facts)
	if err != nil {
		return PreparedAction{}, err
	}
	return PreparedAction{SnapshotDigest: snapshotDigest, RollbackCoverage: helperprotocol.RollbackCoverageFull}, nil
}

func (a *agentSandboxAction) Execute(ctx context.Context, operationID string, plan helperprotocol.HelperPlan, prepared PreparedAction) (ActionResult, error) {
	snapshot, err := a.loadSnapshot(operationID, prepared)
	if err != nil {
		return ActionResult{}, err
	}
	current, err := a.inspectRepairable(ctx)
	currentDigest, digestErr := sandboxFactsDigest(current)
	snapshotDigest, snapshotDigestErr := sandboxFactsDigest(snapshot)
	if err != nil || digestErr != nil || snapshotDigestErr != nil || currentDigest != snapshotDigest ||
		(plan.ExecutionPlanHash != "" && currentDigest != plan.ExecutionPlanHash) {
		return ActionResult{}, fmt.Errorf("agent sandbox facts changed after snapshot")
	}
	if err := a.host.Install(ctx); err != nil {
		return ActionResult{Mutated: true}, err
	}
	post, err := a.host.Inspect(ctx)
	if err != nil || !post.Active || post.LoadState != "loaded" || !post.StateWritable || !post.StagingWritable || !post.DropInExists || post.DropInDigest != a.target.digest {
		return ActionResult{Mutated: true}, fmt.Errorf("agent sandbox postcondition could not be proven")
	}
	return ActionResult{Mutated: true, Validated: true, SanitizedResult: "NurProxy agent sandbox paths installed and unit restarted"}, nil
}

func (a *agentSandboxAction) Rollback(ctx context.Context, operationID string, _ helperprotocol.HelperPlan, prepared PreparedAction) error {
	snapshot, err := a.loadSnapshot(operationID, prepared)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sandboxRollbackTimeout)
	defer cancel()
	// Install can fail before it changes anything; then there is nothing to
	// undo and no reason to restart the agent.
	if a.matchesSnapshot(ctx, snapshot) == nil {
		return nil
	}
	if err := a.host.Restore(ctx, snapshot); err != nil {
		return err
	}
	return a.matchesSnapshot(ctx, snapshot)
}

// matchesSnapshot proves that the unit and its drop-in are in the state the
// snapshot recorded. The plan's full rollback coverage rests on this check.
func (a *agentSandboxAction) matchesSnapshot(ctx context.Context, snapshot agentSandboxFacts) error {
	current, err := a.host.Inspect(ctx)
	if err != nil {
		return err
	}
	currentDigest, currentErr := sandboxFactsDigest(current)
	snapshotDigest, snapshotErr := sandboxFactsDigest(snapshot)
	if currentErr != nil || snapshotErr != nil || currentDigest != snapshotDigest {
		return fmt.Errorf("agent sandbox pre-state was not restored")
	}
	return nil
}

func (a *agentSandboxAction) inspectRepairable(ctx context.Context) (agentSandboxFacts, error) {
	facts, err := a.host.Inspect(ctx)
	if err != nil {
		return agentSandboxFacts{}, err
	}
	if facts.Unit != a.target.unit || facts.LoadState != "loaded" || !facts.Active {
		return agentSandboxFacts{}, fmt.Errorf("installed agent unit is not uniquely active")
	}
	if facts.DropInExists && facts.DropInDigest != a.target.digest {
		return agentSandboxFacts{}, fmt.Errorf("sandbox drop-in is not exact NurProxy provenance")
	}
	if facts.DropInExists && (!facts.StateWritable || !facts.StagingWritable) {
		return agentSandboxFacts{}, fmt.Errorf("effective unit conflicts with the NurProxy sandbox drop-in")
	}
	if facts.StateWritable && facts.StagingWritable {
		return agentSandboxFacts{}, fmt.Errorf("agent sandbox already exposes required paths")
	}
	return facts, nil
}

func (a *agentSandboxAction) loadSnapshot(operationID string, prepared PreparedAction) (agentSandboxFacts, error) {
	payload, err := a.journal.LoadSnapshot(operationID, prepared.SnapshotDigest)
	if err != nil {
		return agentSandboxFacts{}, err
	}
	snapshot, err := helperprotocol.Decode[agentSandboxFacts](payload)
	if err != nil || snapshot.Unit != a.target.unit {
		return agentSandboxFacts{}, fmt.Errorf("agent sandbox snapshot is invalid")
	}
	return snapshot, nil
}

func sandboxFactsDigest(facts agentSandboxFacts) (string, error) {
	copy := facts
	copy.DropInContent = nil
	return helperprotocol.Digest(copy)
}

type systemAgentSandboxHost struct {
	systemctl string
	target    agentSandboxTarget
	// ownerUID owns the drop-in and its directories; 0 (root) outside tests.
	ownerUID uint32
}

func (h systemAgentSandboxHost) Inspect(ctx context.Context) (agentSandboxFacts, error) {
	facts := agentSandboxFacts{Unit: h.target.unit, DropInContent: []byte{}}
	output, err := runBounded(ctx, h.systemctl, "show", h.target.unit, "--property=LoadState", "--property=ActiveState", "--property=ReadWritePaths")
	if err != nil {
		return facts, err
	}
	properties := parseSystemdProperties(output)
	facts.LoadState, facts.Active = properties["LoadState"], properties["ActiveState"] == "active"
	for _, token := range readWritePaths(output) {
		path := strings.TrimLeft(token, "-+")
		facts.StateWritable = facts.StateWritable || path == h.target.stateDir
		facts.StagingWritable = facts.StagingWritable || path == h.target.stageDir
	}
	info, err := os.Lstat(h.target.dropIn)
	if errors.Is(err, os.ErrNotExist) {
		return facts, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 0 || info.Size() > MaxRootConfigBytes {
		return facts, fmt.Errorf("sandbox drop-in identity is invalid")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != h.ownerUID || info.Mode().Perm()&0o022 != 0 {
		return facts, fmt.Errorf("sandbox drop-in ownership is invalid")
	}
	content, err := readNoFollowFile(h.target.dropIn, info.Size())
	if err != nil {
		return facts, err
	}
	digest := sha256.Sum256(content)
	facts.DropInExists, facts.DropInContent = true, content
	facts.DropInDigest, facts.DropInMode = hex.EncodeToString(digest[:]), uint32(info.Mode().Perm())
	facts.DropInUID, facts.DropInGID = stat.Uid, stat.Gid
	return facts, nil
}

// readWritePaths returns the entries of the ReadWritePaths line that
// `systemctl show` prints, with their "-" and "+" prefixes.
func readWritePaths(output string) []string {
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ReadWritePaths="); ok {
			paths = append(paths, strings.Fields(value)...)
		}
	}
	return paths
}

func (h systemAgentSandboxHost) Install(ctx context.Context) error {
	if err := writeSandboxDropIn(h.target.dropIn, h.target.content, 0o644, h.ownerUID); err != nil {
		return err
	}
	if _, err := runBounded(ctx, h.systemctl, "daemon-reload"); err != nil {
		return err
	}
	_, err := runBounded(ctx, h.systemctl, "restart", h.target.unit)
	return err
}

func (h systemAgentSandboxHost) Restore(ctx context.Context, snapshot agentSandboxFacts) error {
	current, err := h.Inspect(ctx)
	if err != nil || !current.DropInExists || current.DropInDigest != h.target.digest {
		return fmt.Errorf("sandbox rollback target is not exact NurProxy provenance")
	}
	if snapshot.DropInExists {
		if err := writeSandboxDropIn(h.target.dropIn, snapshot.DropInContent, os.FileMode(snapshot.DropInMode), h.ownerUID); err != nil {
			return err
		}
		if err := os.Chown(h.target.dropIn, int(snapshot.DropInUID), int(snapshot.DropInGID)); err != nil {
			return err
		}
	} else if err := os.Remove(h.target.dropIn); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(h.target.dropIn)); err != nil {
		return err
	}
	if _, err := runBounded(ctx, h.systemctl, "daemon-reload"); err != nil {
		return err
	}
	_, err = runBounded(ctx, h.systemctl, "restart", h.target.unit)
	return err
}

func writeSandboxDropIn(dropIn string, content []byte, mode os.FileMode, ownerUID uint32) error {
	directory := filepath.Dir(dropIn)
	if _, err := os.Lstat(directory); errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(directory)
		if err := validateTrustedDirectory(parent, ownerUID); err != nil {
			return err
		}
		if err := os.Mkdir(directory, 0o755); err != nil {
			return err
		}
		if err := syncDirectory(parent); err != nil {
			return err
		}
	}
	if err := validateTrustedDirectory(directory, ownerUID); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".nurproxy-sandbox-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(mode.Perm()); err != nil {
		return err
	}
	if _, err := temporary.Write(content); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, dropIn); err != nil {
		return err
	}
	return syncDirectory(directory)
}
