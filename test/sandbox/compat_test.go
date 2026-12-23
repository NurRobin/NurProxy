//go:build sandbox && compat

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
)

// compatRefEnv overrides the release the compat test runs against.
const compatRefEnv = "NP_COMPAT_REF"

// compatDefaultRef is the last release whose binaries are deployed in the
// field; the current tree must interoperate with it in both directions.
const compatDefaultRef = "v0.7.0-rc.2"

// TestCompatRelease070 runs the current tree against real binaries of an
// earlier release (default v0.7.0-rc.2), built from its git tag:
//
//  1. old orchestrator + new agent: registration, adoption, push and ACK,
//     heartbeats accepted without a 4xx, including the fields the old release
//     does not know (cert_dir, and instance from a named instance);
//  2. the old orchestrator's database is migrated by the new orchestrator,
//     keeps its agent and domain, and the agent's cert_dir and instance land
//     in the migrated columns; the old orchestrator then refuses the database;
//  3. new orchestrator + old agent on that migrated database: the same flow.
//     Detection, a reachability check and a tunnel assignment are then
//     requested for the old agent, so the feature-gated events (detect_now,
//     reach_probe, tunnel) are really considered for it, and it must not
//     receive one it does not know.
//
// It needs the tag in the local clone (CI checks out with fetch-depth 0) and
// runs only with -tags 'sandbox compat', outside the normal CI run.
func TestCompatRelease070(t *testing.T) {
	ref := os.Getenv(compatRefEnv)
	if ref == "" {
		ref = compatDefaultRef
	}
	root := repoRoot(t)
	oldOrch, oldAgent := buildRelease(t, root, ref)
	cur := buildCurrent(t, root)

	dataRoot := t.TempDir()
	orchDir := filepath.Join(dataRoot, "orch")
	dbPath := filepath.Join(orchDir, "nurproxy.db")

	// --- 1. old orchestrator + new agent ------------------------------------
	stack, orch := startDryOrchestratorEnv(t, binaries{orch: oldOrch}, dataRoot, "NP_LOG_REQUESTS=all")
	// A named instance, so its heartbeats carry "instance" as well as cert_dir.
	newAgent := startCompatAgent(t, cur.agent, stack.base, dataRoot, "edge-new", "-instance", compatInstance)
	newID := stack.adoptAgent(t, "edge-new.sandbox.test", "edge-new")
	newDomain := compatDomain(t, stack, newID, "app-new")
	assertAgentTalks(t, orch.logs, newID, newAgent, ref+" orchestrator + current agent", true)

	// --- 2. migrate the old database ------------------------------------------
	orch.proc.terminate(10 * time.Second)
	before, target, err := db.SchemaVersion(dbPath)
	if err != nil {
		t.Fatalf("schema version of the %s database: %v", ref, err)
	}
	if before == 0 || before >= target {
		t.Fatalf("%s database at schema %d, current target %d: nothing to migrate", ref, before, target)
	}
	orch.bin = cur.orch
	orch.start()
	if now, _, err := db.SchemaVersion(dbPath); err != nil || now != target {
		t.Fatalf("after the current orchestrator started: schema %d (err %v), want %d", now, err, target)
	}
	// The API key, agent, server and domain written by the old release survive;
	// the domain stays active, and the new agent's heartbeat fields land in the
	// columns the migration added.
	stack.waitDomainActive(t, newDomain)
	wantCertDir := filepath.Join(dataRoot, "edge-new", "certs")
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		a := compatAgentView(t, stack, newID)
		if a.CertDir == wantCertDir && a.Instance == compatInstance {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("current agent after the upgrade: cert_dir %q instance %q, want %s and %s", a.CertDir, a.Instance, wantCertDir, compatInstance)
		}
	}

	// A migrated database is ahead of the old release, which must refuse it.
	orch.proc.terminate(10 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	refused := exec.CommandContext(ctx, oldOrch, orch.args...)
	refused.Env = append(os.Environ(), orch.env...)
	refusedOut, err := refused.CombinedOutput()
	if err == nil || ctx.Err() != nil || !bytes.Contains(refusedOut, []byte("is newer than this NurProxy knows")) {
		t.Fatalf("%s orchestrator on the migrated database: err %v, want a refusal\n%s", ref, err, refusedOut)
	}
	orch.start()

	// --- 3. new orchestrator + old agent --------------------------------------
	oldAgentProc := startCompatAgent(t, oldAgent, stack.base, dataRoot, "edge-old")
	oldID := stack.adoptAgent(t, "edge-old.sandbox.test", "edge-old")
	compatDomain(t, stack, oldID, "app-old")
	triggerFeatureEvents(t, stack, oldID, oldAgentProc)
	assertAgentTalks(t, orch.logs[len(orch.logs)-1:], oldID, oldAgentProc, "current orchestrator + "+ref+" agent", true)
	// The upgraded orchestrator pushes the agent from step 1 only if its
	// desired revision changed, so no ACK is required here.
	assertAgentTalks(t, orch.logs[1:], newID, newAgent, "current orchestrator + current agent after the upgrade", false)
	if a := compatAgentView(t, stack, oldID); a.CertDir != "" || a.Instance != "" {
		t.Fatalf("%s agent shows cert_dir %q instance %q; it reports neither", ref, a.CertDir, a.Instance)
	}
}

// compatOperatorPath lists the operator endpoints under /api/v1/agents/{id}/
// this test calls; their refusals are no agent request being rejected.
var compatOperatorPath = map[string]bool{
	"detect": true, "reachability": true, "reachability/check": true, "tunnel": true,
}

// compatInstance is the instance name of the current agent in step 1.
const compatInstance = "blue"

// triggerFeatureEvents makes the orchestrator consider each feature-gated
// stream event for the old agent: detect_now (the old release knows it),
// reach_probe (a reachability check) and tunnel (a tunnel assignment). Each
// must be withheld from or understood by the agent; assertAgentTalks then
// finds any "ignoring unknown event" in its log. These operator calls are
// not counted there as rejected agent requests (compatOperatorPath).
func triggerFeatureEvents(t *testing.T, s *sandboxStack, agentID string, agent *process) {
	t.Helper()
	// The orchestrator knows the agent's features from its last heartbeat;
	// until one carrying them arrived, detection is refused as unsupported.
	var code int
	var body []byte
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if code, body = rawCall(t, s.api, "POST", "/api/v1/agents/"+agentID+"/detect", nil); code == 202 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detect on agent %s: %d %s\n%s", agentID, code, body, agent.logTail(3000))
		}
	}

	// The check asks the agent for a probe route only when it reported a
	// public address. The old dry agent looks its address up for real, so
	// without network access there is none and the check ends right away.
	s.api.post("/api/v1/agents/"+agentID+"/reachability/check", nil, nil)
	deadline := time.Now().Add(45 * time.Second)
	for {
		a := compatAgentView(t, s, agentID)
		hasAddr := a.PublicIP != "" || a.PublicIP6 != ""
		var view reachView
		s.api.get("/api/v1/agents/"+agentID+"/reachability", &view)
		if !view.Checking && (!hasAddr || len(view.Results) > 0) {
			if !hasAddr {
				t.Logf("agent %s reported no public address; the reach_probe path was not exercised", agentID)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reachability check of agent %s did not finish: %+v\n%s", agentID, view, agent.logTail(3000))
		}
		time.Sleep(300 * time.Millisecond)
	}

	// The old release has no tunnel connector: the assignment is stored and
	// the tunnel created, but the agent never gets the event.
	var access struct {
		ID string `json:"id"`
	}
	s.api.post("/api/v1/tunnel-providers", map[string]any{
		"type": "cloudflare", "name": "compat tunnel",
		"config": map[string]string{"account_id": "0123456789abcdef0123456789abcdef", "api_token": "sandbox-tunnel-token-dummy"},
	}, &access)
	var assigned struct {
		ConnectorMissing bool `json:"connector_missing"`
	}
	s.api.put("/api/v1/agents/"+agentID+"/tunnel", map[string]string{"tunnel_provider_id": access.ID}, &assigned)
	if !assigned.ConnectorMissing {
		t.Fatalf("tunnel assignment to the old agent %s: connector_missing false", agentID)
	}
	waitFor(t, 45*time.Second, func() bool {
		var tv struct {
			Target string `json:"target"`
		}
		s.api.get("/api/v1/agents/"+agentID+"/tunnel", &tv)
		return tv.Target != ""
	})
}

// buildRelease extracts ref with git archive and builds its headless
// orchestrator and agent, stamped with the release version.
func buildRelease(t *testing.T, root, ref string) (orch, agent string) {
	t.Helper()
	if out, err := exec.Command("git", "-C", root, "rev-parse", "--verify", "--quiet", ref+"^{commit}").CombinedOutput(); err != nil {
		t.Fatalf("%s is not in this clone (git fetch --tags; CI needs fetch-depth: 0): %v %s", ref, err, out)
	}
	src := t.TempDir()
	archive := exec.Command("git", "-C", root, "archive", "--format=tar", ref)
	extract := exec.Command("tar", "-x", "-C", src)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	extract.Stdin = pipe
	var stderr bytes.Buffer
	archive.Stderr, extract.Stderr = &stderr, &stderr
	if err := extract.Start(); err != nil {
		t.Fatalf("tar: %v", err)
	}
	if err := archive.Run(); err != nil {
		t.Fatalf("git archive %s: %v %s", ref, err, stderr.String())
	}
	if err := extract.Wait(); err != nil {
		t.Fatalf("extracting %s: %v %s", ref, err, stderr.String())
	}
	out := t.TempDir()
	version := strings.TrimPrefix(ref, "v")
	orch = compatBuild(t, src, filepath.Join(out, "nurproxy-orch-old"), "headless", version, "./cmd/nurproxy")
	agent = compatBuild(t, src, filepath.Join(out, "nurproxy-agent-old"), "", version, "./cmd/nurproxy-agent")
	return orch, agent
}

// buildCurrent builds the orchestrator and agent of this tree.
func buildCurrent(t *testing.T, root string) binaries {
	t.Helper()
	out := t.TempDir()
	return binaries{
		orch:  compatBuild(t, root, filepath.Join(out, "nurproxy-orch"), "headless", "", "./cmd/nurproxy"),
		agent: compatBuild(t, root, filepath.Join(out, "nurproxy-agent"), "", "", "./cmd/nurproxy-agent"),
	}
}

func compatBuild(t *testing.T, dir, bin, tags, version, pkg string) string {
	t.Helper()
	args := []string{"build"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	if version != "" {
		args = append(args, "-ldflags", "-X main.version="+version)
	}
	args = append(args, "-o", bin, pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s in %s: %v\n%s", pkg, dir, err, out)
	}
	return bin
}

// startCompatAgent starts a dry-run built-in agent <name>.sandbox.test with
// the flags every release since 0.7.0 understands, plus extra.
func startCompatAgent(t *testing.T, bin, base, dataRoot, name string, extra ...string) *process {
	t.Helper()
	p := startProcess(t, bin, append([]string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", name + ".sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(dataRoot, name),
	}, extra...), "NP_DRY_RUN_HEARTBEAT_INTERVAL=3s")
	t.Cleanup(p.stop)
	return p
}

// compatDomain adds a server and a central-TLS domain sub on agentID through
// the API both releases share, waits until it is active and returns its id.
func compatDomain(t *testing.T, s *sandboxStack, agentID, sub string) int {
	t.Helper()
	var srv struct {
		ID string `json:"id"`
	}
	s.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "srv-" + sub, "address": "10.0.0.5"}, &srv)
	var d struct {
		ID int `json:"id"`
	}
	s.api.post("/api/v1/domains", map[string]any{
		"subdomain": sub, "zone_id": s.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central",
	}, &d)
	s.waitDomainActive(t, d.ID)
	return d.ID
}

type compatAgent struct {
	ID       string `json:"id"`
	CertDir  string `json:"cert_dir"`
	Instance string `json:"instance"`
	// PublicIP and PublicIP6 are what the agent reported as its addresses.
	PublicIP  string `json:"public_ip"`
	PublicIP6 string `json:"public_ip6"`
}

func compatAgentView(t *testing.T, s *sandboxStack, id string) compatAgent {
	t.Helper()
	var agents []compatAgent
	s.api.get("/api/v1/agents", &agents)
	for _, a := range agents {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("agent %s not listed", id)
	return compatAgent{}
}

// assertAgentTalks checks, from the orchestrator logs (NP_LOG_REQUESTS=all)
// and the agent's log, that the agent heartbeats, got a push it applied and
// (with wantPush) ACKed in these logs, never had an agent request rejected and never saw a stream event it
// does not know.
func assertAgentTalks(t *testing.T, orchLogs []string, agentID string, agent *process, label string, wantPush bool) {
	t.Helper()
	heartbeat := "POST /api/v1/agents/" + agentID + "/heartbeat 200"
	start := countLines(orchLogs, heartbeat)
	waitFor(t, 30*time.Second, func() bool { return countLines(orchLogs, heartbeat) >= start+2 })
	if wantPush && countLines(orchLogs, ackLine(agentID)) == 0 {
		t.Fatalf("%s: no route ACK from agent %s", label, agentID)
	}
	if countLines([]string{agent.logPath}, "Stream: applied ") == 0 {
		t.Fatalf("%s: agent never applied a push\n%s", label, agent.logTail(3000))
	}
	// Before it registers, an agent asks for its status with a token the
	// orchestrator does not know yet (RegisterIfUnknown) and gets a 401; only
	// rejections after its first accepted request count.
	agentPath := `(GET|POST|PUT|DELETE) /api/v1/agents/` + regexp.QuoteMeta(agentID) + `/(\S+) `
	accepted := regexp.MustCompile(agentPath + `2\d\d `)
	rejected := regexp.MustCompile(agentPath + `[45]\d\d `)
	for _, p := range orchLogs {
		data, _ := os.ReadFile(p)
		if loc := accepted.FindIndex(data); loc != nil {
			data = data[loc[0]:]
		}
		var bad [][]byte
		for _, m := range rejected.FindAllSubmatch(data, -1) {
			if !compatOperatorPath[string(m[2])] && len(bad) < 5 {
				bad = append(bad, m[0])
			}
		}
		if len(bad) > 0 {
			t.Fatalf("%s: orchestrator rejected agent requests:\n%s\nagent log:\n%s", label, bytes.Join(bad, []byte("\n")), agent.logTail(4000))
		}
	}
	if n := countLines([]string{agent.logPath}, "ignoring unknown event"); n > 0 {
		t.Fatalf("%s: agent got %d stream events it does not know\n%s", label, n, agent.logTail(3000))
	}
}
