package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/shared/install"
)

// agentEnvFile is the EnvironmentFile the packaged unit reads (NP_ORCHESTRATOR,
// NP_FQDN). `setup` writes it and starts the service.
const agentEnvFile = "/etc/nurproxy-agent/agent.env"

// cmdSetup handles `nurproxy-agent setup`: a guided, one-shot configure for the
// two values the agent needs (orchestrator URL + FQDN), then it starts the
// service. Flags skip the prompts for non-interactive use.
func cmdSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	orchestrator := fs.String("orchestrator", "", "Orchestrator URL (skips the prompt)")
	fqdnFlag := fs.String("fqdn", "", "Agent anchor FQDN (skips the prompt)")
	dataDir := fs.String("data-dir", "/var/lib/nurproxy-agent/state", "Data directory")
	user := fs.String("user", "nurproxy", "System user to run the service as")
	bin := fs.String("bin", selfPath(), "Path to the nurproxy-agent binary the service runs")
	_ = fs.Parse(args)

	if os.Geteuid() != 0 {
		log.Fatalf("setup must run as root (try: sudo %s setup)", filepath.Base(os.Args[0]))
	}

	in := bufio.NewReader(os.Stdin)
	orch := strings.TrimSpace(*orchestrator)
	if orch == "" {
		orch = prompt(in, "Orchestrator URL (must be reachable FROM this server)")
	}
	fq := strings.TrimSpace(*fqdnFlag)
	if fq == "" {
		fq = prompt(in, "This agent's FQDN (a hostname inside an assigned DNS zone, e.g. edge1.example.com)")
	}
	if orch == "" || fq == "" {
		log.Fatalf("setup needs both an orchestrator URL and an FQDN")
	}

	checkReachable(orch)
	caddy.SetConfiguredBinary(envFileValue(agentEnvFile, "NP_CADDY_BINARY"))
	reportBuiltinCaddy(os.Stdout, builtinCaddyFacts(context.Background()))

	env := map[string]string{"NP_ORCHESTRATOR": orch, "NP_FQDN": fq}

	if unitInstalled() {
		// A package already laid down the EnvironmentFile-based unit — just fill
		// in the config and start it (don't write a second unit).
		if err := install.WriteEnvFile(agentEnvFile, env, os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
		if err := install.EnableService("nurproxy-agent", os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
	} else {
		// No unit yet (manual binary install) — lay one down that reads the env file.
		svc := install.Service{
			Name:         "nurproxy-agent",
			Description:  "NurProxy agent",
			BinaryPath:   *bin,
			Args:         []string{"--data-dir", *dataDir},
			User:         *user,
			DataDir:      *dataDir,
			WritePaths:   []string{recoverycontrol.DefaultStagingRoot},
			EnvFile:      agentEnvFile,
			Env:          env,
			Capabilities: install.AgentCapabilities,
		}
		if err := install.Install(svc, os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
	}

	printApproveHint(os.Stdout)
}

// prompt reads a trimmed line from in after printing label.
func prompt(in *bufio.Reader, label string) string {
	fmt.Printf("%s: ", label)
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

// checkReachable does a best-effort HTTP probe of the orchestrator FROM THIS
// host — the single most common setup mistake is an address only reachable from
// the browser. Any HTTP response counts as reachable; failure only warns.
func checkReachable(rawURL string) bool {
	return probeOrchestrator(os.Stdout, &http.Client{Timeout: 5 * time.Second}, rawURL)
}

// probeOrchestrator is checkReachable with the output and client injectable.
func probeOrchestrator(w io.Writer, client *http.Client, rawURL string) bool {
	resp, err := client.Get(rawURL)
	if err != nil {
		_, _ = fmt.Fprintf(w, "! could not reach %s from this server (%v)\n", rawURL, err)
		_, _ = fmt.Fprintln(w, "  The orchestrator URL must be reachable FROM THIS machine, not just your browser.")
		_, _ = fmt.Fprintln(w, "  Continuing anyway; if the agent never appears in the dashboard, this is why.")
		return false
	}
	_ = resp.Body.Close()
	_, _ = fmt.Fprintf(w, "✓ reached %s (HTTP %d)\n", rawURL, resp.StatusCode)
	return true
}

// printApproveHint is the closing line of setup and install: the agent only
// starts serving once an admin approves it in the dashboard.
func printApproveHint(w io.Writer) {
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "The agent is starting and will register with the orchestrator.")
	_, _ = fmt.Fprintln(w, "Open the dashboard and approve (adopt) it to finish.")
}

// unitInstalled reports whether a nurproxy-agent service unit already exists
// (e.g. from the .deb/.rpm), so setup can configure it instead of writing one.
func unitInstalled() bool {
	for _, p := range []string{
		"/usr/lib/systemd/system/nurproxy-agent.service",
		"/lib/systemd/system/nurproxy-agent.service",
		"/etc/systemd/system/nurproxy-agent.service",
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// envFileValue returns the last value of key in a KEY=value env file, or ""
// when the file or key is missing. Quotes around the value are dropped.
func envFileValue(path, key string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	value := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			value = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return value
}
