package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/install"
	"github.com/NurRobin/NurProxy/internal/shared/proxyenv"
)

// agentEnvFile is the EnvironmentFile the packaged unit reads (NP_ORCHESTRATOR,
// NP_FQDN). `setup` writes it and starts the service.
const agentEnvFile = "/etc/nurproxy-agent/agent.env"

// proxyFlagUsage documents --proxy on install and setup.
const proxyFlagUsage = "Outbound HTTP(S) proxy URL for the service (sets HTTPS_PROXY, HTTP_PROXY and NO_PROXY=localhost,127.0.0.1,::1); - reads it from stdin"

// cmdSetup handles `nurproxy-agent setup`: a guided, one-shot configure for the
// two values the agent needs (orchestrator URL + FQDN), then it starts the
// service. Flags skip the prompts for non-interactive use.
func cmdSetup(args []string) {
	opts, err := parseSetupFlags(args, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		log.Fatalf("setup: %v", err)
	}
	target := opts.target

	proxyURL, err := install.ReadProxyFlag(opts.proxy, os.Stdin)
	if err != nil {
		log.Fatalf("setup: --proxy: %v", err)
	}
	proxyEnv, err := install.ProxyEnv(proxyURL)
	if err != nil {
		log.Fatalf("setup: --proxy: %v", err)
	}
	if os.Geteuid() != 0 {
		log.Fatalf("setup must run as root (try: sudo %s setup)", filepath.Base(os.Args[0]))
	}

	install.UseSystemPath()

	in := bufio.NewReader(os.Stdin)
	orch := strings.TrimSpace(opts.orchestrator)
	if orch == "" {
		orch = prompt(in, "Orchestrator URL (must be reachable FROM this server)")
	}
	fq := strings.TrimSpace(opts.fqdn)
	if fq == "" {
		fq = prompt(in, "This agent's FQDN (a hostname inside an assigned DNS zone, e.g. edge1.example.com)")
	}
	if orch == "" || fq == "" {
		log.Fatalf("setup needs both an orchestrator URL and an FQDN")
	}

	checkReachable(orch, proxyEnv)
	if target.named {
		setup := &instanceSetup{
			Root: "/", Name: opts.instance, Orchestrator: orch, FQDN: fq,
			ProxyType: strings.ToLower(strings.TrimSpace(opts.proxyType)), APIPort: opts.apiPort, ProxyEnv: proxyEnv,
			Out: os.Stdout, Run: hostCommand(os.Stdout), Accounts: hostAccounts{}, Owners: hostOwners{},
			PortFree: tcpPortFree, Active: unitActive, Nologin: nologinShell(),
		}
		if err := setup.apply(); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
		printInstanceHint(os.Stdout, opts.instance)
		return
	}
	caddy.SetConfiguredBinary(envFileValue(target.envFile, "NP_CADDY_BINARY"))
	reportBuiltinCaddy(os.Stdout, builtinCaddyFacts(context.Background()))

	env := setupEnv(orch, fq, proxyEnv)
	warnDroppedProxy(os.Stdout, target.envFile, proxyEnv)

	if unit := installedUnitPath(); unit != "" {
		// A package already laid down the EnvironmentFile-based unit — just fill
		// in the config and start it (don't write a second unit). A unit from
		// `nurproxy-agent install` without --proxy reads no env file, so a proxy
		// written there would silently do nothing.
		if len(proxyEnv) > 0 && !unitReadsEnvFile(unit, target.envFile) {
			log.Fatalf("setup: %s does not read %s, so --proxy would have no effect; "+
				"re-run `nurproxy-agent install --orchestrator <URL> --fqdn <FQDN> --proxy <URL>` to rewrite the unit", unit, target.envFile)
		}
		if !slices.Contains(packagedUnitPaths, unit) {
			if err := repairUnit(unit, instance.For(""), os.Stdout); err != nil {
				log.Fatalf("setup failed: %v", err)
			}
		}
		if err := install.WriteEnvFile(target.envFile, env, defaultAgentGroup, os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
		if err := install.EnableService(target.service, os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
	} else {
		// No unit yet (manual binary install) — lay one down that reads the env file.
		if err := checkInstallDataDir(opts.dataDir, opts.user); err != nil {
			log.Fatalf("setup: %v", err)
		}
		if err := install.Install(setupService(opts, env), os.Stdout); err != nil {
			log.Fatalf("setup failed: %v", err)
		}
	}

	printApproveHint(os.Stdout)
}

// repairUnit fixes what kept a unit from an earlier install or setup without a
// package from starting: a write path only packages create, and a directory
// above state/ that the agent's user could not pass. The rest of the unit, such
// as an operator's own changes, stays.
func repairUnit(unit string, paths instance.Paths, out io.Writer) error {
	if filepath.Clean(unitDataDir(unit)) == paths.DataDir {
		fi, err := os.Stat(paths.Root)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && fi.Mode()&0o001 == 0 {
			if err := os.Chmod(paths.Root, fi.Mode().Perm()|0o055); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "• made %s passable for the agent's user\n", paths.Root)
		}
	}
	data, err := os.ReadFile(unit)
	if err != nil {
		return err
	}
	lines := strings.Split(string(data), "\n")
	repaired := false
	for i, line := range lines {
		if strings.TrimSpace(line) == "ReadWritePaths="+paths.HelperStagingDir {
			lines[i] = "ReadWritePaths=-" + paths.HelperStagingDir
			repaired = true
		}
	}
	if !repaired {
		return nil
	}
	if err := os.WriteFile(unit, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "• repaired %s: it starts without %s now\n", unit, paths.HelperStagingDir)
	return nil
}

// setupService is the service setup lays down on a host without a unit.
func setupService(opts setupOptions, env map[string]string) install.Service {
	return install.Service{
		Name:         opts.target.service,
		Description:  "NurProxy agent",
		BinaryPath:   opts.bin,
		Args:         []string{"--data-dir", opts.dataDir},
		User:         opts.user,
		DataDir:      opts.dataDir,
		WritePaths:   agentWritePaths,
		EnvFile:      opts.target.envFile,
		Env:          env,
		Capabilities: install.AgentCapabilities,
		CreateUser:   opts.user == defaultAgentUser,
		RootDir:      agentRootDir(opts.dataDir),
	}
}

// setupOptions are the parsed flags of `nurproxy-agent setup`.
type setupOptions struct {
	orchestrator, fqdn, dataDir, user, bin, proxy string
	instance, proxyType                           string
	apiPort                                       int
	target                                        setupTarget
}

// parseSetupFlags parses the setup flags and checks that they fit the kind
// of setup they select.
func parseSetupFlags(args []string, errOut io.Writer) (setupOptions, error) {
	var o setupOptions
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&o.orchestrator, "orchestrator", "", "Orchestrator URL (skips the prompt)")
	fs.StringVar(&o.fqdn, "fqdn", "", "Agent anchor FQDN (skips the prompt)")
	fs.StringVar(&o.dataDir, "data-dir", "/var/lib/nurproxy-agent/state", "Data directory")
	fs.StringVar(&o.user, "user", defaultAgentUser, "System user to run the service as; "+defaultAgentUser+" is created when missing")
	fs.StringVar(&o.bin, "bin", selfPath(), "Path to the nurproxy-agent binary the service runs")
	fs.StringVar(&o.proxy, "proxy", "", proxyFlagUsage)
	fs.StringVar(&o.instance, "instance", "", "Set up a named agent instance (nurproxy-agent@NAME) next to others on this host; managing an existing nginx or Apache")
	fs.StringVar(&o.proxyType, "proxy-type", "", "With --instance: the existing proxy, nginx or apache (default: the one configured on this host)")
	fs.IntVar(&o.apiPort, "api-port", 0, "With --instance: the agent's local API port (default: the instance's current one, else a free port from 8781)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	o.target = setupTargetFor(o.instance)
	if err := setupFlagsFit(fs, o.target.named); err != nil {
		return o, err
	}
	return o, nil
}

// setupTarget is the agent a setup run configures.
type setupTarget struct {
	// named is true for a named instance (setup --instance NAME), which
	// instanceSetup handles; false is the default agent's setup.
	named bool
	// envFile and service are the default agent's env file and unit name;
	// empty for a named instance, whose paths come from instance.For.
	envFile, service string
}

// setupTargetFor picks the setup path for --instance: no name and "default"
// keep the default agent's env file and unit exactly as before instances.
func setupTargetFor(name string) setupTarget {
	if instance.IsDefault(name) {
		return setupTarget{envFile: agentEnvFile, service: "nurproxy-agent"}
	}
	return setupTarget{named: true}
}

// setupFlagsFit refuses flags that do not apply to the kind of setup: the
// unit, user and data dir of a named instance come from its name, and the
// proxy type and API port are only chosen for a named instance.
func setupFlagsFit(fs *flag.FlagSet, named bool) error {
	var bad []string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "data-dir", "user", "bin":
			if named {
				bad = append(bad, "--"+f.Name)
			}
		case "proxy-type", "api-port":
			if !named {
				bad = append(bad, "--"+f.Name)
			}
		}
	})
	if len(bad) == 0 {
		return nil
	}
	if named {
		return fmt.Errorf("%s cannot be combined with --instance (the instance's template unit fixes them)", strings.Join(bad, ", "))
	}
	return fmt.Errorf("%s only applies with --instance", strings.Join(bad, ", "))
}

// printInstanceHint closes setup --instance: the agent still has to be
// approved, and its root helper is bootstrapped once it has registered.
func printInstanceHint(w io.Writer, name string) {
	printApproveHint(w)
	_, _ = fmt.Fprintf(w, "Once it is approved, pin its root helper with: sudo nurproxy-agent helper-bootstrap --instance %s --orchestrator <URL> --proxy-kind <nginx|apache>\n", name)
}

// setupEnv is the content setup writes to agentEnvFile: the two answers plus
// the proxy variables from --proxy, if any.
func setupEnv(orchestrator, fqdn string, proxyEnv map[string]string) map[string]string {
	env := map[string]string{"NP_ORCHESTRATOR": orchestrator, "NP_FQDN": fqdn}
	for k, v := range proxyEnv {
		env[k] = v
	}
	return env
}

// prompt reads a trimmed line from in after printing label.
func prompt(in *bufio.Reader, label string) string {
	fmt.Printf("%s: ", label)
	line, _ := in.ReadString('\n')
	return strings.TrimSpace(line)
}

// checkReachable does a best-effort HTTP probe of the orchestrator FROM THIS
// host — the single most common setup mistake is an address only reachable from
// the browser. Any HTTP response counts as reachable; failure only warns. With
// --proxy the probe goes through that proxy, as the service will.
func checkReachable(rawURL string, proxyEnv map[string]string) bool {
	return probeOrchestrator(os.Stdout, probeClient(proxyEnv), rawURL)
}

// probeClient is the HTTP client for checkReachable. Without proxyEnv it uses
// the default transport (and thus the caller's own proxy environment); with it,
// requests go through proxyEnv's HTTPS_PROXY except to loopback hosts, matching
// the NO_PROXY written next to it.
func probeClient(proxyEnv map[string]string) *http.Client {
	client := &http.Client{Timeout: 5 * time.Second}
	proxyURL, err := url.Parse(proxyEnv["HTTPS_PROXY"])
	if proxyEnv["HTTPS_PROXY"] == "" || err != nil {
		return client
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		switch req.URL.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil, nil
		}
		return proxyURL, nil
	}
	client.Transport = tr
	return client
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

// packagedUnitPaths are where the .deb/.rpm put the agent unit.
var packagedUnitPaths = []string{
	"/usr/lib/systemd/system/nurproxy-agent.service",
	"/lib/systemd/system/nurproxy-agent.service",
}

// unitSearchPaths are the agent unit locations in systemd's precedence order:
// a unit in /etc/systemd/system (from `nurproxy-agent install` or setup)
// shadows the packaged one, so it is the one that runs.
var unitSearchPaths = []string{
	"/etc/systemd/system/nurproxy-agent.service",
	packagedUnitPaths[0],
	packagedUnitPaths[1],
}

// installedUnitPath returns the path of the nurproxy-agent service unit systemd
// loads (from the .deb/.rpm, or written by an earlier install/setup), or ""
// when there is none, so setup can configure it instead of writing one.
func installedUnitPath() string {
	return firstExisting(unitSearchPaths)
}

// firstExisting returns the first of paths that exists, or "".
func firstExisting(paths []string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// packagedUnitInstalled reports whether a package owns the agent unit (and with
// it agentEnvFile, a conffile there).
func packagedUnitInstalled() bool {
	for _, p := range packagedUnitPaths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// unitReadsEnvFile reports whether the unit file at unitPath has an
// EnvironmentFile= line (optionally "-"-prefixed) naming envFile.
func unitReadsEnvFile(unitPath, envFile string) bool {
	data, err := os.ReadFile(unitPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "EnvironmentFile=")
		if ok && strings.TrimPrefix(strings.TrimSpace(v), "-") == envFile {
			return true
		}
	}
	return false
}

// warnDroppedProxy tells the user when setup without --proxy is about to
// rewrite an env file that holds proxy variables: the file is replaced as a
// whole, so the proxy would otherwise disappear without a word.
func warnDroppedProxy(w io.Writer, envFile string, proxyEnv map[string]string) {
	if len(proxyEnv) > 0 {
		return
	}
	data, err := os.ReadFile(envFile)
	if err != nil {
		return
	}
	var keys []string
	for _, line := range strings.Split(string(data), "\n") {
		name, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && proxyenv.IsProxyVar(name) {
			keys = append(keys, name)
		}
	}
	if len(keys) > 0 {
		_, _ = fmt.Fprintf(w, "! %s sets %s; setup without --proxy removes them. Pass --proxy <URL> to keep a proxy.\n",
			envFile, strings.Join(keys, ", "))
	}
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
