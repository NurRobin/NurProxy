package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/shared/install"
	"gopkg.in/yaml.v3"
)

// defaultAgentUser is the system user the default agent runs as. install and
// setup create it when it is missing, like the packages do.
const defaultAgentUser = "nurproxy"

// agentWritePaths are the write paths of a unit install or setup writes. Only
// packages create the root helper's staging directory, and systemd does not
// start a unit whose write path is missing unless it is marked with "-".
var agentWritePaths = []string{"-" + recoverycontrol.DefaultStagingRoot}

// agentRootDir is the root-owned directory above the default agent's data dir,
// or "" when dataDir is somewhere else.
func agentRootDir(dataDir string) string {
	if paths := instance.For(""); filepath.Clean(dataDir) == paths.DataDir {
		return paths.Root
	}
	return ""
}

// agentService builds the agent's install.Service. Agent config is written as
// agent.yaml in the data dir (not env) to sidestep the data-dir flag/env
// precedence and to use the agent's native config file. proxyEnv (from
// install.ProxyEnv) is the one exception: proxy variables are process
// environment, so with --proxy the unit gets agentEnvFile holding them. Without
// it the unit has no EnvironmentFile, exactly as before.
func agentService(bin, dataDir string, cfg agentconfig.Config, user string, proxyEnv map[string]string) (install.Service, error) {
	cfg.DataDir = dataDir
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return install.Service{}, fmt.Errorf("rendering agent.yaml: %w", err)
	}
	svc := install.Service{
		Name:         "nurproxy-agent",
		Description:  "NurProxy agent",
		BinaryPath:   bin,
		Args:         []string{"--data-dir", dataDir},
		User:         user,
		DataDir:      dataDir,
		WritePaths:   agentWritePaths,
		CreateUser:   user == defaultAgentUser,
		RootDir:      agentRootDir(dataDir),
		ConfigFile:   filepath.Join(dataDir, "agent.yaml"),
		ConfigData:   string(data),
		Capabilities: install.AgentCapabilities,
	}
	if len(proxyEnv) > 0 {
		svc.EnvFile = agentEnvFile
		svc.Env = proxyEnv
	}
	return svc, nil
}

// cmdInstall handles `nurproxy-agent install`.
func cmdInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	orchestrator := fs.String("orchestrator", "", "Orchestrator URL (required)")
	fqdnFlag := fs.String("fqdn", "", "Agent anchor FQDN (required)")
	dataDir := fs.String("data-dir", "/var/lib/nurproxy-agent", "Data directory")
	apiPort := fs.Int("api-port", 8780, "Agent API port")
	caddyPort := fs.Int("caddy-admin-port", 2019, "Caddy admin API port (localhost)")
	user := fs.String("user", defaultAgentUser, "System user to run the service as; "+defaultAgentUser+" is created when missing")
	bin := fs.String("bin", selfPath(), "Path to the nurproxy-agent binary the service runs")
	proxy := fs.String("proxy", "", proxyFlagUsage)
	_ = fs.Parse(args)

	if *orchestrator == "" || *fqdnFlag == "" {
		log.Fatalf("install requires --orchestrator and --fqdn")
	}
	proxyURL, err := install.ReadProxyFlag(*proxy, os.Stdin)
	if err != nil {
		log.Fatalf("install: --proxy: %v", err)
	}
	proxyEnv, err := install.ProxyEnv(proxyURL)
	if err != nil {
		log.Fatalf("install: --proxy: %v", err)
	}

	if err := checkInstallDataDir(*dataDir, *user); err != nil {
		log.Fatalf("install: %v", err)
	}

	checkReachable(*orchestrator, proxyEnv)

	cfg := agentconfig.Config{
		OrchestratorURL: *orchestrator,
		FQDN:            *fqdnFlag,
		APIPort:         *apiPort,
		CaddyAdminPort:  *caddyPort,
	}
	svc, err := agentService(*bin, *dataDir, cfg, *user, proxyEnv)
	if err != nil {
		log.Fatalf("install failed: %v", err)
	}
	if err := install.Install(svc, os.Stdout); err != nil {
		log.Fatalf("install failed: %v", err)
	}
	printApproveHint(os.Stdout)
}

// cmdUninstall handles `nurproxy-agent uninstall`.
func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	dataDir := fs.String("data-dir", "/var/lib/nurproxy-agent", "Data directory (only removed with --purge)")
	purge := fs.Bool("purge", false, "Also remove the default agent's data (token, agent id, config, certificates); data of named instances stays")
	yes := fs.Bool("yes", false, "Skip the confirmation prompt")
	_ = fs.Parse(args)

	if *purge {
		if err := checkPurgeDataDir(*dataDir); err != nil {
			log.Fatalf("uninstall: %v", err)
		}
	}
	printInstancesStay(os.Stdout, namedInstances(filepath.Join(*dataDir, "instances"), instanceEnvDir))
	if *purge && !*yes && !confirm(fmt.Sprintf("Remove the default agent's service nurproxy-agent AND its data at %s? [y/N] ", *dataDir)) {
		fmt.Println("aborted")
		return
	}
	svc := uninstallService(*dataDir, packagedUnitInstalled())
	if err := install.Uninstall(svc, *purge, os.Stdout); err != nil {
		log.Fatalf("uninstall failed: %v", err)
	}
}

// instanceEnvDir holds one directory per named instance with its agent.env.
const instanceEnvDir = "/etc/nurproxy-agent/instances"

// namedInstances returns the names of the instances that have a directory in
// one of dirs.
func namedInstances(dirs ...string) []string {
	var names []string
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !slices.Contains(names, e.Name()) {
				names = append(names, e.Name())
			}
		}
	}
	slices.Sort(names)
	return names
}

// checkInstallDataDir refuses a data dir that also holds named instances or
// root's own directories, as on a host with the package: it would be handed to
// the default agent's user, who could then replace them.
func checkInstallDataDir(dataDir, user string) error {
	if user == "" || user == "root" {
		return nil
	}
	holds := ""
	if names := namedInstances(filepath.Join(dataDir, "instances")); len(names) > 0 {
		holds = "the named instances " + strings.Join(names, ", ")
	} else if names := helperDirsIn(dataDir, 0); len(names) > 0 {
		holds = "directories of the root helper (" + strings.Join(names, ", ") + ")"
	} else {
		return nil
	}
	return fmt.Errorf("%s also holds %s and has to stay root's; "+
		"set the default agent up with `nurproxy-agent setup` without --data-dir, or pass another --data-dir", dataDir, holds)
}

// helperDirsIn returns the entries of dataDir that the package, the root helper
// or the self-update keeps as rootUID. There are none when dataDir itself
// belongs to somebody else, who can replace its entries already.
func helperDirsIn(dataDir string, rootUID uint32) []string {
	ownedByRoot := func(path string) bool {
		fi, err := os.Stat(path)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		return ok && st.Uid == rootUID
	}
	if !ownedByRoot(dataDir) {
		return nil
	}
	var names []string
	for _, name := range []string{"helper", "helper-staging", "certs", "auth", "errorpages", "state.selfupdate"} {
		if ownedByRoot(filepath.Join(dataDir, name)) {
			names = append(names, name)
		}
	}
	return names
}

// checkPurgeDataDir refuses to purge the data of a named instance: uninstall
// only ever removes the default agent.
func checkPurgeDataDir(dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	instances := filepath.Join(instance.For("").Root, "instances")
	if real, err := filepath.EvalSymlinks(instances); err == nil {
		instances = real
	}
	if abs == instances || strings.HasPrefix(abs, instances+"/") {
		return fmt.Errorf("%s belongs to a named instance, and uninstall only removes the default agent; "+
			"see \"Removing an instance\" in the agent instances guide", dataDir)
	}
	return nil
}

// printInstancesStay says which named instances uninstall does not touch.
func printInstancesStay(w io.Writer, names []string) {
	if len(names) > 0 {
		_, _ = fmt.Fprintf(w, "This removes the default agent only. The named instances on this host stay, with their data: %s\n", strings.Join(names, ", "))
	}
}

// agentDataEntries is everything the default agent and its root helper keep
// in the data dir (the names deploy/packaging/postinstall-agent.sh knows).
// Named instances and agents set up by hand can have their data next to it.
var agentDataEntries = []string{
	"agent-id", "token", "cert.key", "agent.yaml", "runtime.json", "logs", "recovery", "self-update",
	"errorpages-caddy", "dryrun-disk-certs", "nurproxy-agent.log", "nurproxy-agent.err.log",
	"state", "state.selfupdate", "helper", "helper-staging", "certs", "auth", "errorpages",
}

// purgeEntries is agentDataEntries plus an instances directory without any
// instance in it.
func purgeEntries(dataDir string) []string {
	if len(namedInstances(filepath.Join(dataDir, "instances"))) > 0 {
		return agentDataEntries
	}
	return append(slices.Clone(agentDataEntries), "instances")
}

// uninstallService is the Service uninstall removes. agentEnvFile (written by
// setup, or by install --proxy, and then holding the proxy URL with any
// credentials) goes with --purge too, unless a package owns it as a conffile.
func uninstallService(dataDir string, packaged bool) install.Service {
	svc := install.Service{Name: "nurproxy-agent", DataDir: dataDir, DataEntries: purgeEntries(dataDir)}
	if !packaged {
		svc.EnvFile = agentEnvFile
	}
	return svc
}

func selfPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/local/bin/nurproxy-agent"
}

func confirm(prompt string) bool {
	fmt.Print(prompt)
	var resp string
	_, _ = fmt.Scanln(&resp)
	return resp == "y" || resp == "Y" || resp == "yes"
}
