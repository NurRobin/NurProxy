package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/shared/install"
	"gopkg.in/yaml.v3"
)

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
		WritePaths:   []string{recoverycontrol.DefaultStagingRoot},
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
	user := fs.String("user", "nurproxy", "System user to run the service as")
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
	purge := fs.Bool("purge", false, "Also remove the data dir (token, agent id, config)")
	yes := fs.Bool("yes", false, "Skip the confirmation prompt")
	_ = fs.Parse(args)

	if *purge && !*yes && !confirm(fmt.Sprintf("Remove the nurproxy-agent service AND its data at %s? [y/N] ", *dataDir)) {
		fmt.Println("aborted")
		return
	}
	svc := uninstallService(*dataDir, packagedUnitInstalled())
	if err := install.Uninstall(svc, *purge, os.Stdout); err != nil {
		log.Fatalf("uninstall failed: %v", err)
	}
}

// uninstallService is the Service uninstall removes. agentEnvFile (written by
// setup, or by install --proxy, and then holding the proxy URL with any
// credentials) goes with --purge too, unless a package owns it as a conffile.
func uninstallService(dataDir string, packaged bool) install.Service {
	svc := install.Service{Name: "nurproxy-agent", DataDir: dataDir, ConfigFile: filepath.Join(dataDir, "agent.yaml")}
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
