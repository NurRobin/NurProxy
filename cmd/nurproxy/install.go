package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"

	"github.com/NurRobin/NurProxy/internal/shared/install"
)

// orchestratorService builds the orchestrator's install.Service from install
// flags. proxyEnv (from install.ProxyEnv, nil without --proxy) is added to the
// EnvironmentFile next to NP_PORT and NP_DATA_DIR.
func orchestratorService(bin, dataDir string, port int, user string, proxyEnv map[string]string) install.Service {
	svc := install.Service{
		Name:        "nurproxy",
		Description: "NurProxy orchestrator",
		BinaryPath:  bin,
		User:        user,
		DataDir:     dataDir,
		PrivateData: true,
		EnvFile:     "/etc/nurproxy/nurproxy.env",
		Env: map[string]string{
			"NP_PORT":     strconv.Itoa(port),
			"NP_DATA_DIR": dataDir,
		},
	}
	for k, v := range proxyEnv {
		svc.Env[k] = v
	}
	return svc
}

// cmdInstall handles `nurproxy install`.
func cmdInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	port := fs.Int("port", 8080, "HTTP port")
	dataDir := fs.String("data-dir", "/var/lib/nurproxy", "Data directory")
	user := fs.String("user", "root", "System user to run the service as")
	bin := fs.String("bin", selfPath(), "Path to the nurproxy binary the service runs")
	proxy := fs.String("proxy", "", "Outbound HTTP(S) proxy URL for the service (sets HTTPS_PROXY, HTTP_PROXY and NO_PROXY=localhost,127.0.0.1,::1); - reads it from stdin")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("install: %v", err)
	}
	proxyURL, err := install.ReadProxyFlag(*proxy, os.Stdin)
	if err != nil {
		fatalf("install: --proxy: %v", err)
	}
	proxyEnv, err := install.ProxyEnv(proxyURL)
	if err != nil {
		fatalf("install: --proxy: %v", err)
	}

	if err := install.Install(orchestratorService(*bin, *dataDir, *port, *user, proxyEnv), os.Stdout); err != nil {
		log.Fatalf("install failed: %v", err)
	}
}

// cmdUninstall handles `nurproxy uninstall`.
func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	dataDir := fs.String("data-dir", "/var/lib/nurproxy", "Data directory (only removed with --purge)")
	purge := fs.Bool("purge", false, "Also remove data dir, config, and env file")
	yes := fs.Bool("yes", false, "Skip the confirmation prompt")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("uninstall: %v", err)
	}

	if *purge && !*yes && !confirm(fmt.Sprintf("Remove the nurproxy service AND its data at %s? [y/N] ", *dataDir)) {
		fmt.Println("aborted")
		return
	}
	svc := orchestratorService(selfPath(), *dataDir, 0, "", nil)
	if err := install.Uninstall(svc, *purge, os.Stdout); err != nil {
		log.Fatalf("uninstall failed: %v", err)
	}
}

// selfPath returns the absolute path of the running executable, falling back to
// the conventional install location.
func selfPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/local/bin/nurproxy"
}

// confirm prompts for a y/N answer on stdin.
func confirm(prompt string) bool {
	fmt.Print(prompt)
	var resp string
	_, _ = fmt.Scanln(&resp)
	return resp == "y" || resp == "Y" || resp == "yes"
}
