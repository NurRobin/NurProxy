package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/helperclient"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/apache" // registers the apache backend in the proxy registry
	caddybackend "github.com/NurRobin/NurProxy/internal/agent/proxy/caddy"
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/generic" // registers the custom (template) backend in the proxy registry
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"   // registers the nginx backend in the proxy registry
	"github.com/NurRobin/NurProxy/internal/agent/proxy/permcheck"
	"github.com/NurRobin/NurProxy/internal/agent/recovery"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/agent/runtimeenv"
	"github.com/NurRobin/NurProxy/internal/agent/stream"
	"github.com/NurRobin/NurProxy/internal/shared/logging"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/pprofserver"
)

var version = "dev"

// heartbeatInterval is how often the agent dials home. It is kept comfortably
// below the orchestrator's agent_offline_timeout (default 90s) so a single
// missed beat never flaps the agent offline.
const heartbeatInterval = 30 * time.Second

// helperCertificateDir is where the root helper materializes certificates for
// managed vhosts.
const helperCertificateDir = "/var/lib/nurproxy-agent/certs"

// registerAgentFlags defines the daemon's flags on fs. The defaults shown in
// -help are the effective defaults from agentconfig; they are not passed to
// Load, which only sees the flags the operator actually set (configFlags).
func registerAgentFlags(fs *flag.FlagSet) {
	fs.String("orchestrator", "", "Orchestrator URL (required; env NP_ORCHESTRATOR)")
	fs.String("fqdn", "", "Agent FQDN (required; env NP_FQDN)")
	fs.String("instance", "", "Instance name when several agents share this host (env NP_INSTANCE; default: the unnamed instance)")
	fs.String("data-dir", "/var/lib/nurproxy-agent", "Data directory (env NP_DATA_DIR)")
	fs.Int("api-port", 8780, "Agent API port (env NP_API_PORT)")
	fs.String("api-bind", "", "Agent API bind address (default 127.0.0.1; widen only if the orchestrator must reach this agent inbound; env NP_API_BIND)")
	fs.Int("caddy-admin-port", 2019, "Caddy admin API port (localhost; env NP_CADDY_ADMIN_PORT)")
	fs.Int("caddy-http-port", 0, "Port the bundled Caddy serves plain HTTP on (default 80; env NP_CADDY_HTTP_PORT)")
	fs.Int("caddy-https-port", 0, "Port the bundled Caddy serves HTTPS on (default 443; env NP_CADDY_HTTPS_PORT)")
	fs.String("caddy-listen-host", "", "Address the bundled Caddy's HTTP/HTTPS listeners bind (default all interfaces; env NP_CADDY_LISTEN_HOST)")
	fs.String("caddy-binary", "", "Caddy executable for built-in mode (default /usr/lib/nurproxy-agent/caddy, then caddy on PATH; env NP_CADDY_BINARY)")
	fs.Bool("version", false, "Print version and exit")
	fs.Bool("dry-run", false, "Sandbox mode: simulate the proxy in-memory (no Caddy process, no :80/:443, unprivileged)")

	// Proxy backend config (§9). Empty = autodetect / OS default; proxy-mode
	// defaults to built-in (bundled Caddy). These are also settable via env
	// (NP_PROXY_*) and the agent.yaml config file.
	fs.String("proxy-mode", "", "Proxy mode: built-in (default) | existing")
	fs.String("proxy-type", "", "Existing proxy type: caddy | nginx | apache")
	fs.String("proxy-binary", "", "Override detected proxy binary path")
	fs.String("proxy-config-dir", "", "Override detected proxy config directory")
	fs.String("proxy-reload-cmd", "", "Override proxy reload command")
	fs.String("proxy-test-cmd", "", "Override proxy config-test command")
	fs.String("proxy-log-paths", "", "Comma-separated proxy log paths to surface")
	fs.String("proxy-service", "", "Service unit (systemd/openrc/launchd) for reloads")

	fs.String("cloudflared-binary", "", "cloudflared executable for a Cloudflare tunnel edge (default: cloudflared on PATH)")
}

// configFlags returns the flags that were set on the command line. A flag left
// at its default stays zero, so it does not override NP_* env or agent.yaml:
// agentconfig.Load treats a zero field as "not set" (precedence flag > env >
// agent.yaml > default).
func configFlags(fs *flag.FlagSet) agentconfig.Flags {
	var out agentconfig.Flags
	fs.Visit(func(f *flag.Flag) {
		value := f.Value.(flag.Getter).Get()
		str, _ := value.(string)
		num, _ := value.(int)
		on, _ := value.(bool)
		switch f.Name {
		case "orchestrator":
			out.Orchestrator = str
		case "fqdn":
			out.FQDN = str
		case "instance":
			out.Instance = str
		case "data-dir":
			out.DataDir = str
		case "api-port":
			out.APIPort = num
		case "api-bind":
			out.APIBind = str
		case "caddy-admin-port":
			out.CaddyPort = num
		case "caddy-http-port":
			out.CaddyHTTPPort = num
		case "caddy-https-port":
			out.CaddyHTTPSPort = num
		case "caddy-listen-host":
			out.CaddyListenHost = str
		case "caddy-binary":
			out.CaddyBinary = str
		case "dry-run":
			out.DryRun = on
		case "proxy-mode":
			out.ProxyMode = str
		case "proxy-type":
			out.ProxyType = str
		case "proxy-binary":
			out.ProxyBinary = str
		case "proxy-config-dir":
			out.ProxyConfigDir = str
		case "proxy-reload-cmd":
			out.ProxyReloadCmd = str
		case "proxy-test-cmd":
			out.ProxyTestCmd = str
		case "proxy-log-paths":
			out.ProxyLogPaths = str
		case "proxy-service":
			out.ProxyService = str
		case "cloudflared-binary":
			out.CloudflaredBinary = str
		}
	})
	return out
}

func main() {
	// Configure structured logging first so every log line (including the legacy
	// log.Printf calls, which slog.SetDefault bridges) honors NP_LOG_LEVEL /
	// NP_LOG_FORMAT.
	logging.Setup("agent")

	// Subcommands are dispatched before flag parsing so they can own their flags.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install":
			cmdInstall(os.Args[2:])
			return
		case "setup":
			cmdSetup(os.Args[2:])
			return
		case "uninstall":
			cmdUninstall(os.Args[2:])
			return
		case "apply":
			cmdApply(os.Args[2:])
			return
		case "root-helper":
			cmdRootHelper(os.Args[2:])
			return
		case "helper-refresh-build":
			cmdHelperRefreshBuild(os.Args[2:])
			return
		case "helper-bootstrap":
			cmdHelperBootstrap(os.Args[2:])
			return
		case "self-update-apply":
			cmdSelfUpdateApply(os.Args[2:])
			return
		case "self-update-enable":
			cmdSelfUpdateEnable(os.Args[2:])
			return
		case "self-update-disable":
			cmdSelfUpdateDisable(os.Args[2:])
			return
		}
	}

	registerAgentFlags(flag.CommandLine)
	flag.Parse()

	if flag.Lookup("version").Value.(flag.Getter).Get().(bool) {
		fmt.Printf("nurproxy-agent %s\n", version)
		os.Exit(0)
	}

	// Load config with priority: flags (only those set) > env > config file > defaults.
	cfg, err := agentconfig.Load(configFlags(flag.CommandLine))
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}
	// Before anything probes Caddy (the capability report at registration
	// lists its modules), so every lookup uses the configured binary.
	caddy.SetConfiguredBinary(cfg.CaddyBinary)

	// Mirror the agent log (and, when the bundled Caddy really runs, its output)
	// into rotating files under the data dir so the dashboard can tail them.
	own := setupOwnLogs(cfg.DataDir, !cfg.DryRun && cfg.ProxyMode != agentconfig.ProxyModeExisting)

	log.Printf("nurproxy-agent %s starting", version)
	log.Printf("  Orchestrator: %s", cfg.OrchestratorURL)
	log.Printf("  FQDN:         %s", cfg.FQDN)
	if cfg.Instance != "" {
		log.Printf("  Instance:     %s (reports only its own proxy config dir)", cfg.Instance)
	}
	log.Printf("  Data dir:     %s", cfg.DataDir)
	if msg := identityLeftBehind(cfg.DataDir, "/var/lib/nurproxy-agent", cfg.Instance); msg != "" {
		log.Printf("WARNING: %s", msg)
	}
	log.Printf("  API port:     %d", cfg.APIPort)
	log.Printf("  Caddy admin:  %d", cfg.CaddyAdminPort)
	if cfg.CaddyHTTPPort != 0 || cfg.CaddyHTTPSPort != 0 || cfg.CaddyListenHost != "" {
		log.Printf("  Caddy listen: host=%q http=%d https=%d (0 = default)", cfg.CaddyListenHost, cfg.CaddyHTTPPort, cfg.CaddyHTTPSPort)
	}
	log.Printf("  Proxy mode:   %s", cfg.ProxyMode)
	if cfg.DryRun {
		log.Printf("  DRY-RUN:      proxy simulated in-memory — no Caddy process, no :80/:443, no privileged file ops")
	}

	// Optional loopback-only pprof endpoint (NP_PPROF_ADDR, off by default).
	// Only the agent daemon gets one; the root helper and other subcommands
	// return before this point.
	if _, err := pprofserver.StartFromEnv(os.Getenv); err != nil {
		log.Fatalf("pprof: %v", err)
	}

	// Set up context with graceful shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Cancel ctx on the first SIGINT/SIGTERM, BEFORE the adoption wait. Without this
	// goroutine nothing cancels ctx during WaitForAdoption (which can block
	// indefinitely until the operator adopts the agent), so a Ctrl+C there would be
	// ignored and the "shutdown requested during adoption wait" branch in runAgent
	// would be unreachable. Starting the watcher here makes signals unblock the
	// wait — and every other ctx-bound operation — at any point in startup.
	go watchSignals(sigCh, cancel)

	runAgent(ctx, cfg, own)
}

// identityLeftBehind warns when the agent's identity sits in the old default
// data dir but not in the one now in use. NP_DATA_DIR used to be ignored
// unless -data-dir was passed too, so an agent whose env names another dir
// would otherwise register as a new one without a hint. A named instance
// never ran from the old default, which belongs to the default instance.
func identityLeftBehind(dataDir, oldDefault, instanceName string) string {
	if instanceName != "" || filepath.Clean(dataDir) == filepath.Clean(oldDefault) {
		return ""
	}
	if _, err := os.Stat(filepath.Join(dataDir, "agent-id")); err == nil {
		return ""
	}
	if _, err := os.Stat(filepath.Join(oldDefault, "agent-id")); err != nil {
		return ""
	}
	return fmt.Sprintf("data dir %s has no agent identity, but %s does; this agent will register as a new one. "+
		"If it ran from %s before, pass --data-dir %s or move the files", dataDir, oldDefault, oldDefault, oldDefault)
}

func helperManagedApplyEnabled(env runtimeenv.Env) bool {
	return env.OS == "linux" && !env.IsRoot
}

// effectiveCertDir is the directory the live proxy loads pushed certificates
// from: the root helper's certificate directory when an existing proxy is
// actually applied through a verified helper (helperActive), else the agent's
// own cert store (certDir). Until the helper is verified, or when it never
// runs (dry-run), the file backend installs into certDir.
func effectiveCertDir(mode string, helperActive bool, certDir string) string {
	if helperActive && mode == "existing" {
		return helperCertificateDir
	}
	return certDir
}

// reportedInstance is the instance name the heartbeat reports: "" for the
// default instance, however it was spelled.
func reportedInstance(name string) string {
	if instance.IsDefault(name) {
		return ""
	}
	return name
}

func recoveryRootsForBackend(info proxy.Info, dataDir string) []string {
	roots := make([]string, 0, 1+len(info.ManagedRoots))
	seen := make(map[string]struct{}, 1+len(info.ManagedRoots))
	appendRoot := func(root string) {
		if root == "" {
			return
		}
		if _, exists := seen[root]; exists {
			return
		}
		seen[root] = struct{}{}
		roots = append(roots, root)
	}
	appendRoot(dataDir)
	if len(info.ManagedRoots) == 0 {
		appendRoot(info.ConfigDir)
	} else {
		for _, root := range info.ManagedRoots {
			appendRoot(root)
		}
	}
	return roots
}

// watchSignals blocks until a signal arrives on sigCh, then calls cancel to begin
// graceful shutdown. It returns after the first signal (one cancel is enough —
// ctx is idempotently cancellable and the rest of shutdown is driven off
// ctx.Done()). Factored out of main so the signal→cancel wiring is unit-testable
// without spawning a process.
func watchSignals(sigCh <-chan os.Signal, cancel context.CancelFunc) {
	if _, ok := <-sigCh; ok {
		cancel()
	}
}

// diskCertScanner picks where the agent looks for adoptable certificates
// (#80) and whether the host proxy's vhosts are followed. A real agent scans
// certbot, acme.sh and the proxy config. A dry-run agent never reads the
// host's certificates: it scans only a simulated certbot directory in its data
// dir, populated for the names in NP_DRY_RUN_DISK_CERTS (comma-separated).
func diskCertScanner(cfg *agentconfig.Config) (certdiscover.Scanner, bool) {
	if !cfg.DryRun {
		s := certdiscover.Default()
		if cfg.Instance != "" {
			// A named instance shares the host with other operators: certbot
			// and acme.sh hold their certificates too (DEC-67). It only sees
			// the pairs its own vhosts reference.
			s = certdiscover.Scanner{}
		}
		// Vhosts NurProxy rendered reference the certificates it installed, per
		// FQDN and including copies of zone wildcard certs: under the data dir,
		// or the root helper's fixed certificate dir. Those are not candidates.
		s.Exclude = []string{helperCertificateDir}
		if dataDir, err := filepath.Abs(cfg.DataDir); err == nil && cfg.DataDir != "" {
			s.Exclude = append(s.Exclude, dataDir)
		}
		return s, true
	}
	names := strings.Split(os.Getenv("NP_DRY_RUN_DISK_CERTS"), ",")
	live, err := certdiscover.WriteSimulated(filepath.Join(cfg.DataDir, "dryrun-disk-certs"), names, time.Now())
	if err != nil {
		if strings.TrimSpace(os.Getenv("NP_DRY_RUN_DISK_CERTS")) != "" {
			log.Printf("WARNING: dry-run: cannot simulate on-disk certificates: %v", err)
		}
		return certdiscover.Scanner{}, false
	}
	log.Printf("Dry-run: simulating on-disk certificates for %s", os.Getenv("NP_DRY_RUN_DISK_CERTS"))
	return certdiscover.Scanner{CertbotLive: []string{live}, LiveSource: certdiscover.SourceDryRun}, false
}

// detectProxy runs read-only proxy detection and converts it to the shared wire
// model. It never mutates host state; a detection error is logged and reported
// as nil (the orchestrator keeps any prior value), never fatal.
func detectProxy(ctx context.Context, d interface {
	Detect(context.Context) (proxy.Detection, error)
}) (*proxy.Detection, *models.ProxyDetection) {
	det, err := d.Detect(ctx)
	if err != nil {
		log.Printf("Proxy detection failed: %v", err)
		return nil, nil
	}
	return &det, det.ToModel()
}

// toProxyPermissions maps the agent-side permcheck result + remediation into the
// shared model the heartbeat carries (§12). checked=false (built-in / admin-API
// backend) yields nil so the dashboard shows no permission block. It keeps the
// proxy package decoupled from shared/models: the conversion lives here, at the
// agent boundary that already speaks both.
func toProxyPermissions(res permcheck.Result, rem *permcheck.Remediation, dirs []string, checked bool, env runtimeenv.Env) *models.ProxyPermissions {
	if !checked {
		return nil
	}
	pp := &models.ProxyPermissions{
		Checked:     true,
		OK:          res.OK(),
		CanWrite:    res.CanWrite,
		CanReload:   res.CanReload,
		WriteError:  res.WriteError,
		ReloadError: res.ReloadError,
		Dirs:        dirs,
		RuntimeEnv:  toRuntimeEnv(env),
	}
	if rem != nil {
		mr := &models.Remediation{SudoersLine: rem.SudoersLine}
		for _, s := range rem.Steps {
			mr.Steps = append(mr.Steps, models.RemediationStep{Title: s.Title, Commands: s.Commands})
		}
		pp.Remediation = mr
	}
	return pp
}

// toRuntimeEnv maps the agent-side runtime inspection into the shared wire model
// carried alongside the permission report, so the dashboard can show how the
// agent is installed (and thereby why a given remediation applies).
func toRuntimeEnv(env runtimeenv.Env) *models.RuntimeEnv {
	return &models.RuntimeEnv{
		OS:         env.OS,
		Distro:     env.Distro,
		InitSystem: env.Init,
		Managed:    env.Managed,
		Unit:       env.Unit,
		Sandboxed:  env.Sandboxed,
		User:       env.User,
		IsRoot:     env.IsRoot,
	}
}

func runHardRecoveryControl(ctx context.Context, orchestratorURL, agentID, token, buildID string, coordinator *recovery.Coordinator, streamClient *stream.Client, stagingRoot string, loop *recoverycontrol.Loop) {
	remote, err := recoverycontrol.NewHTTP(orchestratorURL, agentID, token, nil)
	if err != nil {
		log.Printf("WARNING: privileged recovery control is unavailable: %v", err)
		return
	}
	var controller *recoverycontrol.Controller
	retry := time.NewTicker(30 * time.Second)
	defer retry.Stop()
	for controller == nil {
		pin, pinErr := remote.HelperPin(ctx)
		if pinErr == nil {
			client, clientErr := helperclient.New(agentID, buildID, pin)
			if clientErr == nil {
				_, clientErr = client.Hello(ctx)
			}
			if clientErr == nil {
				controller = recoverycontrol.New(client, remote)
				managedController, managedErr := recoverycontrol.NewManaged(client, remote, stagingRoot)
				if managedErr != nil {
					log.Printf("WARNING: ordinary privileged reconciliation is unavailable: %v", managedErr)
				} else {
					streamClient.WithManagedApply(managedController)
				}
				coordinator.SetPrivilegedRecoveryAvailable(true)
				log.Printf("Privileged recovery helper identity verified")
				break
			}
			pinErr = clientErr
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("Privileged recovery helper pending: %v", pinErr)
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
		}
	}
	loop.Run(ctx, func(ctx context.Context) bool {
		reconcileCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if err := controller.Reconcile(reconcileCtx, coordinator.ActiveDiagnostics()); err != nil && ctx.Err() == nil {
			log.Printf("WARNING: privileged recovery reconciliation failed: %v", err)
		}
		return controller.AwaitingConfirmation()
	})
}

// detectCapabilities probes the bundled Caddy backend's capability matrix (§8),
// including module probing (e.g. caddy-ratelimit). It builds a probe-only caddy
// backend over a mock client — Capabilities never touches the admin API, only the
// binary's module list — so it works before the Caddy subprocess starts. The
// result rides the agent-initiated register/heartbeat payloads.
func detectCapabilities() *models.ProxyCapabilities {
	b := caddybackend.New(caddy.NewMockClient())
	return b.Capabilities().ToModel()
}

// resolveCustomTemplate returns the custom engine's route template: the inline
// proxy_template if set, otherwise the contents of proxy_template_file. An error
// is returned when neither is configured or the file cannot be read; the caller
// surfaces it via health and the backend's New() then rejects the empty template
// (so a misconfigured custom engine fails loudly, never silently serves nothing).
func resolveCustomTemplate(cfg *agentconfig.Config) (string, error) {
	if strings.TrimSpace(cfg.ProxyTemplate) != "" {
		return cfg.ProxyTemplate, nil
	}
	if cfg.ProxyTemplateFile == "" {
		return "", fmt.Errorf("proxy_type=custom requires proxy_template or proxy_template_file")
	}
	data, err := os.ReadFile(cfg.ProxyTemplateFile)
	if err != nil {
		return "", fmt.Errorf("reading proxy_template_file %q: %w", cfg.ProxyTemplateFile, err)
	}
	return string(data), nil
}

// declaredCapsFromNames maps the operator's declared capability names (§8) onto a
// proxy.Capabilities. Reverse proxy is always implied. An empty list yields the
// safe default (reverse proxy + central TLS); a non-empty list is taken as the
// authoritative set the operator asserts their template supports. Unknown names
// are ignored.
func declaredCapsFromNames(names []string) *proxy.Capabilities {
	c := proxy.Capabilities{ReverseProxy: true, CentralTLS: true}
	if len(names) == 0 {
		return &c
	}
	c.CentralTLS = false // an explicit declaration replaces the default set
	for _, n := range names {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "websocket":
			c.WebSocket = true
		case "force_https", "forcehttps":
			c.ForceHTTPS = true
		case "custom_headers", "customheaders":
			c.CustomHeaders = true
		case "path_rewrite", "pathrewrite":
			c.PathRewrite = true
		case "basic_auth", "basicauth":
			c.BasicAuth = true
		case "ip_filter", "ipfilter":
			c.IPFilter = true
		case "rate_limit", "ratelimit":
			c.RateLimit = true
		case "central_tls", "centraltls":
			c.CentralTLS = true
		case "access_log", "accesslog":
			c.AccessLog = true
		case "error_log_level", "errorloglevel":
			c.ErrorLogLevel = true
		case "path_routes", "pathroutes":
			c.PathRoutes = true
		}
	}
	return &c
}

// disabledFeatures parses NP_AGENT_FEATURES_DISABLE, a comma-separated list
// of models.AgentFeature* this agent must not announce or use. It exists so
// tests can run a new agent as one that predates a feature.
func disabledFeatures(v string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out[f] = true
		}
	}
	return out
}

func withoutFeatures(features []string, disabled map[string]bool) []string {
	kept := make([]string, 0, len(features))
	for _, f := range features {
		if !disabled[f] {
			kept = append(kept, f)
		}
	}
	return kept
}

// dropPushFile is NP_DRY_RUN_DROP_PUSH_FILE for a dry-run agent: while that
// file exists the agent drops the next desired-state push and removes it, so
// sandbox tests can lose a push on purpose.
func dropPushFile(dryRun bool) string {
	if !dryRun {
		return ""
	}
	return strings.TrimSpace(os.Getenv("NP_DRY_RUN_DROP_PUSH_FILE"))
}
