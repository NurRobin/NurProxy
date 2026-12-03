package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/adoption"
	"github.com/NurRobin/NurProxy/internal/agent/api"
	"github.com/NurRobin/NurProxy/internal/agent/backendprobe"
	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/ddns"
	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/helperclient"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/apache" // registers the apache backend in the proxy registry
	caddybackend "github.com/NurRobin/NurProxy/internal/agent/proxy/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/generic" // registers the custom (template) backend in the proxy registry
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"   // registers the nginx backend in the proxy registry
	"github.com/NurRobin/NurProxy/internal/agent/proxy/permcheck"
	"github.com/NurRobin/NurProxy/internal/agent/proxywatch"
	"github.com/NurRobin/NurProxy/internal/agent/reachprobe"
	"github.com/NurRobin/NurProxy/internal/agent/recovery"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/agent/runtimeenv"
	"github.com/NurRobin/NurProxy/internal/agent/selfupdate"

	"github.com/NurRobin/NurProxy/internal/agent/stream"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/logging"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/pprofserver"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

var version = "dev"

// heartbeatInterval is how often the agent dials home. It is kept comfortably
// below the orchestrator's agent_offline_timeout (default 90s) so a single
// missed beat never flaps the agent offline.
const heartbeatInterval = 30 * time.Second

// helperCertificateDir is where the root helper materializes certificates for
// managed vhosts.
const helperCertificateDir = "/var/lib/nurproxy-agent/certs"

var (
	orchestratorURL = flag.String("orchestrator", "", "Orchestrator URL (required)")
	fqdn            = flag.String("fqdn", "", "Agent FQDN (required)")
	dataDir         = flag.String("data-dir", "/var/lib/nurproxy-agent", "Data directory")
	apiPort         = flag.Int("api-port", 8780, "Agent API port")
	apiBind         = flag.String("api-bind", "", "Agent API bind address (default 127.0.0.1; widen only if the orchestrator must reach this agent inbound)")
	caddyAdminPort  = flag.Int("caddy-admin-port", 2019, "Caddy admin API port (localhost)")
	caddyHTTPPort   = flag.Int("caddy-http-port", 0, "Port the bundled Caddy serves plain HTTP on (default 80)")
	caddyHTTPSPort  = flag.Int("caddy-https-port", 0, "Port the bundled Caddy serves HTTPS on (default 443)")
	caddyListenHost = flag.String("caddy-listen-host", "", "Address the bundled Caddy's HTTP/HTTPS listeners bind (default all interfaces)")
	showVersion     = flag.Bool("version", false, "Print version and exit")
	dryRun          = flag.Bool("dry-run", false, "Sandbox mode: simulate the proxy in-memory (no Caddy process, no :80/:443, unprivileged)")

	// Proxy backend config (§9). Empty = autodetect / OS default; proxy-mode
	// defaults to built-in (bundled Caddy). These are also settable via env
	// (NP_PROXY_*) and the agent.yaml config file.
	proxyMode      = flag.String("proxy-mode", "", "Proxy mode: built-in (default) | existing")
	proxyType      = flag.String("proxy-type", "", "Existing proxy type: caddy | nginx | apache")
	proxyBinary    = flag.String("proxy-binary", "", "Override detected proxy binary path")
	proxyConfigDir = flag.String("proxy-config-dir", "", "Override detected proxy config directory")
	proxyReloadCmd = flag.String("proxy-reload-cmd", "", "Override proxy reload command")
	proxyTestCmd   = flag.String("proxy-test-cmd", "", "Override proxy config-test command")
	proxyLogPaths  = flag.String("proxy-log-paths", "", "Comma-separated proxy log paths to surface")
	proxyService   = flag.String("proxy-service", "", "Service unit (systemd/openrc/launchd) for reloads")
)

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

	flag.Parse()

	if *showVersion {
		fmt.Printf("nurproxy-agent %s\n", version)
		os.Exit(0)
	}

	// Load config with priority: flags > env > config file > defaults.
	cfg, err := agentconfig.Load(agentconfig.Flags{
		Orchestrator:    *orchestratorURL,
		FQDN:            *fqdn,
		DataDir:         *dataDir,
		APIPort:         *apiPort,
		APIBind:         *apiBind,
		CaddyPort:       *caddyAdminPort,
		CaddyHTTPPort:   *caddyHTTPPort,
		CaddyHTTPSPort:  *caddyHTTPSPort,
		CaddyListenHost: *caddyListenHost,
		ProxyMode:       *proxyMode,
		ProxyType:       *proxyType,
		ProxyBinary:     *proxyBinary,
		ProxyConfigDir:  *proxyConfigDir,
		ProxyReloadCmd:  *proxyReloadCmd,
		ProxyTestCmd:    *proxyTestCmd,
		ProxyLogPaths:   *proxyLogPaths,
		ProxyService:    *proxyService,
		DryRun:          *dryRun,
	})
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	// Mirror the agent log (and, when the bundled Caddy really runs, its output)
	// into rotating files under the data dir so the dashboard can tail them.
	own := setupOwnLogs(cfg.DataDir, !cfg.DryRun && cfg.ProxyMode != agentconfig.ProxyModeExisting)

	log.Printf("nurproxy-agent %s starting", version)
	log.Printf("  Orchestrator: %s", cfg.OrchestratorURL)
	log.Printf("  FQDN:         %s", cfg.FQDN)
	log.Printf("  Data dir:     %s", cfg.DataDir)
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
	// ignored and the "shutdown requested during adoption wait" branch below would be
	// unreachable. Starting the watcher here makes signals unblock the wait — and
	// every other ctx-bound operation — at any point in startup. The bottom of main
	// then simply waits on <-ctx.Done().
	go watchSignals(sigCh, cancel)

	// Step 1: Adoption flow.
	mgr, err := adoption.New(cfg.OrchestratorURL, cfg.FQDN, cfg.DataDir, cfg.APIPort)
	if err != nil {
		cancel()
		log.Fatalf("Failed to initialize adoption manager: %v", err)
	}

	mgr.SetVersion(version)
	ipFile := dryRunPublicIPFile(cfg.DryRun)
	if ipFile != nil {
		log.Printf("dry-run: public addresses come from %s", ipFile.path)
		mgr.WithIPDetectors(ipFile.lookup4, ipFile.lookup6)
	}

	// Phase 0 (§13.0, §2.1, §9): read-only proxy detection. This manages nothing,
	// writes no files, and does not touch the running Caddy path; it only reports
	// which proxy is installed (+ version/paths) and which process holds :80/:443.
	// The result rides the agent-initiated adoption + heartbeat payloads (the
	// agent always dials out; the orchestrator never probes it inbound).
	// newDetector applies the operator's proxy-config-dir override (empty = §9
	// OS default) and the certificate scan (#80) to every detection run.
	certScanner, certConfigRefs := diskCertScanner(cfg)
	newDetector := func() *proxy.Detector {
		return proxy.NewDetector().WithConfigDir(cfg.ProxyConfigDir).WithCertScanner(certScanner, certConfigRefs)
	}
	rawDetection, detection := detectProxy(ctx, newDetector())
	detection = withOwnLogPaths(detection, own.paths())
	if detection != nil {
		log.Printf("Proxy detection: installed=%t kind=%q version=%q config_dir=%q",
			detection.Installed, detection.Kind, detection.Version, detection.ConfigDir)
		for _, c := range detection.PortConflicts {
			log.Printf("Proxy detection: :%d held by %q (pid %d)", c.Port, c.Process, c.PID)
		}
	}
	mgr.SetDetection(detection)

	// Report the backend capability matrix (§8) at registration. For the built-in
	// Caddy this includes module probing (is caddy-ratelimit compiled in?); the
	// probe reads the caddy binary's module list, so it works before the Caddy
	// subprocess is started. Capabilities are refreshed on every heartbeat too.
	capabilities := detectCapabilities()
	if capabilities != nil {
		log.Printf("Proxy capabilities: rate_limit=%t central_tls=%t",
			capabilities.RateLimit, capabilities.CentralTLS)
	}
	mgr.SetCapabilities(capabilities)

	log.Printf("Agent ID: %s", mgr.AgentID())
	// Log a non-reversible fingerprint, never token material: logs are routinely
	// shipped/shared, and the full token lives in the agent state file anyway.
	log.Printf("Agent Token: sha256:%s… (full token in the agent state file)", auth.HashToken(mgr.Token())[:12])

	// Record runtime facts so `nurproxy-agent apply <code>` works zero-arg on this
	// host (§19): the CLI resolves orchestrator/api-port/agent-id from here without
	// re-deriving identity. Non-destructive and non-fatal — a write failure just
	// means the operator passes the flags explicitly.
	if err := agentconfig.SaveRuntimeInfo(cfg.DataDir, agentconfig.RuntimeInfo{
		OrchestratorURL: cfg.OrchestratorURL,
		FQDN:            cfg.FQDN,
		APIPort:         cfg.APIPort,
		AgentID:         mgr.AgentID(),
	}); err != nil {
		log.Printf("WARNING: could not write runtime.json: %v (the apply CLI will need explicit flags)", err)
	}

	if err := mgr.RegisterIfUnknown(ctx); errors.Is(err, adoption.ErrAlreadyRegistered) {
		log.Printf("Agent already registered with the orchestrator")
	} else if err != nil {
		log.Printf("Registration failed (orchestrator may be unavailable): %v", err)
		log.Printf("Continuing anyway — registration is retried while waiting for adoption")
	}

	if err := mgr.WaitForAdoption(ctx); err != nil {
		if ctx.Err() != nil {
			log.Printf("Shutdown requested during adoption wait")
			os.Exit(0)
		}
		log.Fatalf("Adoption failed: %v", err)
	}

	// Shared health state: the agent reports problems to the dashboard instead of
	// dying on them. A failure to run the local proxy (e.g. ports 80/443 already
	// taken by nginx) must NOT stop the agent from connecting and explaining why.
	hs := health.New()

	// In existing mode the host's nginx/apache owns :80/:443, so the bundled Caddy
	// must not run — starting it only spawns a subprocess that fails to bind those
	// ports and logs a spurious "permission denied" error. The Holder is switched
	// onto the file backend below; Caddy stays dormant.
	existingMode := cfg.ProxyMode == agentconfig.ProxyModeExisting

	// Step 2: Start Caddy subprocess (built-in mode only). Failures are reported,
	// not fatal. Dry-run skips it entirely: the proxy is simulated in-memory, so no
	// subprocess is spawned and :80/:443 are never bound (runs unprivileged).
	caddyProc := caddy.NewProcess(cfg.CaddyAdminPort)
	if own.proxyOut != nil {
		caddyProc.WithLogOutput(own.proxyOut)
	}
	if cfg.DryRun {
		log.Printf("Dry-run: not starting the bundled Caddy (proxy simulated in-memory)")
	} else if existingMode {
		log.Printf("Existing mode: not starting the bundled Caddy (the host proxy owns :80/:443)")
	} else if err := caddyProc.Start(ctx); err != nil {
		log.Printf("WARNING: failed to start Caddy: %v (continuing — agent stays connected)", err)
		hs.SetCaddyRunning(false)
		hs.SetError(fmt.Sprintf("failed to start Caddy: %v", err))
	}

	// Create Caddy client. Use the in-memory mock in dry-run (intentional sandbox),
	// or whenever there is no live Caddy process to talk to (binary missing, or
	// Start failed above). The mock records routes/config in memory; Render still
	// runs for real, so the rendered artifacts match production built-in Caddy.
	var caddyClient *caddy.Client
	if cfg.DryRun || caddyProc.IsMock() || !caddyProc.Running() {
		caddyClient = caddy.NewMockClient()
		if cfg.DryRun {
			// The simulated proxy serves from the start; reporting it as stopped
			// would show every sandbox domain as down until the first apply.
			hs.SetCaddyRunning(true)
			hs.SetError("")
		} else if caddyProc.IsMock() {
			hs.SetCaddyRunning(false)
			hs.SetError("Caddy binary not found — no local reverse proxy (install caddy on this host)")
		}
	} else {
		caddyClient = caddy.NewClient(cfg.CaddyAdminPort)
	}
	caddyClient.WithListen(cfg.CaddyListenHost, cfg.CaddyHTTPPort, cfg.CaddyHTTPSPort)
	// Dry-run stand-in for the Caddy process (see simulatedProxy). While it is
	// "stopped", the mock client refuses to create its server, as a real Caddy
	// without its ports would.
	simProxy := newSimulatedProxy()
	if cfg.DryRun {
		caddyClient.WithMockGate(simProxy.gate)
	}

	// Drive the bundled Caddy through the proxy.Proxy interface: the agent
	// reconciles routes via the admin-API caddy backend (§5) instead of the raw
	// admin client. Behavior is byte-for-byte unchanged — the backend wraps the
	// same client (real or mock) and issues the same admin-API calls.
	caddyBackend := caddybackend.New(caddyClient)
	// Custom error pages are files under the data dir, which the Caddy child
	// process (same user) reads; the HTML never enters the Caddy config. The
	// directory is not the root helper's errorpages/, which sits in the same
	// parent on a default install, so switching between Caddy and a
	// helper-managed nginx or Apache never shares a directory between owners.
	var errorPageDir string
	if cfg.DataDir != "" {
		errorPageDir = filepath.Join(cfg.DataDir, proxy.BuiltinErrorPageDirName)
		caddyBackend.WithErrorPageDir(errorPageDir)
	}

	// Central TLS (§7): attach a cert store so InstallCerts can write
	// orchestrator-issued bundles to disk, encrypting private keys at rest with an
	// agent-local AES-256 key. Certs ride the agent-initiated stream (no inbound,
	// invariant #2) and are installed BEFORE the referencing config is applied
	// (preflight ordering). A failure to provision the at-rest key is non-fatal: the
	// agent stays connected and the built-in Caddy can self-ACME as the fallback.
	// Compute the cert store dir + at-rest key explicitly (rather than hiding them
	// in a constructor) so the SAME dir+key can also be handed to a hot-switched
	// file backend (nginx/apache) via ReconfigureDeps — otherwise an existing-mode
	// agent would have no cert store and drop every central TLS listener (§7).
	var certDir string
	var certKey []byte
	if cfg.DataDir != "" {
		certDir = filepath.Join(cfg.DataDir, "certs")
		// Absolutize: a file backend embeds this path in the generated config as
		// ssl_certificate / SSLCertificateFile, and nginx/apache resolve a RELATIVE
		// path against their own prefix (e.g. /etc/nginx) — so a relative data-dir
		// would point the proxy at /etc/nginx/<data-dir>/... and fail to load the
		// cert. The bundled Caddy is unaffected, but the path must be absolute for
		// the file backends.
		if abs, err := filepath.Abs(certDir); err == nil {
			certDir = abs
		}
		if k, err := crypto.LoadOrGenerateKey(filepath.Join(cfg.DataDir, "cert.key")); err != nil {
			log.Printf("WARNING: could not provision at-rest cert key: %v (cert keys will be stored unencrypted)", err)
		} else {
			certKey = k
		}
	}
	var certStore *certstore.Store
	if certDir != "" {
		certStore = certstore.New(certDir, certKey)
	}
	if certStore != nil {
		caddyBackend.WithCertStore(certStore)
	}

	// Wrap the bundled caddy backend in the mutable, mutex-guarded Holder (§19).
	// The stream, the local agent API, and the heartbeat all consult the Holder
	// instead of the fixed caddy backend, so the agent can hot-switch built-in ↔
	// existing with no process restart. While nobody calls Reconfigure the Holder
	// forwards every call to this same caddy backend, so the built-in path stays
	// byte-for-byte identical (invariant #1).
	holder := proxy.NewHolder(caddyBackend, string(cfg.ProxyMode)).
		// Allow the operator's local custom-engine command binaries past cmdguard
		// (§9). Empty for the native engines, so the built-in allow-list still
		// governs every network-supplied override.
		WithAllowedCommands(cfg.ProxyAllowedCommands)
	// Guard the invariant: the bundled caddy backend must satisfy the admin-API
	// primitives the Holder forwards, so wrapping it in the Holder is a transparent
	// pass-through (not a silent no-op). This is a compile-time check via the
	// concrete type; if a future caddy refactor drops one of these methods the build
	// fails here rather than the route path silently going dead.
	var _ interface {
		EnsureServer(context.Context) error
		ClearRoutes(context.Context) error
		RemoveRoute(context.Context, string) error
	} = caddyBackend

	// Ensure the HTTP server exists in Caddy (built-in mode only). A bind failure
	// here is the classic "ports 80/443 already in use" case — report it clearly
	// and keep running. In existing mode the bundled Caddy is dormant, so binding
	// the ports would only fail against the host proxy; skip it entirely.
	if cfg.DryRun {
		// Dry-run: nothing binds. The mock backend ensures its virtual server when
		// the stream applies routes; report the simulated proxy as running (unless
		// the sandbox asked for a proxy that fails to start first).
		hs.SetCaddyRunning(simProxy.Running())
		hs.SetError("")
	} else if existingMode {
		hs.SetCaddyRunning(false)
	} else if err := caddyBackend.EnsureServer(ctx); err != nil {
		log.Printf("WARNING: Caddy could not start its HTTP server: %v", err)
		hs.SetCaddyRunning(false)
		hs.SetError(fmt.Sprintf("Caddy could not bind :80/:443 — are the ports already in use (nginx/apache)? %v", err))
	} else if !caddyProc.IsMock() && caddyProc.Running() {
		// Real Caddy is serving — healthy.
		hs.SetCaddyRunning(true)
		hs.SetError("")
	}

	// Step 3: Start Agent API server (non-fatal: a bind failure is reported via
	// health and the agent keeps heartbeating).
	api.SetVersion(version)
	apiServer := api.New(cfg.APIPort, holder, mgr.Token()).WithBind(cfg.APIBind)
	apiServer.SetHealth(hs)

	// Wire the hot-switch endpoint (§19): POST /admin/reconfigure drives the Holder.
	// The deps let the Holder act without importing concrete agent packages — a
	// health setter, a closure to stop the bundled Caddy subprocess when leaving
	// built-in, the agent's OS user for the least-privilege remediation, and a
	// factory to rebuild the bundled caddy backend on a switch back to built-in.
	// Inspect HOW the agent runs (OS/distro, service manager, root, sandbox) once.
	// This selects which remediation the §12 probe surfaces — a root agent under a
	// systemd sandbox needs a ReadWritePaths drop-in, an unprivileged one needs
	// group ownership + scoped sudoers — for both the hot-switch and the heartbeat,
	// and is reported to the dashboard as context behind the fix.
	env := runtimeenv.Detect()
	reconfigureDeps := proxy.ReconfigureDeps{
		Health:             hs,
		StopCaddy:          caddyProc.Stop,
		Env:                env,
		HelperManagedApply: helperManagedApplyEnabled(env),
		CertDir:            certDir,
		CertKey:            certKey,
		Detection:          rawDetection,
		CaddyFactory: func() proxy.Proxy {
			b := caddybackend.New(caddy.NewClient(cfg.CaddyAdminPort).
				WithListen(cfg.CaddyListenHost, cfg.CaddyHTTPPort, cfg.CaddyHTTPSPort))
			if certStore != nil {
				b.WithCertStore(certStore)
			}
			if errorPageDir != "" {
				b.WithErrorPageDir(errorPageDir)
			}
			return b
		},
	}
	apiServer.SetReconfigurer(holder, reconfigureDeps)
	if err := apiServer.Start(ctx); err != nil {
		log.Printf("WARNING: failed to start agent API server: %v", err)
		hs.SetError(fmt.Sprintf("failed to start agent API server: %v", err))
	}

	// Step 3b: honor a persisted Existing mode at startup (§19). agent.yaml may say
	// the agent manages a host-installed nginx/apache (e.g. after a prior hot-switch
	// or a fresh existing-mode install). The bundled Caddy was wrapped above purely
	// as the Holder's seed; here we drive the SAME hot-switch path the live
	// reconfigure uses to swap the Holder onto the existing backend, stop the bundled
	// Caddy so the host proxy owns :80/:443, and run the §12 permission probe. Doing
	// it through Reconfigure (not a standalone probe) means a restart lands in the
	// exact same live state as a §19 apply — the Holder reports mode "existing" on
	// the next beat instead of silently reverting to built-in. Fail-soft: a missing
	// grant is reported via health, never crashes. Built-in mode skips this entirely.
	if existingMode {
		req := proxy.ReconfigureRequest{
			Mode:      "existing",
			Type:      cfg.ProxyType,
			ConfigDir: cfg.ProxyConfigDir,
			Binary:    cfg.ProxyBinary,
			ReloadCmd: cfg.ProxyReloadCmd,
			TestCmd:   cfg.ProxyTestCmd,
			Service:   cfg.ProxyService,
			LogPaths:  cfg.ProxyLogPaths,
		}
		// Custom engine (§9): resolve the operator's template (inline or file) and
		// declared capabilities locally, then drive the same hot-switch path. These
		// are set only here (local startup), never by the network handlers — custom
		// engines stay local-only.
		if cfg.ProxyType == string(proxy.KindCustom) {
			tmpl, terr := resolveCustomTemplate(cfg)
			if terr != nil {
				log.Printf("WARNING: custom proxy: %v", terr)
				hs.SetError(fmt.Sprintf("custom proxy: %v", terr))
			}
			req.Template = tmpl
			req.FileExt = cfg.ProxyFileExt
			req.DeclaredCaps = declaredCapsFromNames(cfg.ProxyCaps)
		}
		res := holder.Reconfigure(ctx, req, reconfigureDeps)
		log.Printf("Existing mode honored at startup: %s", res.Message)
	}

	// Step 4: Create the push stream client. The agent dials out and holds it
	// open; the orchestrator pushes the desired route set down it the instant it
	// changes — no inbound reachability required. The client also tracks the
	// artifacts it has applied so the heartbeat can report their checksums for
	// drift detection (§11).
	disabled := disabledFeatures(os.Getenv("NP_AGENT_FEATURES_DISABLE"))
	streamClient := stream.New(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), holder, hs).
		WithRevisions(!disabled[models.AgentFeatureDesiredRevision]).
		WithDropPushFile(dropPushFile(cfg.DryRun)).
		WithLogPaths(append(append([]string(nil), cfg.ProxyLogPaths...), own.paths()...)).
		WithCertStore(certStore).
		WithCertLoader(func(fingerprint string) (*certdiscover.Bundle, error) {
			s, _ := newDetector().CertScanner()
			return s.Load(fingerprint)
		})

	// Self-update (#73): operator-requested upgrades arrive on the stream. The
	// agent downloads and verifies the release and hands it to the privileged
	// applier; Watch relays the applier's verdict, HeartbeatOK writes the health
	// proof after a restart into a new binary.
	updater, updaterErr := selfupdate.NewAgent(version, cfg.DataDir, env, cfg.DryRun, selfupdate.HTTPReporter{
		OrchestratorURL: cfg.OrchestratorURL, AgentID: mgr.AgentID(), Token: mgr.Token(),
	})
	if updaterErr != nil {
		log.Printf("WARNING: self-update unavailable: %v", updaterErr)
	} else {
		updater.Fetcher = selfupdate.Fetcher{BaseURL: cfg.UpdateMirror}
		if cfg.DryRun {
			updater.DryRunFail = os.Getenv("NP_DRY_RUN_UPDATE_FAIL")
		}
		streamClient.WithUpgrades(updater)
		go updater.Watch(ctx)
	}

	// Recovery is optional at startup and fail-closed: if durable storage or path
	// guards cannot be established, the agent keeps reconciling normally but does
	// not advertise or execute automatic repairs.
	var recoveryCoordinator *recovery.Coordinator
	startHardRecovery := false
	var recoverySnapshots *recovery.SnapshotStore
	var recoveryBreaker *recovery.Breaker
	recoveryReporter := recovery.NewBoundedReporter(256, recovery.NewHTTPReportSender(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), nil))
	if snapshots, snapshotErr := recovery.NewSnapshotStore(cfg.DataDir); snapshotErr != nil {
		log.Printf("WARNING: safe recovery snapshots unavailable: %v", snapshotErr)
	} else if breaker, breakerErr := recovery.NewPersistentBreaker(cfg.DataDir); breakerErr != nil {
		_ = snapshots.Close()
		log.Printf("WARNING: safe recovery breaker unavailable: %v", breakerErr)
	} else {
		info := holder.Info()
		roots := recoveryRootsForBackend(info, cfg.DataDir)
		guard, guardErr := recovery.NewPathGuard(roots...)
		if guardErr != nil {
			_ = snapshots.Close()
			_ = breaker.Close()
			log.Printf("WARNING: safe recovery path guard unavailable: %v", guardErr)
		} else {
			recoverySnapshots, recoveryBreaker = snapshots, breaker
			recoveryCoordinator = recovery.NewCoordinator(mgr.AgentID(), holder, snapshots, breaker, recoveryReporter, guard, nil)
			recoveryCoordinator.SetContext(recovery.Context{AgentID: mgr.AgentID(), ProxyInfo: info, ManagedRoots: roots, AgentDataRoot: cfg.DataDir})
			if pruneErr := snapshots.Prune(time.Now().UTC()); pruneErr != nil {
				log.Printf("WARNING: recovery snapshot retention failed: %v", pruneErr)
			}
			if operationIDs, listErr := snapshots.ActiveOperationIDs(); listErr != nil {
				log.Printf("WARNING: interrupted recovery operations could not be enumerated safely: %v", listErr)
			} else {
				for _, operationID := range operationIDs {
					if report, recoverErr := recoveryCoordinator.Recover(ctx, operationID); recoverErr != nil {
						log.Printf("WARNING: recovery operation %s restart failed in state %s: %v", operationID, report.State, recoverErr)
					} else {
						log.Printf("Recovered interrupted operation %s as %s", operationID, report.State)
					}
				}
			}
			capability := recoveryCoordinator.Capability()
			recoveryReporter.Enqueue(proxymodel.RecoveryReport{Capability: &capability})
			streamClient.WithRecovery(recoveryCoordinator)
			go recoveryReporter.Run(ctx)
			startHardRecovery = existingMode && !cfg.DryRun
		}
	}

	// In existing mode, report the host config the agent can READ into the central
	// store (§17 "adoption reads all files") so it shows under Config immediately —
	// even before any domain is applied, and crucially even when the agent lacks
	// reload permission. Reading is independent of reloading: a limited-permission
	// agent is degraded (can't push changes live) but its config is still visible.
	// One-shot at startup, best-effort: a read/report failure is logged, never fatal
	// (mirrors the never-die-on-host-problems posture). Built-in Caddy reports its
	// config through the normal apply path, so this is scoped to existing mode.
	if holder.Mode() == "existing" {
		if arts, rerr := holder.Current().ReadManaged(ctx); rerr != nil {
			if reconfigureDeps.HelperManagedApply {
				log.Printf("Direct adopted-config read unavailable at the privilege boundary; verified helper receipts attest managed artifacts: %v", rerr)
			} else {
				log.Printf("WARNING: could not read existing config for the central store: %v", rerr)
			}
		} else if perr := streamClient.ReportAdopted(ctx, cfg.FQDN, cfg.ProxyType, arts); perr != nil {
			log.Printf("WARNING: could not report existing config to the central store: %v", perr)
		} else if len(arts) > 0 {
			log.Printf("Reported %d existing config artifact(s) to the central store", len(arts))
		}
	}

	// Step 5: Start heartbeat loop. It carries the health snapshot so the
	// dashboard always sees the agent and any problems it's reporting.
	hb := ddns.New(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), version, beatInterval(cfg.DryRun), hs.Snapshot)
	features := []string{models.AgentFeatureBackendProbes, models.AgentFeatureProxyRestart, models.AgentFeatureDetectNow, models.AgentFeatureDesiredRevision, models.AgentFeatureIPRefresh}
	// "ip_refresh": the orchestrator saw this agent from another public
	// address; look it up again and report it now.
	streamClient.WithIPRefresh(hb.Refresh)
	// "reach_probe": the orchestrator checks from outside whether this edge
	// answers on 80/443; the built-in Caddy serves a one-time answer for it.
	reach := reachprobe.New(ctx, holder, reachprobe.HTTPReporter(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token()),
		func() (int, int) { return caddyPorts(cfg) })
	if cfg.DryRun {
		sim, serr := reachprobe.ParseSimulation(os.Getenv("NP_DRY_RUN_REACH"))
		if serr != nil {
			log.Printf("WARNING: %v", serr)
		} else if sim != nil {
			log.Printf("Dry-run: simulating reachability %s", os.Getenv("NP_DRY_RUN_REACH"))
		}
		reach.WithSimulation(sim)
	}
	streamClient.WithReachProbe(reach.Handle, reach.Reinstall)
	features = append(features, models.AgentFeatureReachProbe)
	// "reach_probe_run": check another agent from this network, so the
	// orchestrator gets a view from outside that edge's network.
	if !cfg.NoReachProber && !disabled[models.AgentFeatureReachProber] {
		prober := reachprobe.NewProber(ctx, reachprobe.HTTPRunReporter(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token()), cfg.DryRun)
		streamClient.WithReachProbeRun(prober.Handle)
		features = append(features, models.AgentFeatureReachProber)
	}
	if ipFile != nil {
		hb.SetIPLookup(ipFile.lookup4, ipFile.lookup6)
		go ipFile.watch(ctx, 500*time.Millisecond, hb.Refresh)
	}
	// Detection is cached per part, so host changes (e.g. a previously
	// conflicting proxy releasing :443) show up within minutes; the port check
	// runs on every beat while the built-in proxy is down. "detect_now" from
	// the dashboard refreshes it at once.
	detector := proxy.NewCachedDetector(newDetector(), func() bool {
		running, _ := hs.Snapshot()
		return !running && holder.Mode() != "existing"
	})
	hb.SetDetectionFn(func() *models.ProxyDetection {
		_, m := detectProxy(ctx, detector)
		return withOwnLogPaths(m, own.paths())
	})
	permissions := newPermissionCache(permissionOKEvery)
	streamClient.WithDetectNow(func() {
		detector.Invalidate()
		permissions.invalidate()
		hb.Kick()
	})
	// Re-report the capability matrix on each beat so module changes (e.g.
	// caddy-ratelimit installed later) propagate. The probe reuses the same caddy
	// backend the agent reconciles through, so the report matches what Render emits.
	hb.SetCapabilitiesFn(func() *models.ProxyCapabilities { return holder.Current().Capabilities().ToModel() })
	// Report the agent's current live proxy mode each beat (§19) so the dashboard
	// reflects a hot-switch (or this persisted-existing startup) instead of
	// assuming built-in.
	hb.SetModeFn(holder.Mode)
	// Report the §12 permission self-test each beat (existing mode only),
	// structured: which grant is missing (config-dir write / service reload) and
	// the targeted remediation. A failing probe re-runs every beat, so granting
	// the right clears the dashboard warning on its own — no restart; a passing
	// one is reused for permissionOKEvery. osUser names the grant commands.
	// Built-in mode reports nothing (checked=false → nil).
	hb.SetPermissionsFn(func() *models.ProxyPermissions {
		if reconfigureDeps.HelperManagedApply && holder.Mode() == "existing" {
			return nil
		}
		be := holder.Current()
		key := holder.Mode() + "\x00" + string(be.Info().Kind)
		p := permissions.get(key, func() permissionResult {
			res, rem, dirs, checked := holder.ProbePermissions(ctx, env)
			return permissionResult{res: res, rem: rem, dirs: dirs, checked: checked}
		})
		res, rem, dirs, checked := p.res, p.rem, p.dirs, p.checked
		if checked {
			// Keep health/last_error in sync with the live probe so the stale startup
			// blob clears the moment the operator grants the right — the structured
			// report below is the dashboard's primary surface, this just stops the
			// generic error channel from lagging behind it.
			hs.SetError(res.HealthError())
		}
		return toProxyPermissions(res, rem, dirs, checked, env)
	})
	// Report each managed artifact's checksum so the orchestrator detects drift
	// (on-disk/live != accepted state, §11) without ever probing the agent inbound.
	hb.SetArtifactChecksumsFn(streamClient.ManagedChecksums)
	// The revision last applied cleanly, and a resync request when certificate
	// or config files went missing, so the orchestrator pushes only on change.
	hb.SetSyncStateFn(func() ddns.SyncReport {
		st := streamClient.SyncState()
		return ddns.SyncReport{AppliedRevision: st.AppliedRevision, Resync: st.Resync, ResyncReason: st.ResyncReason}
	})
	if updater != nil {
		hb.SetVersionFn(updater.CurrentVersion)
		hb.SetSelfUpdateFn(func() *models.SelfUpdateStatus { status := updater.Status(); return &status })
		hb.SetOnSuccess(updater.HeartbeatOK)
		updater.AfterSimulatedRestart = hb.Kick
	}
	if recoveryCoordinator != nil {
		hb.SetRecoveryCapabilityFn(func() *recoverymodel.Capability { capability := recoveryCoordinator.Capability(); return &capability })
		hb.SetRecoveryPolicyFn(recoveryCoordinator.SetPolicy)
	}
	if startHardRecovery {
		loop := recoverycontrol.NewLoop(func() bool { return hb.OrchestratorSupports(models.AgentFeatureRecoveryWake) })
		streamClient.WithRecoveryWake(loop.Wake).OnConnect(loop.Wake)
		recoveryCoordinator.OnDiagnostics(recoverycontrol.WakeOnHardChange(loop.Wake))
		features = append(features, models.AgentFeatureRecoveryWake)
		go runHardRecoveryControl(ctx, cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), version, recoveryCoordinator, streamClient, recoverycontrol.DefaultStagingRoot, loop)
	}

	// Backend checks: the orchestrator names the server:port pairs its domains
	// use in the heartbeat answer; the prober connects to each from here and the
	// next beat carries the results. A result that flips is sent at once.
	prober := backendprobe.New(backendDialer(cfg.DryRun))
	prober.OnChange(hb.Kick)
	hb.SetBackendProbes(prober.Snapshot, prober.SetTargets)
	go prober.Run(ctx, probeInterval(cfg.DryRun))

	// Keep the built-in proxy running: a failed or exited Caddy is started
	// again with a growing pause, and the routes are put back on it. Existing
	// mode has no bundled proxy to supervise (Active is false there).
	var supervised proxywatch.Process = &supervisedCaddy{proc: caddyProc, client: caddyClient, adminPort: cfg.CaddyAdminPort}
	if cfg.DryRun {
		supervised = simProxy
	}
	supervisor := &proxywatch.Supervisor{
		Process:  supervised,
		Ensure:   holder.EnsureServer,
		Health:   hs,
		Active:   func() bool { return holder.Mode() != "existing" },
		OnUp:     func(ctx context.Context) { streamClient.Reapply(ctx) },
		OnChange: hb.Kick,
	}
	hb.SetProxyRetryFn(supervisor.Status)
	streamClient.WithProxyRestart(supervisor.RestartNow)
	hb.SetFeatures(withoutFeatures(features, disabled)...)
	go supervisor.Run(ctx)

	// After a reconnect the orchestrator learns the agent's state and current
	// address at once instead of at the next tick. The first connect follows
	// the startup beat, which just looked the addresses up.
	hb.SetStreamFn(streamClient.StreamReport, streamClient.DropStream)
	var streamConnects atomic.Int32
	streamClient.OnConnect(func() {
		if streamConnects.Add(1) == 1 {
			hb.Kick()
			return
		}
		hb.Refresh()
	})

	hb.Start(ctx)

	// Open the stream. Runs until shutdown, reconnecting as needed.
	go streamClient.Run(ctx)

	log.Printf("Agent is running. Press Ctrl+C to stop.")

	// Wait for shutdown. The signal watcher started above cancels ctx on
	// SIGINT/SIGTERM; we also reach here (with ctx already canceled) if a signal
	// arrived during the adoption wait and the shutdown branch did not exit.
	<-ctx.Done()
	log.Printf("Shutting down...")

	// Graceful shutdown with timeout.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	hb.Stop()
	if recoverySnapshots != nil {
		_ = recoverySnapshots.Close()
	}
	if recoveryBreaker != nil {
		_ = recoveryBreaker.Close()
	}

	if err := apiServer.Stop(shutdownCtx); err != nil {
		log.Printf("API server shutdown error: %v", err)
	}

	if err := caddyProc.Stop(); err != nil {
		log.Printf("Caddy shutdown error: %v", err)
	}

	log.Printf("Agent stopped.")
}

func helperManagedApplyEnabled(env runtimeenv.Env) bool {
	return env.OS == "linux" && !env.IsRoot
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
