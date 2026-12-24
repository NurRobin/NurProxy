package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/adoption"
	"github.com/NurRobin/NurProxy/internal/agent/api"
	"github.com/NurRobin/NurProxy/internal/agent/backendprobe"
	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/ddns"
	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/offline"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	caddybackend "github.com/NurRobin/NurProxy/internal/agent/proxy/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	"github.com/NurRobin/NurProxy/internal/agent/proxywatch"
	"github.com/NurRobin/NurProxy/internal/agent/reachprobe"
	"github.com/NurRobin/NurProxy/internal/agent/recovery"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/agent/runtimeenv"
	"github.com/NurRobin/NurProxy/internal/agent/selfupdate"
	"github.com/NurRobin/NurProxy/internal/agent/stream"
	"github.com/NurRobin/NurProxy/internal/agent/tunnel"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/install"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// offlineWarnCheck is how often the agent checks whether to warn that it has
// been without its orchestrator for another day.
const offlineWarnCheck = time.Minute

// agentRun holds what the agent daemon builds at startup. Its methods are
// the steps of the startup sequence, in the order runAgent calls them.
type agentRun struct {
	cfg *agentconfig.Config
	own ownLogs

	mgr          *adoption.Manager
	ipFile       *publicIPFile
	newDetector  func() *proxy.Detector
	rawDetection *proxy.Detection

	certDir   string
	certKey   []byte
	certStore *certstore.Store
	state     *offline.Store
	stored    *offline.State
	tracker   *offline.Tracker
	// tunnelStore keeps the tunnel assignment for an offline start; nil
	// without an at-rest key.
	tunnelStore *offline.TunnelStore

	hs              *health.State
	existingMode    bool
	caddyProc       *caddy.Process
	caddyClient     *caddy.Client
	simProxy        *simulatedProxy
	holder          *proxy.Holder
	env             runtimeenv.Env
	reconfigureDeps proxy.ReconfigureDeps
	apiServer       *api.Server
	// reconfigured sends a beat after a hot-switch over the local API; its
	// kick is bound in wire, once the heartbeat exists.
	reconfigured *kickingReconfigurer

	streamClient        *stream.Client
	updater             *selfupdate.Agent
	recoveryCoordinator *recovery.Coordinator
	recoveryReporter    *recovery.BoundedReporter
	recoverySnapshots   *recovery.SnapshotStore
	recoveryBreaker     *recovery.Breaker
	startHardRecovery   bool
	recoveryLoop        *recoverycontrol.Loop
	hb                  *ddns.Heartbeat
	prober              *backendprobe.Prober
	supervisor          *proxywatch.Supervisor
	tunnel              *tunnel.Manager
	// tunnelRunnable is false when this agent cannot run a tunnel connector
	// (no cloudflared): a stored assignment is then dropped, not restored.
	tunnelRunnable bool

	revokeOnce sync.Once
	// onlineMu orders startOnline (from the background adoption after an
	// offline start) against shutdown; stopping refuses a late start.
	onlineMu sync.Mutex
	stopping bool
}

// runAgent is the agent daemon from identity to shutdown. Without a usable stored
// state it waits for the orchestrator to adopt the agent before it starts the
// proxy, as before. With one it starts the proxy on that state at once and
// reaches the orchestrator in the background (offline start).
func runAgent(ctx context.Context, cfg *agentconfig.Config, own ownLogs) {
	a := &agentRun{cfg: cfg, own: own, tracker: offline.NewTracker(nil)}
	a.identify(ctx)
	a.openCertStore()
	a.loadStoredState()

	if a.stored == nil {
		// A stored tunnel without a stored state: an agent the orchestrator
		// answers as pending (deleted or rejected) must not keep it either.
		a.mgr.OnPending(a.dropStoredTunnel)
		a.register(ctx)
		if err := a.mgr.WaitForAdoption(ctx); err != nil {
			if ctx.Err() != nil {
				log.Printf("Shutdown requested during adoption wait")
				os.Exit(0)
			}
			log.Fatalf("Adoption failed: %v", err)
		}
		a.tracker.Contact()
		a.startProxy(ctx)
		a.wire(ctx)
		a.recoverInterrupted(ctx)
		a.startLocal(ctx)
		a.startOnline(ctx)
	} else {
		a.startProxy(ctx)
		a.wire(ctx)
		a.applyStored(ctx)
		a.startLocal(ctx)
		go a.adoptInBackground(ctx)
	}

	log.Printf("Agent is running. Press Ctrl+C to stop.")

	// Wait for shutdown. The signal watcher cancels ctx on SIGINT/SIGTERM.
	<-ctx.Done()
	log.Printf("Shutting down...")
	a.shutdown()
	log.Printf("Agent stopped.")
}

// identify loads the agent identity, runs the read-only proxy detection and
// records the runtime facts. It contacts nobody.
func (a *agentRun) identify(ctx context.Context) {
	cfg := a.cfg
	mgr, err := adoption.New(cfg.OrchestratorURL, cfg.FQDN, cfg.DataDir, cfg.APIPort)
	if err != nil {
		log.Fatalf("Failed to initialize adoption manager: %v", err)
	}
	a.mgr = mgr

	mgr.SetVersion(version)
	a.ipFile = dryRunPublicIPFile(cfg.DryRun)
	if a.ipFile != nil {
		log.Printf("dry-run: public addresses come from %s", a.ipFile.path)
		mgr.WithIPDetectors(a.ipFile.lookup4, a.ipFile.lookup6)
	}

	// Phase 0 (§13.0, §2.1, §9): read-only proxy detection. This manages nothing,
	// writes no files, and does not touch the running Caddy path; it only reports
	// which proxy is installed (+ version/paths) and which process holds :80/:443.
	// The result rides the agent-initiated adoption + heartbeat payloads (the
	// agent always dials out; the orchestrator never probes it inbound).
	// newDetector applies the operator's proxy-config-dir override (empty = §9
	// OS default) and the certificate scan (#80) to every detection run.
	certScanner, certConfigRefs := diskCertScanner(cfg)
	a.newDetector = func() *proxy.Detector {
		return proxy.NewDetector().WithConfigDir(cfg.ProxyConfigDir).WithCertScanner(certScanner, certConfigRefs).
			WithOwnConfigOnly(cfg.Instance != "")
	}
	rawDetection, detection := detectProxy(ctx, a.newDetector())
	a.rawDetection = rawDetection
	detection = withOwnLogPaths(detection, a.own.paths())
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
}

// openCertStore provisions the at-rest key and the cert store, and the state
// file store whose key is derived from the same at-rest key.
func (a *agentRun) openCertStore() {
	cfg := a.cfg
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
	if cfg.DataDir != "" {
		certDir := filepath.Join(cfg.DataDir, "certs")
		// Absolutize: a file backend embeds this path in the generated config as
		// ssl_certificate / SSLCertificateFile, and nginx/apache resolve a RELATIVE
		// path against their own prefix (e.g. /etc/nginx) — so a relative data-dir
		// would point the proxy at /etc/nginx/<data-dir>/... and fail to load the
		// cert. The bundled Caddy is unaffected, but the path must be absolute for
		// the file backends.
		if abs, err := filepath.Abs(certDir); err == nil {
			certDir = abs
		}
		a.certDir = certDir
		if k, err := crypto.LoadOrGenerateKey(filepath.Join(cfg.DataDir, "cert.key")); err != nil {
			log.Printf("WARNING: could not provision at-rest cert key: %v (cert keys will be stored unencrypted)", err)
		} else {
			a.certKey = k
		}
	}
	if a.certDir != "" {
		a.certStore = certstore.New(a.certDir, a.certKey)
	}
	if cfg.DataDir == "" {
		return
	}
	if len(a.certKey) == 0 {
		// Without the at-rest key the stored state could be neither
		// protected nor read back: no offline start.
		log.Printf("Offline start unavailable: no at-rest key to protect the stored state")
		return
	}
	state, err := offline.NewStore(cfg.DataDir, a.certKey, a.mgr.AgentID(), cfg.OrchestratorURL)
	if err != nil {
		log.Printf("WARNING: offline start unavailable: %v", err)
		return
	}
	a.state = state
	tunnelStore, err := offline.NewTunnelStore(cfg.DataDir, a.certKey, a.mgr.AgentID(), cfg.OrchestratorURL)
	if err != nil {
		log.Printf("WARNING: the tunnel assignment cannot be kept for an offline start: %v", err)
		return
	}
	a.tunnelStore = tunnelStore
}

// loadStoredState reads the last applied state for an offline start. Any
// problem with it means the normal start: wait for the orchestrator first.
func (a *agentRun) loadStoredState() {
	if a.state == nil {
		return
	}
	st, err := a.state.Load()
	switch {
	case err == nil:
		a.stored = st
		log.Printf("Offline start: serving the last applied state (revision %q, %d route(s), saved %s) before the orchestrator is reached",
			st.Revision, len(st.Set.Intents), st.SavedAt.Format(time.RFC3339))
	case errors.Is(err, offline.ErrNoState):
	default:
		log.Printf("WARNING: ignoring the stored state %s: %v; waiting for the orchestrator", a.state.Path(), err)
	}
}

// register registers the agent unless the orchestrator knows it already. It
// reports whether the orchestrator answered.
func (a *agentRun) register(ctx context.Context) bool {
	err := a.mgr.RegisterIfUnknown(ctx)
	switch {
	case errors.Is(err, adoption.ErrAlreadyRegistered):
		log.Printf("Agent already registered with the orchestrator")
	case err != nil:
		log.Printf("Registration failed (orchestrator may be unavailable): %v", err)
		log.Printf("Continuing anyway — registration is retried while waiting for adoption")
		return false
	}
	return true
}

// startProxy starts the local proxy side: health state, the bundled Caddy
// (built-in mode), the cert store wiring, the backend Holder, the agent API
// and, in existing mode, the switch onto the host proxy. None of it needs the
// orchestrator.
func (a *agentRun) startProxy(ctx context.Context) {
	cfg := a.cfg
	// Shared health state: the agent reports problems to the dashboard instead of
	// dying on them. A failure to run the local proxy (e.g. ports 80/443 already
	// taken by nginx) must NOT stop the agent from connecting and explaining why.
	hs := health.New()
	a.hs = hs

	// In existing mode the host's nginx/apache owns :80/:443, so the bundled Caddy
	// must not run — starting it only spawns a subprocess that fails to bind those
	// ports and logs a spurious "permission denied" error. The Holder is switched
	// onto the file backend below; Caddy stays dormant.
	existingMode := cfg.ProxyMode == agentconfig.ProxyModeExisting
	a.existingMode = existingMode

	caddyServiceActive := false
	// Start Caddy subprocess (built-in mode only). Failures are reported, not
	// fatal. Dry-run skips it entirely: the proxy is simulated in-memory, so no
	// subprocess is spawned and :80/:443 are never bound (runs unprivileged).
	caddyProc := caddy.NewProcess(cfg.CaddyAdminPort)
	a.caddyProc = caddyProc
	if a.own.proxyOut != nil {
		caddyProc.WithLogOutput(a.own.proxyOut)
	}
	if cfg.DryRun {
		log.Printf("Dry-run: not starting the bundled Caddy (proxy simulated in-memory)")
	} else if existingMode {
		log.Printf("Existing mode: not starting the bundled Caddy (the host proxy owns :80/:443)")
	} else {
		caddyServiceActive = checkBuiltinCaddy(ctx, distroCaddyServiceActive)
		if err := caddyProc.Start(ctx); err != nil {
			log.Printf("WARNING: failed to start Caddy: %v (continuing — agent stays connected)", err)
			hs.SetCaddyRunning(false)
			hs.SetError(fmt.Sprintf("failed to start Caddy: %v", err))
		}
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
			hs.SetError("no local reverse proxy: " + caddyProc.MissingReason())
		}
	} else {
		caddyClient = caddy.NewClient(cfg.CaddyAdminPort)
	}
	caddyClient.WithListen(cfg.CaddyListenHost, cfg.CaddyHTTPPort, cfg.CaddyHTTPSPort)
	a.caddyClient = caddyClient
	// Dry-run stand-in for the Caddy process (see simulatedProxy). While it is
	// "stopped", the mock client refuses to create its server, as a real Caddy
	// without its ports would.
	a.simProxy = newSimulatedProxy()
	if cfg.DryRun {
		caddyClient.WithMockGate(a.simProxy.gate)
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
	certStore := a.certStore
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
		WithAllowedCommands(cfg.ProxyAllowedCommands).
		// The permission remediation names the instance's own group and
		// sudoers file.
		WithInstance(cfg.Instance)
	a.holder = holder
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
		hs.SetCaddyRunning(a.simProxy.Running())
		hs.SetError("")
	} else if existingMode {
		hs.SetCaddyRunning(false)
	} else if err := caddyBackend.EnsureServer(ctx); err != nil {
		log.Printf("WARNING: Caddy could not start its HTTP server: %v", err)
		hs.SetCaddyRunning(false)
		hs.SetError(bindFailureMessage(err, caddyServiceActive))
	} else if !caddyProc.IsMock() && caddyProc.Running() {
		// Real Caddy is serving — healthy.
		hs.SetCaddyRunning(true)
		hs.SetError("")
	}

	// Start Agent API server (non-fatal: a bind failure is reported via health
	// and the agent keeps heartbeating).
	api.SetVersion(version)
	apiServer := api.New(cfg.APIPort, holder, a.mgr.Token()).WithBind(cfg.APIBind)
	apiServer.SetHealth(hs)
	a.apiServer = apiServer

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
	a.env = runtimeenv.Detect()
	pinned := ""
	if cfg.Instance != "" {
		pinned = cfg.ProxyConfigDir
	}
	a.reconfigureDeps = proxy.ReconfigureDeps{
		PinnedConfigDir:    pinned,
		NamedInstance:      cfg.Instance != "",
		Health:             hs,
		StopCaddy:          caddyProc.Stop,
		Env:                a.env,
		HelperManagedApply: helperManagedApplyEnabled(a.env),
		CertDir:            a.certDir,
		CertKey:            a.certKey,
		LockDir:            install.AgentLockDir,
		Detection:          a.rawDetection,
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
	a.serveReconfigure(func(r backendReconfigurer, deps proxy.ReconfigureDeps) { apiServer.SetReconfigurer(r, deps) }, holder)
	if err := apiServer.Start(ctx); err != nil {
		// Non-fatal: the stream to the orchestrator works without the local
		// API, but `nurproxy-agent apply` and the inbound fallback do not.
		// Log at ERROR and keep it in the reported health until a restart.
		slog.Error("agent API not available; set NP_API_PORT / --api-port to a free port", "port", cfg.APIPort, "bind", cfg.APIBind, "err", err)
		hs.SetStartupError(fmt.Sprintf("%v (set NP_API_PORT or --api-port to a free port)", err))
	}

	// Honor a persisted Existing mode at startup (§19). agent.yaml may say
	// the agent manages a host-installed nginx/apache (e.g. after a prior hot-switch
	// or a fresh existing-mode install). The bundled Caddy was wrapped above purely
	// as the Holder's seed; here we drive the SAME hot-switch path the live
	// reconfigure uses to swap the Holder onto the existing backend, stop the bundled
	// Caddy so the host proxy owns :80/:443, and run the §12 permission probe. Doing
	// it through Reconfigure (not a standalone probe) means a restart lands in the
	// exact same live state as a §19 apply — the Holder reports mode "existing" on
	// the next beat instead of silently reverting to built-in. Fail-soft: a missing
	// grant is reported via health, never crashes. Built-in mode skips this entirely.
	// The permission probe only writes and removes a throwaway file; it changes
	// none of the host proxy's config, so it is safe before the orchestrator is
	// reached.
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
		res := holder.Reconfigure(ctx, req, a.reconfigureDeps)
		reportStartupReconfigure(hs, res)
	}
}

// reportStartupReconfigure logs the startup switch into existing mode. A
// refused switch leaves the Holder on the dormant bundled Caddy, which
// manages nothing, so its message must outlast the SetError("") a later
// route apply on that Caddy sends: it is kept until a reconfigure swaps the
// backend.
// A switch that went through but whose permission probe failed is no
// refusal: the agent runs in existing mode, and the probe's health message
// is refreshed by the heartbeat's own probe.
func reportStartupReconfigure(hs *health.State, res proxy.ReconfigureResult) {
	switch {
	case !res.Swapped:
		log.Printf("WARNING: existing mode could not be honored at startup: %s", res.Message)
		hs.SetProxyRefusal(res.Message)
	case !res.OK:
		log.Printf("WARNING: existing mode honored at startup with missing permissions: %s", res.Message)
	default:
		log.Printf("Existing mode honored at startup: %s", res.Message)
	}
}

// wire builds the stream client, self-update, recovery, heartbeat, probes and
// proxy supervisor and connects them. It starts nothing that talks to the
// orchestrator; startLocal and startOnline do that.
func (a *agentRun) wire(ctx context.Context) {
	cfg, mgr, holder, hs := a.cfg, a.mgr, a.holder, a.hs

	// Create the push stream client. The agent dials out and holds it open; the
	// orchestrator pushes the desired route set down it the instant it changes —
	// no inbound reachability required. The client also tracks the artifacts it
	// has applied so the heartbeat can report their checksums for drift
	// detection (§11), and stores each clean apply for the offline start.
	disabled := disabledFeatures(os.Getenv("NP_AGENT_FEATURES_DISABLE"))
	streamClient := stream.New(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), holder, hs).
		WithRevisions(!disabled[models.AgentFeatureDesiredRevision]).
		WithDropPushFile(dropPushFile(cfg.DryRun)).
		WithLogPaths(append(append([]string(nil), cfg.ProxyLogPaths...), a.own.paths()...)).
		WithCertStore(a.certStore).
		WithCertLoader(func(fingerprint string) (*certdiscover.Bundle, error) {
			s, _ := a.newDetector().CertScanner()
			return s.Load(fingerprint)
		})
	offlineStart := a.state != nil && !disabled[models.AgentFeatureOfflineStart]
	if offlineStart {
		streamClient.WithStateStore(a.state)
	}
	a.streamClient = streamClient

	// Self-update (#73): operator-requested upgrades arrive on the stream. The
	// agent downloads and verifies the release and hands it to the privileged
	// applier; Watch relays the applier's verdict, HeartbeatOK writes the health
	// proof after a restart into a new binary.
	updater, updaterErr := selfupdate.NewAgent(version, cfg.DataDir, a.env, cfg.DryRun, selfupdate.HTTPReporter{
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
		a.updater = updater
	}

	// Recovery is optional at startup and fail-closed: if durable storage or path
	// guards cannot be established, the agent keeps reconciling normally but does
	// not advertise or execute automatic repairs.
	a.recoveryReporter = recovery.NewBoundedReporter(256, recovery.NewHTTPReportSender(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), nil))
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
			a.recoverySnapshots, a.recoveryBreaker = snapshots, breaker
			a.recoveryCoordinator = recovery.NewCoordinator(mgr.AgentID(), holder, snapshots, breaker, a.recoveryReporter, guard, nil)
			a.recoveryCoordinator.SetContext(recovery.Context{AgentID: mgr.AgentID(), ProxyInfo: info, ManagedRoots: roots, AgentDataRoot: cfg.DataDir})
			if pruneErr := snapshots.Prune(time.Now().UTC()); pruneErr != nil {
				log.Printf("WARNING: recovery snapshot retention failed: %v", pruneErr)
			}
			capability := a.recoveryCoordinator.Capability()
			a.recoveryReporter.Enqueue(proxymodel.RecoveryReport{Capability: &capability})
			streamClient.WithRecovery(a.recoveryCoordinator)
			a.startHardRecovery = a.existingMode && !cfg.DryRun
		}
	}

	// Heartbeat. It carries the health snapshot so the dashboard always sees the
	// agent and any problems it's reporting.
	hb := ddns.New(cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), version, beatInterval(cfg.DryRun), hs.Snapshot)
	a.hb = hb
	features := []string{models.AgentFeatureBackendProbes, models.AgentFeatureProxyRestart, models.AgentFeatureDetectNow, models.AgentFeatureDesiredRevision, models.AgentFeatureIPRefresh, models.AgentFeatureInstance}
	if offlineStart {
		features = append(features, models.AgentFeatureOfflineStart)
	}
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
	if a.ipFile != nil {
		hb.SetIPLookup(a.ipFile.lookup4, a.ipFile.lookup6)
	}
	// Detection is cached per part, so host changes (e.g. a previously
	// conflicting proxy releasing :443) show up within minutes; the port check
	// runs on every beat while the built-in proxy is down. "detect_now" from
	// the dashboard refreshes it at once.
	detector := proxy.NewCachedDetector(a.newDetector(), func() bool {
		running, _ := hs.Snapshot()
		return !running && holder.Mode() != "existing"
	})
	hb.SetDetectionFn(func() *models.ProxyDetection {
		_, m := detectProxy(ctx, detector)
		return withOwnLogPaths(m, a.own.paths())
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
	// Report where the live proxy loads pushed certificates from, and which
	// instance this agent is, so the dashboard shows the real cert paths.
	certDir := a.certDir
	hb.SetCertDirFn(func() string {
		return effectiveCertDir(holder.Mode(), streamClient.ManagedApplyActive(), certDir, cfg.Instance)
	})
	hb.SetInstance(reportedInstance(cfg.Instance))
	// Report the §12 permission self-test each beat (existing mode only),
	// structured: which grant is missing (config-dir write / service reload) and
	// the targeted remediation. A failing probe re-runs every beat, so granting
	// the right clears the dashboard warning on its own — no restart; a passing
	// one is reused for permissionOKEvery. osUser names the grant commands.
	// Built-in mode reports nothing (checked=false → nil).
	reconfigureDeps, env := a.reconfigureDeps, a.env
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
	// Every accepted beat is contact with the orchestrator; the first one
	// after an offline start carries how long the agent served without it.
	hb.SetOnSuccess(a.tracker.Contact)
	hb.SetOfflineStartFn(a.tracker.Report, a.tracker.Delivered)
	if a.updater != nil {
		hb.SetVersionFn(a.updater.CurrentVersion)
		hb.SetSelfUpdateFn(func() *models.SelfUpdateStatus { status := a.updater.Status(); return &status })
		hb.SetOnSuccess(a.updater.HeartbeatOK)
		a.updater.AfterSimulatedRestart = hb.Kick
	}
	if a.recoveryCoordinator != nil {
		hb.SetRecoveryCapabilityFn(func() *recoverymodel.Capability { capability := a.recoveryCoordinator.Capability(); return &capability })
		hb.SetRecoveryPolicyFn(a.recoveryCoordinator.SetPolicy)
	}
	if a.startHardRecovery {
		a.recoveryLoop = recoverycontrol.NewLoop(func() bool { return hb.OrchestratorSupports(models.AgentFeatureRecoveryWake) })
		streamClient.WithRecoveryWake(a.recoveryLoop.Wake).OnConnect(a.recoveryLoop.Wake)
		a.recoveryCoordinator.OnDiagnostics(recoverycontrol.WakeOnHardChange(a.recoveryLoop.Wake))
		features = append(features, models.AgentFeatureRecoveryWake)
	}

	// Backend checks: the orchestrator names the server:port pairs its domains
	// use in the heartbeat answer; the prober connects to each from here and the
	// next beat carries the results. A result that flips is sent at once.
	a.prober = backendprobe.New(backendDialer(cfg.DryRun))
	a.prober.OnChange(hb.Kick)
	hb.SetBackendProbes(a.prober.Snapshot, a.prober.SetTargets)

	// Keep the built-in proxy running: a failed or exited Caddy is started
	// again with a growing pause, and the routes are put back on it. Existing
	// mode has no bundled proxy to supervise (Active is false there).
	var supervised proxywatch.Process = &supervisedCaddy{proc: a.caddyProc, client: a.caddyClient, adminPort: cfg.CaddyAdminPort}
	if cfg.DryRun {
		supervised = a.simProxy
	}
	a.supervisor = &proxywatch.Supervisor{
		Process:  supervised,
		Ensure:   holder.EnsureServer,
		Health:   hs,
		Active:   func() bool { return holder.Mode() != "existing" },
		OnUp:     func(ctx context.Context) { streamClient.Reapply(ctx) },
		OnChange: hb.Kick,
	}
	hb.SetProxyRetryFn(a.supervisor.Status)
	// A live backend switch (POST /admin/reconfigure) changes the mode, the
	// capabilities and the permission report: probe again and send them at once.
	a.bindReconfigureKick(hb.Kick, permissions.invalidate, detector.Invalidate)
	streamClient.WithProxyRestart(a.supervisor.RestartNow)

	// Tunnel edge: run the connector the orchestrator assigns over the stream
	// and report it each beat. The feature is announced only when this agent
	// can run cloudflared (or simulates it in dry-run).
	if !disabled[models.AgentFeatureTunnelCloudflared] {
		var store tunnel.Store
		if offlineStart && a.tunnelStore != nil {
			store = a.tunnelStore
		} else {
			// Without the offline start nothing is stored, and an assignment
			// stored earlier must not come back once it is switched on again:
			// it may have been withdrawn meanwhile.
			a.dropStoredTunnel()
		}
		runner, ok := tunnelRunner(cfg)
		a.tunnelRunnable = ok
		a.tunnel = tunnel.NewManager(runner, store)
		if cfg.DryRun {
			a.tunnel.PollInterval, a.tunnel.FirstBackoff, a.tunnel.MaxBackoff, a.tunnel.StartGrace = dryRunTunnelPoll, dryRunTunnelBackoff, dryRunTunnelMaxBackoff, dryRunTunnelGrace
		}
		a.tunnel.OnChange = hb.Kick
		streamClient.WithTunnel(a.tunnel.Assign)
		hb.SetTunnelFn(a.tunnel.Report)
		if ok {
			features = append(features, models.AgentFeatureTunnelCloudflared)
		}
	}
	hb.SetFeatures(withoutFeatures(features, disabled)...)

	// After a reconnect the orchestrator learns the agent's state and current
	// address at once instead of at the next tick. The first connect follows
	// the startup beat, which just looked the addresses up.
	hb.SetStreamFn(streamClient.StreamReport, streamClient.DropStream)
	var streamConnects atomic.Int32
	streamClient.OnConnect(func() {
		a.tracker.Contact()
		if streamConnects.Add(1) == 1 {
			hb.Kick()
			return
		}
		hb.Refresh()
	})
}

// applyStored puts the stored state live on the built-in proxy. A host proxy
// (existing mode) keeps serving its own files, which hold that same state;
// the agent changes none of them before the orchestrator is reached.
func (a *agentRun) applyStored(ctx context.Context) {
	a.tracker.ServingFromStore()
	if a.holder.Mode() == "existing" {
		log.Printf("Offline start: the host proxy keeps serving its config files; nothing is changed before the orchestrator is reached")
		return
	}
	a.streamClient.ApplyStored(ctx, a.stored.Set, a.stored.Revision)
}

// recoverInterrupted finishes recovery operations a previous run left half
// done. After an offline start it waits for the orchestrator, so nothing on
// the host is rewritten before then.
func (a *agentRun) recoverInterrupted(ctx context.Context) {
	if a.recoveryCoordinator == nil {
		return
	}
	operationIDs, listErr := a.recoverySnapshots.ActiveOperationIDs()
	if listErr != nil {
		log.Printf("WARNING: interrupted recovery operations could not be enumerated safely: %v", listErr)
		return
	}
	for _, operationID := range operationIDs {
		if report, recoverErr := a.recoveryCoordinator.Recover(ctx, operationID); recoverErr != nil {
			log.Printf("WARNING: recovery operation %s restart failed in state %s: %v", operationID, report.State, recoverErr)
		} else {
			log.Printf("Recovered interrupted operation %s as %s", operationID, report.State)
		}
	}
}

// startLocal starts what runs on the host alone: backend checks, the proxy
// supervisor and the warning while the orchestrator stays away.
func (a *agentRun) startLocal(ctx context.Context) {
	go a.prober.Run(ctx, probeInterval(a.cfg.DryRun))
	go a.supervisor.Run(ctx)
	go a.tracker.Run(ctx, offlineWarnCheck)
	if a.tunnel != nil {
		a.restoreTunnel()
		go a.tunnel.Run(ctx)
	}
}

// restoreTunnel starts the stored tunnel connector, so a tunnel edge serves
// again after a restart before the orchestrator is reached. The
// orchestrator's assignment on the next stream replaces or withdraws it.
func (a *agentRun) restoreTunnel() {
	if a.tunnelStore == nil || disabledFeatures(os.Getenv("NP_AGENT_FEATURES_DISABLE"))[models.AgentFeatureOfflineStart] {
		return
	}
	st, err := a.tunnelStore.LoadTunnel()
	switch {
	case err == nil && !a.tunnelRunnable:
		// Restoring would only retry a connector that cannot start, and the
		// orchestrator sends no withdrawal to an agent without the feature.
		log.Printf("WARNING: dropping the stored tunnel assignment (tunnel %s): this agent cannot run a tunnel connector", st.Assignment.TunnelID)
		a.dropStoredTunnel()
	case err == nil:
		a.tunnel.Restore(st.Assignment)
	case errors.Is(err, offline.ErrNoState):
	default:
		log.Printf("WARNING: ignoring the stored tunnel assignment %s: %v; waiting for the orchestrator", a.tunnelStore.Path(), err)
	}
}

// backendReconfigurer is the hot-switch the local API drives (the Holder).
type backendReconfigurer interface {
	Reconfigure(ctx context.Context, req proxy.ReconfigureRequest, deps proxy.ReconfigureDeps) proxy.ReconfigureResult
}

// kickingReconfigurer runs a hot-switch and then kicks the heartbeat, so the
// orchestrator sees the new mode without waiting for the next tick. The kick
// is bound late: the API serves before the heartbeat is built.
type kickingReconfigurer struct {
	inner backendReconfigurer
	kick  atomic.Pointer[func()]
}

func (k *kickingReconfigurer) bind(kick func()) { k.kick.Store(&kick) }

func (k *kickingReconfigurer) Reconfigure(ctx context.Context, req proxy.ReconfigureRequest, deps proxy.ReconfigureDeps) proxy.ReconfigureResult {
	res := k.inner.Reconfigure(ctx, req, deps)
	if kick := k.kick.Load(); kick != nil {
		(*kick)()
	}
	return res
}

// serveReconfigure hands the local API (set) the kicking decorator around
// holder, never holder itself, so a hot-switch reaches the heartbeat.
func (a *agentRun) serveReconfigure(set func(backendReconfigurer, proxy.ReconfigureDeps), holder backendReconfigurer) {
	a.reconfigured = &kickingReconfigurer{inner: holder}
	set(a.reconfigured, a.reconfigureDeps)
}

// bindReconfigureKick makes a hot-switch drop the cached probe results
// (a passing permission probe is keyed by mode and backend kind only, so a
// switch to another config dir or service would reuse the old result) and
// then send a beat.
func (a *agentRun) bindReconfigureKick(kick func(), invalidate ...func()) {
	if a.reconfigured == nil {
		return
	}
	a.reconfigured.bind(func() {
		for _, inv := range invalidate {
			inv()
		}
		kick()
	})
}

// startOnline starts everything that talks to the orchestrator: the
// self-update relay, recovery reports, the existing-mode config report, the
// privileged recovery control, the heartbeat and the stream.
func (a *agentRun) startOnline(ctx context.Context) {
	a.onlineMu.Lock()
	defer a.onlineMu.Unlock()
	if a.stopping || ctx.Err() != nil {
		return
	}
	cfg, mgr := a.cfg, a.mgr
	if a.updater != nil {
		go a.updater.Watch(ctx)
	}
	if a.recoveryCoordinator != nil {
		go a.recoveryReporter.Run(ctx)
	}

	// In existing mode, report the host config the agent can READ into the central
	// store (§17 "adoption reads all files") so it shows under Config immediately —
	// even before any domain is applied, and crucially even when the agent lacks
	// reload permission. Reading is independent of reloading: a limited-permission
	// agent is degraded (can't push changes live) but its config is still visible.
	// One-shot at startup, best-effort: a read/report failure is logged, never fatal
	// (mirrors the never-die-on-host-problems posture). Built-in Caddy reports its
	// config through the normal apply path, so this is scoped to existing mode.
	if a.holder.Mode() == "existing" {
		if arts, rerr := a.holder.Current().ReadManaged(ctx); rerr != nil {
			if a.reconfigureDeps.HelperManagedApply {
				log.Printf("Direct adopted-config read unavailable at the privilege boundary; verified helper receipts attest managed artifacts: %v", rerr)
			} else {
				log.Printf("WARNING: could not read existing config for the central store: %v", rerr)
			}
		} else if perr := a.streamClient.ReportAdopted(ctx, cfg.FQDN, cfg.ProxyType, arts); perr != nil {
			log.Printf("WARNING: could not report existing config to the central store: %v", perr)
		} else if len(arts) > 0 {
			log.Printf("Reported %d existing config artifact(s) to the central store", len(arts))
		}
	}

	if a.startHardRecovery {
		helperPaths := instance.For(cfg.Instance)
		go runHardRecoveryControl(ctx, cfg.OrchestratorURL, mgr.AgentID(), mgr.Token(), version, helperPaths.HelperSocket, a.recoveryCoordinator, a.streamClient, helperPaths.HelperStagingDir, a.recoveryLoop)
	}
	if a.ipFile != nil {
		go a.ipFile.watch(ctx, 500*time.Millisecond, a.hb.Refresh)
	}

	a.hb.Start(ctx)

	// Open the stream. Runs until shutdown, reconnecting as needed.
	go a.streamClient.Run(ctx)
}

// adoptInBackground reaches the orchestrator after an offline start while the
// stored state is served: it registers if needed, waits for the adoption and
// then starts the online part. An answer that the agent is pending (it was
// deleted or rejected and registered anew) revokes the stored state; an
// unreachable orchestrator leaves it served for as long as that lasts.
func (a *agentRun) adoptInBackground(ctx context.Context) {
	a.mgr.OnPending(func() { a.revoke(ctx) })
	if !a.register(ctx) {
		a.tracker.Unreachable()
	}
	if err := a.mgr.WaitForAdoption(ctx); err != nil {
		return
	}
	a.tracker.Contact()
	log.Printf("Orchestrator reached after the offline start; connecting")
	a.recoverInterrupted(ctx)
	a.startOnline(ctx)
}

// revoke ends the offline start for an agent the orchestrator no longer
// adopts. It runs once; the agent then waits for the adoption like a new one.
func (a *agentRun) revoke(ctx context.Context) {
	a.revokeOnce.Do(func() {
		builtin := a.holder.Mode() != "existing"
		if builtin {
			log.Printf("Orchestrator reports this agent as not adopted: deleting the stored state and clearing its routes")
		} else {
			log.Printf("Orchestrator reports this agent as not adopted: deleting the stored state (the host proxy's files stay as they are)")
		}
		a.streamClient.Revoke(ctx, builtin)
		if a.tunnel != nil {
			a.tunnel.Revoke()
		} else {
			a.dropStoredTunnel()
		}
	})
}

// dropStoredTunnel deletes a stored tunnel assignment: the orchestrator
// answered that this agent is not adopted, or the offline start is off.
func (a *agentRun) dropStoredTunnel() {
	if a.tunnelStore == nil {
		return
	}
	if _, err := os.Stat(a.tunnelStore.Path()); err != nil {
		return
	}
	if err := a.tunnelStore.RemoveTunnel(); err != nil {
		log.Printf("WARNING: could not delete the stored tunnel assignment: %v", err)
		return
	}
	log.Printf("Deleted the stored tunnel assignment %s", a.tunnelStore.Path())
}

// shutdown stops what run started, with a bounded wait.
func (a *agentRun) shutdown() {
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	a.onlineMu.Lock()
	a.stopping = true
	a.onlineMu.Unlock()

	if a.hb != nil {
		a.hb.Stop()
	}
	if a.recoverySnapshots != nil {
		_ = a.recoverySnapshots.Close()
	}
	if a.recoveryBreaker != nil {
		_ = a.recoveryBreaker.Close()
	}
	if a.apiServer != nil {
		if err := a.apiServer.Stop(shutdownCtx); err != nil {
			log.Printf("API server shutdown error: %v", err)
		}
	}
	if a.tunnel != nil {
		a.tunnel.Shutdown(tunnelStopWait)
	}
	if a.caddyProc != nil {
		if err := a.caddyProc.Stop(); err != nil {
			log.Printf("Caddy shutdown error: %v", err)
		}
	}
}
