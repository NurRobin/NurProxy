package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"io/fs"
	"strings"
	"time"

	_ "github.com/NurRobin/NurProxy/internal/discovery/proxmox"
	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/agentclient"
	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/api"
	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/discoverysvc"
	"github.com/NurRobin/NurProxy/internal/orchestrator/eventhub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/mcp"
	"github.com/NurRobin/NurProxy/internal/orchestrator/metrics"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reachext"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	orchtls "github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	_ "github.com/NurRobin/NurProxy/internal/provider/all"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/logging"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/pprofserver"
	_ "github.com/NurRobin/NurProxy/internal/tunnel/all"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
	"github.com/NurRobin/NurProxy/web"
)

var version = "dev"

func main() {
	dataperms.SetPrivateUmask()
	// Configure structured logging first so every log line (including the legacy
	// log.Printf calls, which slog.SetDefault bridges) honors NP_LOG_LEVEL /
	// NP_LOG_FORMAT.
	logging.Setup("orchestrator")

	// Subcommands are dispatched before flag parsing so they can own their flags.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install":
			cmdInstall(os.Args[2:])
			return
		case "uninstall":
			cmdUninstall(os.Args[2:])
			return
		case "version":
			fmt.Printf("nurproxy %s\n", version)
			return
		case "help", "-h", "-help", "--help":
			fmt.Print(usageText)
			return
		case "backup":
			cmdBackup(os.Args[2:])
			return
		case "restore":
			cmdRestore(os.Args[2:])
			return
		case "db":
			cmdDB(os.Args[2:])
			return
		case "permissions":
			cmdPermissions(os.Args[2:])
			return
		default:
			// Management CLI subcommands (provider/zone/agent/server/domain/...).
			// If handled, we're done. An unhandled non-flag argument is a typo'd
			// subcommand: refuse it instead of silently booting the server. Flags
			// (-port, --data-dir, ...) still fall through to the server path.
			if runCLI(os.Args[1], os.Args[2:]) {
				return
			}
			failUnknownCommand(os.Args[1])
		}
	}

	port := flag.Int("port", 8080, "HTTP port")
	listenFlag := flag.String("listen", "", "Comma-separated listen addresses, e.g. 127.0.0.1,100.64.0.5 or 10.0.0.1:9000 (env NP_LISTEN; default every address on -port)")
	dataDir := flag.String("data-dir", "./data", "Data directory")
	dryRunFlag := flag.Bool("dry-run", false, "Sandbox mode: simulate all DNS and ACME calls (no external requests)")
	flag.Parse()

	// Check env vars
	if envPort := os.Getenv("NP_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil {
			*port = p
		}
	}
	if envDataDir := os.Getenv("NP_DATA_DIR"); envDataDir != "" {
		*dataDir = envDataDir
	}
	listenSpec := *listenFlag
	if listenSpec == "" {
		listenSpec = os.Getenv("NP_LISTEN")
	}
	addrs, err := listenAddrs(listenSpec, *port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	wait, err := listenWait(os.Getenv("NP_LISTEN_WAIT"))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	// Dry-run / sandbox mode (#93). NP_DRY_RUN (or -dry-run) turns on both the DNS
	// and ACME sandboxes; the per-subsystem vars override it for partial testing
	// (e.g. mock DNS but real ACME, or vice versa). NP_DRY_RUN_FAIL injects an ACME
	// failure mode (ratelimit|challenge|propagation) so error paths can be exercised.
	dryRunAll := *dryRunFlag || envBool("NP_DRY_RUN")
	dnsDryRun := envBoolDefault("NP_DNS_DRY_RUN", dryRunAll)
	acmeDryRun := envBoolDefault("NP_ACME_DRY_RUN", dryRunAll)
	acmeFailMode := os.Getenv("NP_DRY_RUN_FAIL")
	// Server discovery sources (#25) return a fixed sandbox set instead of
	// contacting Proxmox.
	discoveryDryRun := envBoolDefault("NP_DISCOVERY_DRY_RUN", dryRunAll)
	// Tunnel providers (REQ-766) answer from memory; NP_DRY_RUN_FAIL=tunnel_account
	// makes every zone look like it belongs to another account.
	tunnelDryRun := envBoolDefault("NP_TUNNEL_DRY_RUN", dryRunAll)
	if tunnelDryRun {
		tunneldry.SetFailMode(acmeFailMode)
	}
	if dnsDryRun || acmeDryRun || discoveryDryRun || tunnelDryRun {
		log.Printf("DRY-RUN MODE: dns=%v acme=%v discovery=%v tunnel=%v fail=%q — no external DNS/ACME/discovery/tunnel calls will be made", dnsDryRun, acmeDryRun, discoveryDryRun, tunnelDryRun, acmeFailMode)
	}
	// The fake DNS provider (no zone listing, no apex CNAME, no proxy mode)
	// exists only in the DNS sandbox, so a provider other than Cloudflare can be
	// tried without credentials.
	if dnsDryRun {
		fakedns.Register()
	}

	// Optional loopback-only pprof endpoint (NP_PPROF_ADDR, off by default). It
	// has its own listener and mux; the API port never serves /debug/pprof.
	if _, err := pprofserver.StartFromEnv(os.Getenv); err != nil {
		log.Fatalf("pprof: %v", err)
	}

	// Ensure data dir exists
	dataRoot, err := dataperms.OpenDir(*dataDir, true)
	if err != nil {
		log.Fatalf("failed to create data directory: %v", err)
	}
	defer dataRoot.Close()
	if _, err := dataRoot.Harden(); err != nil {
		log.Fatalf("failed to harden data directory: %v", err)
	}

	// Load or generate encryption key
	encryptionFile, _, err := dataRoot.OpenOrCreateRegularWith("encryption.key", crypto.GenerateKey)
	if err != nil {
		log.Fatalf("failed to securely open encryption key: %v", err)
	}
	defer encryptionFile.Close()
	cryptoKey, err := crypto.LoadKeyFile(encryptionFile)
	if err != nil {
		log.Fatalf("failed to load encryption key: %v", err)
	}
	if same, err := dataRoot.SameFile("encryption.key", encryptionFile); err != nil || !same {
		log.Fatalf("encryption key name changed during startup")
	}

	// Open database
	databaseFile, _, err := dataRoot.OpenOrCreateRegular("nurproxy.db")
	if err != nil {
		log.Fatalf("failed to securely open database file: %v", err)
	}
	defer databaseFile.Close()
	databasePath, err := dataperms.BoundFilePath(databaseFile)
	if err != nil {
		log.Fatalf("failed to bind database file: %v", err)
	}
	database, err := db.Open(databasePath, cryptoKey)
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer database.Close()
	if same, err := dataRoot.SameFile("nurproxy.db", databaseFile); err != nil || !same {
		_ = database.Close()
		log.Fatalf("database name changed during startup")
	}

	// The helper grant authority is distinct from both database encryption and
	// session signing. Only its public key is provisioned onto agent hosts.
	// It is created only once the database is open, so the start that creates it
	// is also the one that can warn about helpers trusting an older key.
	recoveryAuthorityFile, authorityCreated, err := dataRoot.OpenOrCreateRegularWith(recoveryAuthorityName, recoveryauth.GenerateSeed)
	if err != nil {
		log.Fatalf("failed to securely open recovery authority key: %v", err)
	}
	defer recoveryAuthorityFile.Close()
	if warning := newAuthorityWarning(authorityCreated, database.CountRecoveryHelpers); warning != "" {
		log.Printf("WARNING: %s", warning)
	}
	recoveryAuthority, err := recoveryauth.Load(recoveryAuthorityFile)
	if err != nil {
		log.Fatalf("failed to load recovery authority: %v", err)
	}
	if same, err := dataRoot.SameFile(recoveryAuthorityName, recoveryAuthorityFile); err != nil || !same {
		log.Fatalf("recovery authority key name changed during startup")
	}

	if _, err := dataRoot.Harden(); err != nil {
		log.Fatalf("failed to harden runtime data files: %v", err)
	}
	// After a large prune (the audit cleanup of migration 48) most of the file
	// is free pages; give them back once. A failure (disk space) is not fatal.
	if res, err := database.VacuumIfSparse(); err != nil {
		log.Printf("database vacuum skipped: %v", err)
	} else if res.Ran {
		log.Printf("database vacuumed: %.1f MB -> %.1f MB in %s",
			float64(res.BeforeBytes)/(1<<20), float64(res.AfterBytes)/(1<<20), res.Took.Round(time.Millisecond))
	}

	// Root context canceled on shutdown signal.
	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	// Webhook notifier (#72 MVP): mirror a curated subset of audit events to an
	// operator-configured webhook. Config lives in settings (webhook_url,
	// optional webhook_secret for HMAC signing, optional webhook_events filter
	// as comma-separated actions, optional webhook_format for chat services) and is resolved per delivery, so setting a
	// URL post-boot enables delivery without restart. The dispatcher consumes
	// the audit insert — the one choke point every subsystem's lifecycle events
	// already flow through — asynchronously and best-effort.
	webhookSink := webhook.New(func() (string, string) {
		url, _ := database.GetSetting("webhook_url")
		secret, _ := database.GetSetting("webhook_secret")
		return url, secret
	}).WithFormat(func() string {
		format, _ := database.GetSetting("webhook_format")
		return format
	})
	dispatcher := notifier.New(webhookSink, func() []string {
		raw, _ := database.GetSetting("webhook_events")
		if strings.TrimSpace(raw) == "" {
			return nil // dispatcher falls back to its curated defaults
		}
		return strings.Split(raw, ",")
	}, nil).WithEnrich(api.NotificationEnricher(database)).
		// Remember whether deliveries get through, so the dashboard can say
		// when they stop.
		WithResult(api.WebhookDeliveryRecorder(database))
	dispatcher.Start(rootCtx)
	// Dashboard change stream (GET /api/v1/events): audit entries and the
	// database's state writes become hints that make open dashboards reload.
	events := eventhub.New(eventhub.Options{})
	database.SetAuditNotify(func(e models.AuditLogEntry) {
		dispatcher.Publish(notifier.Event{
			Action: e.Action, EntityType: e.EntityType, EntityID: e.EntityID,
			Actor: e.Actor, Source: e.Source, Details: e.Details, Time: e.CreatedAt,
		})
		for _, ev := range eventhub.FromAudit(e.EntityType, e.EntityID) {
			events.Publish(ev)
		}
	})
	database.SetChangeNotify(func(topic, id string) {
		events.Publish(eventhub.Event{Topic: topic, ID: id})
	})

	// Live agent connection hub: agents dial out and hold a stream open, and the
	// orchestrator pushes config down it the instant it changes (works behind NAT).
	hub := agenthub.New()

	// Start the reconciliation engine: it syncs desired state (DB) with the
	// actual state on agents (routes) and at DNS providers (records).
	rec := reconciler.New(database, agentclient.New(), reconcilerInterval(database))
	rec.SetApplyAuthority(recoveryAuthority)
	rec.SetHub(hub)
	rec.SetDryRunDNS(dnsDryRun)
	rec.SetDryRunTunnel(tunnelDryRun)
	rec.Start(rootCtx)
	defer rec.Stop()

	// Central TLS renewal: a background loop re-issues certificates entering the
	// 30-day window, re-encrypts them at rest, and re-pushes the bundle to the
	// serving agent over its stream (the agent reloads). The agent is never probed
	// inbound; certs ride the agent-initiated stream (§7). Started only when an
	// ACME account can be constructed; failures here are non-fatal (the built-in
	// Caddy self-ACME fallback keeps hosts served).
	accountFile, _, accountErr := dataRoot.OpenOrCreateRegularWith("acme-account.key", orchtls.GenerateAccountKeyPEM)
	if accountErr != nil {
		log.Printf("tls: renewal disabled: securely opening account key: %v", accountErr)
	}
	if accountFile != nil {
		defer accountFile.Close()
	}
	var accountKey any
	if accountFile != nil {
		accountKey, accountErr = orchtls.LoadAccountKeyFile(accountFile)
		if accountErr == nil {
			if same, err := dataRoot.SameFile("acme-account.key", accountFile); err != nil || !same {
				accountErr = fmt.Errorf("account key name changed during startup")
			}
		}
		if accountErr != nil {
			log.Printf("tls: renewal disabled: %v", accountErr)
			accountKey = nil
		}
	}
	renewer := startRenewer(rootCtx, database, rec, accountKey, dryRunConfig{dns: dnsDryRun, acme: acmeDryRun, failMode: acmeFailMode})

	// Create API server, wiring in the hub + reconciler so the stream endpoint
	// works and domain changes push to connected agents immediately.
	srv := api.NewServer(database, version)
	srv.SetEventHub(events)
	srv.SetRecoveryAuthority(recoveryAuthority)
	srv.SetAgentHub(hub, rec)
	// Agent self-update (#73): fail stalled upgrades, run opt-in auto-upgrades.
	srv.StartUpgradeLoop(rootCtx)
	srv.StartReachLoop(rootCtx)
	// The external reachability check (check-host.net) runs only when an
	// operator presses its button; NP_REACH_EXTERNAL=false removes the button.
	// A dry-run orchestrator simulates it and never calls the service.
	if envBoolDefault("NP_REACH_EXTERNAL", true) {
		srv.SetExternalReach(reachext.NewCheckHost())
	} else {
		log.Printf("external reachability check switched off (NP_REACH_EXTERNAL)")
	}
	// Wire the DNS-takeover override so an operator can migrate an existing domain
	// whose public DNS predates NurProxy (overwrite a conflicting foreign record
	// with the desired CNAME, using the provider's own stored credentials).
	srv.SetDNSTakeover(rec)
	// Surface sandbox state so the dashboard can show a "dry-run" banner (#93).
	srv.SetDryRun(dnsDryRun, acmeDryRun)
	srv.SetTunnelDryRun(tunnelDryRun)
	// NP_DRY_RUN_TUNNEL_EVENT_DELAY (a duration such as "3s") shortens the
	// 60 s debounce of tunnel_down / tunnel_recovered for sandbox tests.
	if tunnelDryRun {
		if raw := strings.TrimSpace(os.Getenv("NP_DRY_RUN_TUNNEL_EVENT_DELAY")); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil && d >= time.Second {
				srv.SetTunnelEventDelay(d)
				log.Printf("dry-run: tunnel events after %s instead of 60s (NP_DRY_RUN_TUNNEL_EVENT_DELAY)", d)
			} else {
				log.Printf("dry-run: ignoring NP_DRY_RUN_TUNNEL_EVENT_DELAY=%q (want a duration of at least 1s)", raw)
			}
		}
	}
	srv.SetTunnelReconciler(rec)
	// Server discovery (#25): on-demand runs through the API plus a periodic
	// re-sync for sources with a sync interval.
	discoverySvc := discoverysvc.New(database, discoveryDryRun)
	discoverySvc.Start(rootCtx, time.Minute)
	srv.SetDiscovery(discoverySvc)
	// ACME-CA reachability probe (#91): a periodic GET of the ACME directory so
	// an orchestrator-egress problem shows up in /health and as a dashboard
	// banner instead of masquerading as per-domain issuance flakiness. The
	// directory URL is resolved from settings on every probe (production vs
	// staging switches post-boot are picked up). Skipped in ACME dry-run — the
	// CA is never contacted there.
	if !acmeDryRun {
		caProber := orchtls.NewCAProber(func() string {
			dir, _ := database.GetSetting("acme_directory")
			return dir
		})
		go caProber.Start(rootCtx, orchtls.DefaultCAProbeInterval)
		srv.SetCAStatus(caProber.Status)
	}
	// Wire the on-demand cert issuer so creating a central-TLS domain kicks
	// first-issuance immediately (§7). Nil when ACME could not be set up; the
	// periodic renewal scan remains the backstop.
	if renewer != nil {
		srv.SetCertIssuer(renewer)
	}
	// Sweep abandoned on-demand log tails (§15): a dashboard view that vanished
	// without a clean close is reaped and its agent told to stop tailing.
	srv.StartLogReaper(rootCtx)
	// Audit retention (audit_retention_days): first run 5 min after start, then daily.
	go database.RunAuditRetention(rootCtx, 5*time.Minute, 24*time.Hour)

	// Serve embedded dashboard + API
	mux := http.NewServeMux()
	mux.Handle("/api/", srv.Handler())

	// Opt-in MCP endpoint (off by default; 404s unless mcp_enabled=true). Mounted
	// at the root so it lives outside the dashboard's /api/ surface.
	mcpHandler := mcp.New(database, version)
	// The domain tools run the REST API's tunnel check (dry-run aware).
	mcpHandler.SetDomainChecker(srv)
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/mcp/", mcpHandler)

	// Prometheus metrics (#71): DB-backed gauges (agents/domains by status, cert
	// expiry, rate-limit holds), read lazily at scrape time. Gated with the admin
	// API key like MCP — fleet state is never world-readable; without a generated
	// key every scrape is 401.
	mux.Handle("/metrics", metrics.Handler(database))

	if web.HasUI {
		// Serve the embedded SPA dashboard.
		distFS, err := fs.Sub(web.Assets, "dist")
		if err != nil {
			_ = database.Close()
			log.Fatalf("failed to load embedded assets: %v", err)
		}
		dashboard, err := web.NewHandler(distFS)
		if err != nil {
			_ = database.Close()
			log.Fatalf("failed to index embedded assets: %v", err)
		}
		mux.Handle("/", dashboard)
	} else {
		// Headless build: no embedded dashboard. The API (/api/v1) and MCP (/mcp)
		// endpoints above are the entire surface.
		log.Printf("headless build: dashboard disabled — API at /api/v1, MCP at /mcp")
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "NurProxy headless build: no dashboard. Use the API at /api/v1.", http.StatusNotFound)
		})
	}

	// Start HTTP server. Timeouts harden the internet-facing listener against
	// Slowloris / idle-connection exhaustion: ReadHeaderTimeout caps how long a
	// client may dribble request headers, IdleTimeout reaps idle keep-alive conns,
	// and MaxHeaderBytes bounds header size. WriteTimeout is deliberately left
	// unset — the agent SSE stream and on-demand log-tail responses are long-lived.
	httpSrv := newHTTPServer(addrs[0], mux)

	// Graceful shutdown
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Println("shutting down...")
		rootCancel()
		// Bound shutdown so a stuck long-lived stream can't hang `systemctl stop`.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	listeners, err := bindAll(rootCtx, addrs, wait, 2*time.Second, func(addr string) (net.Listener, error) {
		return net.Listen("tcp", addr)
	})
	if err != nil {
		if rootCtx.Err() != nil {
			return
		}
		log.Fatalf("HTTP server: %v", err)
	}
	log.Printf("NurProxy %s listening on %s", version, strings.Join(addrs, ", "))
	serveErr := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func(ln net.Listener) { serveErr <- httpSrv.Serve(ln) }(ln)
	}
	for range listeners {
		if err := <-serveErr; err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}
}

// usageText is the command overview printed by `nurproxy help` and for a
// typo'd subcommand.
const usageText = `usage: nurproxy [command] [flags]

Run on the orchestrator host (no running server needed):
  install, uninstall      manage the system service
  backup, restore         back up / restore the data directory
  auth reset-password     set a new admin password (forgotten password)
  db version              show the database schema version
  db vacuum               give the space of deleted rows back to the file system
  permissions             safely restrict orchestrator data files
  version                 print the version

Talk to a running orchestrator (--url, --key or --password; each supports -h):
  agent      list, status, adopt, update, upgrade, delete agents
  server     list, add, update, delete backend servers
  domain     list, get, add, update, delete domains, certificates, routes
  cert       list certificates with expiry and state
  provider   DNS providers; zone: their zones
  discovery  server discovery sources
  audit      what happened, who did it (filters: --problems, --entity, --since)
  apikey     list, create, revoke admin API keys
  auth       setup, status

Running nurproxy without a command starts the orchestrator
(flags: -port, -listen, -data-dir, -dry-run).
`

// failUnknownCommand exits non-zero for a typo'd subcommand. A first argument
// that looks like a flag is not a subcommand and returns, so flag-only
// invocations (nurproxy -port 9000) keep starting the server.
func failUnknownCommand(arg string) {
	if strings.HasPrefix(arg, "-") {
		return
	}
	fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", arg, usageText)
	os.Exit(1)
}

// newHTTPServer builds the orchestrator's HTTP server with hardened timeouts.
// ReadHeaderTimeout and IdleTimeout defend the internet-facing listener against
// Slowloris and idle-connection exhaustion, and MaxHeaderBytes caps header size.
// WriteTimeout is intentionally omitted: the agent SSE stream and on-demand
// log-tail are long-lived responses that a write deadline would sever.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// startRenewer constructs the central TLS Renewer and launches its loop in a
// background goroutine. It loads (or generates) the persistent ACME account key
// from the data dir and reads the operator-set acme_email / acme_directory
// settings. Any setup failure is logged and renewal is simply skipped — it must
// never block orchestrator startup, and hosts still serve via stored certs or
// the Caddy self-ACME fallback.
// dryRunConfig carries the sandbox flags resolved from env/CLI into the renewer
// wiring (#93): dns mocks the DNS provider, acme mocks the CA (self-signed
// issuance), and failMode optionally injects an ACME failure path.
type dryRunConfig struct {
	dns      bool
	acme     bool
	failMode string
}

func startRenewer(ctx context.Context, database *db.DB, rec *reconciler.Reconciler, accountKey any, dry dryRunConfig) *orchtls.Renewer {
	if accountKey == nil {
		return nil
	}

	// In ACME sandbox mode the CA is never contacted: a dry-run client mints a
	// self-signed bundle (and can inject failures) so the full issuance/renewal
	// loop runs with no LE rate-limit risk and no contact email required. Otherwise
	// the real lego-backed client reads the contact email + directory from settings
	// at issuance time, so configuring them post-boot takes effect without a restart.
	var acmeClient orchtls.ACMEClient
	if dry.acme {
		acmeClient = orchtls.NewDryRunACMEClient(nil, dry.failMode)
	} else {
		acmeClient = &settingsACMEClient{db: database, accountKey: accountKey}
	}
	issuer := orchtls.NewIssuer(acmeClient, nil)
	store := reconciler.NewCertRenewalStore(database)
	store.SetDryRunDNS(dry.dns)
	// A sandbox issuance is audited as "dryrun" so its events are never mistaken
	// for real certificate changes.
	auditSource := models.AuditSourceSystem
	if dry.acme {
		auditSource = models.AuditSourceDryRun
	}
	renewer := orchtls.NewRenewer(store, issuer, orchtls.RenewerConfig{
		Reloader: rec,
		Audit:    &dbAuditSink{db: database, source: auditSource},
	})

	go renewer.Start(ctx)
	go store.WatchAdoptionHolds(ctx, 30*time.Second, renewer.EnsureCertForHost)
	log.Printf("tls: central renewal + first-issuance loop started (window %s)", orchtls.DefaultRenewWindow)
	return renewer
}

// settingsACMEClient is an orchtls.ACMEClient that resolves the ACME contact
// email + directory URL from settings on each issuance, then delegates to a lego
// client built with the persistent account key. Reading settings lazily means an
// email set after boot (setup wizard or Settings) enables issuance immediately,
// with no restart. An unset email returns orchtls.ErrACMENotConfigured, which the
// renewer treats as a quiet skip.
type settingsACMEClient struct {
	db *db.DB
	// accountKey is the persistent ACME account key (crypto.PrivateKey, which is
	// an alias for any; typed as any here to avoid shadowing the project's crypto
	// package imported in this file).
	accountKey any
}

func (c *settingsACMEClient) ObtainViaDNS01(ctx context.Context, names []string, solver orchtls.DNSSolver) (*orchtls.CertResult, error) {
	email, _ := c.db.GetSetting("acme_email")
	if strings.TrimSpace(email) == "" {
		return nil, orchtls.ErrACMENotConfigured
	}
	caDir, _ := c.db.GetSetting("acme_directory")
	client, err := orchtls.NewLegoClient(orchtls.LegoConfig{
		Email:      email,
		CADirURL:   caDir,
		AccountKey: c.accountKey,
	})
	if err != nil {
		return nil, err
	}
	return client.ObtainViaDNS01(ctx, names, solver)
}

// dbAuditSink writes renewal audit events to the orchestrator audit log,
// satisfying tls.AuditSink (invariant #5: every config change — including cert
// renewal — is audited with source + actor). source is "system" for real
// issuance and "dryrun" in ACME sandbox mode. A zero source falls back to system.
type dbAuditSink struct {
	db     *db.DB
	source models.AuditSource
}

func (s *dbAuditSink) Audit(entityType, entityID, action, details string) {
	source := s.source
	if source == "" {
		source = models.AuditSourceSystem
	}
	entry := &models.AuditLogEntry{
		EntityType: entityType,
		EntityID:   entityID,
		Action:     action,
		Actor:      "renewer",
		Source:     source,
		Details:    details,
	}
	if err := s.db.InsertAuditLog(entry); err != nil {
		log.Printf("tls: failed to insert renewal audit log: %v", err)
	}
}

// envBool reports whether an env var is set to a truthy value (1/true/yes/on).
func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// envBoolDefault returns the env var's boolean value, or def when it is unset.
// Used for the per-subsystem dry-run overrides, which default to the global flag.
func envBoolDefault(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// reconcilerInterval reads the reconciler_interval setting (in seconds) from the
// database, falling back to 60s when unset or invalid.
func reconcilerInterval(database *db.DB) time.Duration {
	const def = 60 * time.Second
	v, err := database.GetSetting("reconciler_interval")
	if err != nil || v == "" {
		return def
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs < 5 {
		return def
	}
	return time.Duration(secs) * time.Second
}
