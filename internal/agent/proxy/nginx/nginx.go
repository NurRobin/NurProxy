// Package nginx implements the externally-installed nginx (Debian/Ubuntu first)
// as the "nginx" proxy backend behind the agent-side proxy.Proxy interface (§5,
// §13 phase 5).
//
// Render emits a native server block via the pure nginxgen renderer. Apply is
// the atomic file dance (§10): snapshot the current on-disk file (also a store
// version) → write a temp file in the config dir → Validate (nginx -t) → on
// success atomic-rename into sites-available, symlink into sites-enabled, and
// nginx -s reload → on failure discard the temp, restore the snapshot, and
// surface the error via health. The proxy is never left non-serving (rollback).
//
// Error attribution (§10): nginx -t validates the WHOLE config, so a pre-existing
// operator error can trip our apply. AttributeNginxTestError parses the file:line
// from the nginx output and, when the fault is outside the file we wrote,
// surfaces "error in your existing config at X:N" with an inline jump-to-file
// signal (we manage the dir, so the file is reachable).
//
// It mirrors the DNS provider plugin pattern: the backend registers a Factory in
// init() so it can be resolved by name through the proxy registry. The host
// commands (nginx -t / nginx -s reload) are injected so the pure orchestration
// — snapshot/write/rename/symlink/rollback — is unit-testable via t.TempDir
// without a real nginx; the real binary path is exercised by the integration
// package (next slice).
package nginx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy/certstore"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// backendName is the registry key for the externally-installed nginx backend.
const backendName = "nginx"

// tempSuffix is appended to a managed file name while a new version is being
// validated, before the atomic rename into place (§10). It lives in the same
// directory so the rename is atomic (same filesystem).
const tempSuffix = ".nurproxy-tmp"

func init() {
	proxy.Register(backendName, func(cfg proxy.Config) (proxy.Proxy, error) {
		b := New(cfg)
		return b, nil
	})
}

// Runner abstracts the two privileged host commands the backend needs (§12):
// validate (nginx -t) and reload (nginx -s reload). It is an interface so Apply's
// orchestration is testable without a real nginx, and so the agent can wire a
// scoped-sudoers runner without the backend caring how the privilege is granted.
type Runner interface {
	// Test runs the config validation (nginx -t) and returns its combined output
	// and an error if the config is invalid. The output is parsed for error
	// attribution even on success==false.
	Test(ctx context.Context) (output string, err error)
	// Reload reloads the running nginx (nginx -s reload). A reload error after a
	// passing Test is unexpected and surfaced to the caller.
	Reload(ctx context.Context) error
}

// Backend drives an externally-installed nginx behind the proxy.Proxy interface.
// It owns files under sites-available / sites-enabled and reloads via the
// injected Runner.
type Backend struct {
	// errorPages holds the custom error pages of the latest push; Render
	// writes a route's page into errorPageDir.
	errorPages proxy.ErrorPageFiles
	// layout is the resolved sites-available / sites-enabled directory pair (§9).
	layout Layout
	// version is the parsed nginx version reported in Info, empty if unknown.
	version string
	// binary is the resolved nginx binary path, empty if not detected.
	binary string
	// logPaths are the error/access logs surfaced in the dashboard (§15).
	logPaths []string
	// runner runs nginx -t / reload; injectable for tests and scoped-sudoers wiring.
	runner Runner
	// certs resolves on-disk cert/key paths for TLS routes (§7). Nil when no cert
	// directory is configured: TLS routes then render without a cert and nginxgen
	// drops the TLS listener with a warning (invariant #4).
	certs *certstore.Store
	// errorLogLevel reports that a per-route error_log at
	// nginxgen.DefaultErrorLogPath is safe on this host (see
	// errorLogPathMatches). Probed once at construction.
	errorLogLevel bool
	// realIP reports that nginx has ngx_http_realip_module, so the vhost can
	// take the visitor address from a trusted proxy's header.
	realIP bool
}

// New builds an nginx backend from the agent's per-backend Config (§9). It
// resolves the sites-available/enabled layout from the detected config dir,
// attaches a cert store when CertDir is set, and defaults the Runner to one that
// shells out to the nginx binary (overridable in tests).
func New(cfg proxy.Config) *Backend {
	binary := cfg.Binary
	if binary == "" {
		if p, err := exec.LookPath("nginx"); err == nil {
			binary = p
		}
	}
	b := &Backend{
		layout:   ResolveLayout(cfg.ConfigDir),
		binary:   binary,
		logPaths: cfg.LogPaths,
		runner:   &execRunner{binary: binary, reloadCmd: cfg.ReloadCmd, testCmd: cfg.TestCmd},
	}
	// Record the nginx version (used to pick the HTTP/2 render syntax, §5). Prefer
	// the value the caller already detected; otherwise probe the binary ourselves so
	// the version is never silently empty (which would default to the >=1.25.1
	// `http2 on;` form and break `nginx -t` on older nginx).
	b.version = cfg.Version
	if b.version == "" && binary != "" {
		b.version = probeNginxVersion(binary)
	}
	if cfg.CertDir != "" {
		b.certs = certstore.New(cfg.CertDir, cfg.EncryptKey)
	}
	b.errorLogLevel = errorLogPathMatches(binary)
	b.realIP = hasRealIPModule(binary)
	return b
}

// hasRealIPModule reports whether `<binary> -V` lists ngx_http_realip_module.
// It is not built by default from source, and set_real_ip_from is an unknown
// directive without it, which would fail `nginx -t` for every vhost.
func hasRealIPModule(binary string) bool {
	if binary == "" {
		return false
	}
	out, err := exec.Command(binary, "-V").CombinedOutput()
	if err != nil {
		return false
	}
	return realIPCompiled(string(out))
}

// realIPCompiled reports whether `nginx -V` output names the realip module.
func realIPCompiled(versionOutput string) bool {
	for _, field := range strings.Fields(versionOutput) {
		if field == "--with-http_realip_module" {
			return true
		}
	}
	return false
}

// probeNginxVersion runs `<binary> -v` and parses the version (e.g. "1.18.0").
// It is best-effort: any failure yields "" and the renderer then defaults to the
// modern `http2 on;` syntax. nginx prints its version banner to stderr, so the
// combined output is read.
func probeNginxVersion(binary string) string {
	out, err := exec.Command(binary, "-v").CombinedOutput()
	if err != nil {
		return ""
	}
	return proxy.ParseVersion(proxy.KindNginx, string(out))
}

// WithRunner overrides the host-command runner (tests, scoped-sudoers wiring).
// Returns the receiver for chaining.
func (b *Backend) WithRunner(r Runner) *Backend {
	b.runner = r
	return b
}

// WithVersion records the detected nginx version for Info reporting. Returns the
// receiver for chaining.
func (b *Backend) WithVersion(v string) *Backend {
	b.version = v
	return b
}

// Info reports the backend's identity and resolved paths (§5). ConfigDir is the
// sites-available directory the backend owns.
func (b *Backend) Info() proxy.Info {
	return proxy.Info{
		Kind:         proxy.KindNginx,
		Version:      b.version,
		BinaryPath:   b.binary,
		ConfigDir:    b.layout.Available,
		ManagedRoots: b.ProbeDirs(),
		LogPaths:     b.logPaths,
	}
}

// Detect reports whether nginx is installed on this host: a resolved binary
// path means usable. A missing binary is "not present here" (false, nil), not an
// error — detection itself did not fail.
func (b *Backend) Detect(ctx context.Context) (bool, error) {
	return b.binary != "", nil
}

// Capabilities reports the options this nginx renderer supports (§8). All listed
// options are expressible in the server block nginxgen emits; rate limiting uses
// the always-compiled-in ngx_http_limit_req_module, so it is advertised. Central
// TLS (provided certs via InstallCerts) is supported when a cert store is
// configured. A per-domain error log level is only advertised when the host's
// error log is the one nginxgen writes to.
func (b *Backend) Capabilities() proxy.Capabilities {
	return proxy.Capabilities{
		ReverseProxy:  true,
		WebSocket:     true,
		ForceHTTPS:    true,
		CustomHeaders: true,
		PathRewrite:   true,
		BasicAuth:     true,
		IPFilter:      true,
		RateLimit:     true,
		CentralTLS:    b.certs != nil,
		AccessLog:     true,
		ErrorLogLevel: b.errorLogLevel,
		PathRoutes:    true,
		ErrorPage:     true,
		// The maintenance page travels and is stored like an error page.
		Maintenance: true,
		// Only with ngx_http_realip_module; without it the orchestrator does
		// not send Route.ClientIP at all.
		ClientIPHeader: b.realIP,
	}
}

// Render turns a backend-neutral route into a file Artifact: the content is the
// nginx http-preamble plus server block produced by the pure nginxgen renderer,
// and the target is the sites-available path nurproxy-<host>.conf. Dropped
// options (invariant #4) are logged here and carried back in the apply-ACK so
// the orchestrator audits each one; they never fail the render.
func (b *Backend) Render(ctx context.Context, route proxymodel.Route) (proxy.Artifact, error) {
	in := nginxgen.Input{Route: route, NginxVersion: b.version}
	// Resolve provided-cert paths for a TLS route so the renderer can emit the
	// listener; a missing store or cert leaves the paths empty and nginxgen drops
	// the TLS listener with a warning rather than referencing a missing file.
	if !route.IsRaw() && route.Host != "" && b.certs != nil {
		if paths, err := b.certs.CertPaths(route.Host); err == nil {
			in.CertPath = paths.CertPath
			in.KeyPath = paths.KeyPath
		}
	}
	// Materialize the htpasswd file for a basic-auth route and point the renderer at
	// it, so basic auth actually works instead of being dropped (§6 capability). The
	// password is already a bcrypt hash in the intent (the plaintext never travels);
	// nginx's crypt() validates the $2y$/$2a$ entry. A write failure leaves AuthFile
	// empty, so nginxgen degrades to dropping basic auth with a warning rather than
	// referencing a missing file (invariant #4).
	if !route.IsRaw() && route.Host != "" && route.BasicAuth != nil &&
		route.BasicAuth.Username != "" && route.BasicAuth.PasswordHash != "" {
		if authPath, err := b.writeHtpasswd(route.Host, route.BasicAuth.Username, route.BasicAuth.PasswordHash); err != nil {
			slog.WarnContext(ctx, "nginx: could not write htpasswd; basic auth will be dropped",
				slog.String("host", route.Host), slog.Any("err", err))
		} else {
			in.AuthFile = authPath
		}
	}

	// Write the route's custom error page into the page directory. A failure
	// renders the route without the page, and the renderer reports that as a
	// dropped option.
	if !route.IsRaw() && route.Host != "" && route.Maintenance == nil {
		pagePath, err := b.errorPages.Sync(b.errorPageDir(), route.ErrorPage)
		if err != nil {
			slog.WarnContext(ctx, "nginx: could not write the custom error page; serving without it",
				slog.String("host", route.Host), slog.Any("err", err))
		}
		in.ErrorPagePath = pagePath
	}
	// In maintenance the maintenance page takes the error page's place. It is
	// a pushed page like an error page and shares its directory; without the
	// file the route still answers 503.
	if m := route.Maintenance; m != nil && !route.IsRaw() && route.Host != "" {
		pagePath, err := b.errorPages.Sync(b.errorPageDir(), &proxymodel.ErrorPageRef{Digest: m.PageDigest})
		if err != nil {
			slog.WarnContext(ctx, "nginx: could not write the maintenance page; answering 503 without it",
				slog.String("host", route.Host), slog.Any("err", err))
		}
		in.MaintenancePagePath = pagePath
	}

	res, err := nginxgen.Render(in)
	if err != nil {
		return proxy.Artifact{}, fmt.Errorf("rendering nginx config for %q: %w", route.Host, err)
	}
	warnings := make([]string, 0, len(res.Warnings))
	for _, w := range res.Warnings {
		slog.WarnContext(ctx, "nginx: dropped unsupported proxy option",
			slog.String("host", route.Host),
			slog.String("option", w.Option),
			slog.String("reason", w.Reason))
		warnings = append(warnings, w.String())
	}

	var content strings.Builder
	if res.HTTPPreamble != "" {
		content.WriteString(res.HTTPPreamble)
		if !strings.HasSuffix(res.HTTPPreamble, "\n") {
			content.WriteString("\n")
		}
		content.WriteString("\n")
	}
	content.WriteString(res.Server)

	return proxy.Artifact{
		Target: proxy.Target{
			Kind: proxy.TargetKindFile,
			Path: b.layout.AvailablePath(route.Host),
		},
		Content:  proxy.StampManagedArtifact(content.String()),
		Enabled:  true,
		Warnings: warnings,
	}, nil
}

// ReadManaged reads the vhost files in sites-available for adoption upload and
// drift checks (§4, §11). It reads ALL files (no whitelist): Existing-mode
// adoption tracks the operator's hand-written vhosts too — there is nothing to
// guard against by scoping, because NurProxy never auto-overwrites a file
// without an explicit Accept. Files with both the managed filename and exact
// on-disk provenance marker are returned with Adopted=false; every other file is an
// operator-authored config, returned with Adopted=true so the orchestrator
// stores it as Source: manual, version 1. Enabled reports whether the
// sites-enabled symlink is present.
func (b *Backend) ReadManaged(ctx context.Context) ([]proxy.Artifact, error) {
	entries, err := os.ReadDir(b.layout.Available)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading nginx sites-available %q: %w", b.layout.Available, err)
	}
	var arts []proxy.Artifact
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		// Skip our own in-flight temp files and per-vhost htpasswd sidecars so a
		// concurrent apply or a basic-auth file never surfaces as an adopted artifact.
		if strings.HasSuffix(name, tempSuffix) || strings.HasSuffix(name, htpasswdSuffix) {
			continue
		}
		path := filepath.Join(b.layout.Available, name)
		data, marked, _, err := proxy.ReadManagedArtifactFile(path)
		if err != nil {
			if errors.Is(err, proxy.ErrManagedArtifactNotRegular) {
				continue
			}
			return nil, fmt.Errorf("reading nginx config %q: %w", path, err)
		}
		// Debian: activation is an entry in sites-enabled — a symlink (canonical) or
		// a copied regular file (some operators activate that way). RHEL conf.d:
		// presence in the dir is the activation, so a read file is enabled by
		// definition.
		enabled := true
		if !b.layout.IsConfD() {
			enabled = activationPresent(filepath.Join(b.layout.Enabled, name))
		}
		arts = append(arts, proxy.Artifact{
			Target:  proxy.Target{Kind: proxy.TargetKindFile, Path: path},
			Content: string(data),
			Enabled: enabled,
			Adopted: !IsManagedFile(name) || !marked,
		})
	}
	return arts, nil
}

// Apply writes, validates, and activates the given artifacts atomically (§10).
// Per artifact it: snapshots the current on-disk content, writes a temp file in
// sites-available, then after all temps are staged runs nginx -t once (it
// validates the whole config). On a passing test it atomic-renames each temp into
// place, ensures the sites-enabled symlink, then nginx -s reload. On a failing
// test or reload it discards every temp and restores each snapshot, leaving the
// proxy serving exactly what it served before (rollback). The error carries the
// attribution so the caller can tell "we broke it" from "your existing config".
func (b *Backend) Apply(ctx context.Context, arts []proxy.Artifact) error {
	if len(arts) == 0 {
		return nil
	}
	if b.runner == nil {
		return errors.New("nginx: no command runner configured")
	}
	if err := os.MkdirAll(b.layout.Available, 0o755); err != nil {
		return fmt.Errorf("ensuring sites-available %q: %w", b.layout.Available, err)
	}
	if !b.layout.IsConfD() {
		if err := os.MkdirAll(b.layout.Enabled, 0o755); err != nil {
			return fmt.Errorf("ensuring sites-enabled %q: %w", b.layout.Enabled, err)
		}
	}

	staged := make([]*stagedFile, 0, len(arts))
	// rollback discards every temp and restores every snapshot. It is deferred-safe
	// and idempotent: a committed file's snapshot restore is skipped via committed.
	rollback := func() {
		for _, s := range staged {
			_ = os.Remove(s.tempPath)
			if s.committed {
				continue
			}
			s.restoreSnapshot()
		}
	}

	for _, art := range arts {
		dest := art.Target.Path
		if dest == "" {
			rollback()
			return errors.New("nginx apply: artifact has empty target path")
		}
		s, err := snapshot(dest)
		if err != nil {
			rollback()
			return fmt.Errorf("snapshotting %q: %w", dest, err)
		}
		s.tempPath = dest + tempSuffix
		// Register the staged file in the rollback set BEFORE overwriting the live
		// path, so any later failure in this iteration (e.g. a symlink clash on a
		// copied sites-enabled file) still restores dest's prior content rather than
		// leaving the new config live. staged holds pointers so the symlink fields
		// set below are visible to rollback.
		sp := &s
		staged = append(staged, sp)
		if err := os.WriteFile(sp.tempPath, []byte(art.Content), 0o644); err != nil {
			rollback()
			return fmt.Errorf("writing temp config %q: %w", sp.tempPath, err)
		}
		// Stage the temp at the live path so nginx -t validates the new content. The
		// snapshot lets us restore on failure.
		if err := os.WriteFile(dest, []byte(art.Content), 0o644); err != nil {
			rollback()
			return fmt.Errorf("staging config %q: %w", dest, err)
		}
		// Debian: ensure the sites-enabled symlink. RHEL conf.d: the file's presence
		// in the dir is the activation, so there is no symlink step.
		if art.Enabled && !b.layout.IsConfD() {
			link := b.enabledLinkFor(dest)
			sp.enabledLink = link
			sp.linkPreexisted = symlinkPresent(link)
			if err := ensureSymlink(dest, link); err != nil {
				rollback()
				return fmt.Errorf("enabling %q: %w", dest, err)
			}
		}
	}

	out, err := b.runner.Test(ctx)
	if err != nil {
		attr := AttributeNginxTestError(out, artifactTargets(arts)...)
		rollback()
		return validationFailure(out, err, attr)
	}

	if err := b.runner.Reload(ctx); err != nil {
		rollback()
		return proxy.NewFailure(proxy.KindNginx, proxy.FailurePhaseReload, err.Error(), err)
	}

	// Commit: the staged content is live and valid; drop the temps and mark
	// committed so a later rollback (there is none past here) would not revert.
	for i := range staged {
		_ = os.Remove(staged[i].tempPath)
		staged[i].committed = true
	}
	slog.InfoContext(ctx, "nginx: applied config",
		slog.Int("artifacts", len(arts)),
		slog.String("sites_available", b.layout.Available),
		slog.Bool("confd_layout", b.layout.IsConfD()))
	return nil
}

// Remove deletes a managed vhost: its sites-enabled symlink and the
// sites-available file, then reloads so nginx drops the vhost (§3, no ghosts). A
// missing file is not an error (already gone). The reload runs only after the
// files are gone so a removed domain stops serving promptly.
func (b *Backend) Remove(ctx context.Context, target proxy.Target) error {
	if target.Path == "" {
		return errors.New("nginx remove: empty target path")
	}
	// Debian: drop the sites-enabled symlink first. RHEL conf.d: no symlink, the
	// file's removal below is the deactivation.
	if !b.layout.IsConfD() {
		link := b.enabledLinkFor(target.Path)
		if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing symlink %q: %w", link, err)
		}
	}
	if err := os.Remove(target.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing config %q: %w", target.Path, err)
	}
	// Drop the per-vhost htpasswd sidecar, if any, so no stale credential file lingers.
	if auth := strings.TrimSuffix(target.Path, confSuffix) + htpasswdSuffix; auth != target.Path {
		_ = os.Remove(auth)
	}
	// Scrub the host's centrally-issued cert/key artifacts (incl. any decrypted
	// .key.plain) so a removed domain leaves no private key on disk.
	b.removeCerts(ctx, target.Path)
	if b.runner != nil {
		if err := b.runner.Reload(ctx); err != nil {
			return proxy.NewFailure(proxy.KindNginx, proxy.FailurePhaseReload, err.Error(), err)
		}
	}
	return nil
}

// removeCerts deletes the cert store artifacts for the host a managed config
// path belongs to. Managed files are named nurproxy-<base>.conf where <base> is
// the cert store's sanitized host; an operator-authored config (no nurproxy-
// prefix) has no NurProxy-issued cert, so it is skipped. A nil cert store (no
// CertDir configured) is a no-op. Errors are logged, not fatal: failing to
// scrub a stale key must not block the domain removal/reload.
func (b *Backend) removeCerts(ctx context.Context, configPath string) {
	if b.certs == nil {
		return
	}
	name := filepath.Base(configPath)
	if !IsManagedFile(name) {
		return
	}
	base := strings.TrimSuffix(strings.TrimPrefix(name, managedPrefix), confSuffix)
	if err := b.certs.Remove(base); err != nil {
		slog.WarnContext(ctx, "nginx: could not remove cert artifacts for removed vhost",
			slog.String("config", configPath), slog.Any("err", err))
	}
}

// Prune removes every marker-proven NurProxy-generated vhost in
// sites-available whose path is not in keep, then reloads once if anything was
// removed (§3, no ghost vhosts on domain delete). It rides the agent's dial-out
// stream — applyIntents calls it with the full desired set, so a deleted domain's
// file is gone on the next push without any inbound probe (invariant #2). Operator
// unproven configs are never touched. A missing file is not an error.
func (b *Backend) Prune(ctx context.Context, keep []proxy.Target) (int, error) {
	wanted := make(map[string]bool, len(keep))
	for _, t := range keep {
		if t.Path != "" {
			wanted[t.Path] = true
		}
	}
	entries, err := os.ReadDir(b.layout.Available)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("reading nginx sites-available %q: %w", b.layout.Available, err)
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		// Only ever prune our own generated files; never an operator's adopted config.
		if !IsManagedFile(name) || strings.HasSuffix(name, tempSuffix) {
			continue
		}
		path := filepath.Join(b.layout.Available, name)
		if wanted[path] {
			continue
		}
		identity, marked, err := proxy.CaptureManagedRecoveryPath(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, proxy.ErrManagedArtifactNotRegular) {
				continue
			}
			return removed, fmt.Errorf("checking orphan config %q: %w", path, err)
		}
		if !marked {
			continue
		}
		host := recoveryHostFromFileBase(strings.TrimSuffix(strings.TrimPrefix(name, managedPrefix), confSuffix))
		identities := []proxy.RecoveryPathIdentity{identity}
		if !b.layout.IsConfD() {
			link := b.enabledLinkFor(path)
			if linkIdentity, linkErr := proxy.CaptureRecoveryPath(link); linkErr == nil && linkIdentity.Exists && recoveryLinkTargets(linkIdentity, filepath.Dir(linkIdentity.Path), identity.Path) {
				identities = append(identities, linkIdentity)
			}
		}
		identities = appendExistingRecoveryPaths(identities, strings.TrimSuffix(path, confSuffix)+htpasswdSuffix)
		if b.certs != nil {
			identities = appendExistingRecoveryPaths(identities, b.certs.AllRecoveryPaths(host)...)
		}
		if err := proxy.RemoveRecoveryCandidatePaths(proxy.NewRecoveryCandidate(recoverymodel.ActionPruneManagedOrphan, host, identities...)); err != nil {
			return removed, fmt.Errorf("removing orphan config %q: %w", path, err)
		}
		removed++
	}
	if removed > 0 && b.runner != nil {
		if err := b.runner.Reload(ctx); err != nil {
			return removed, proxy.NewFailure(proxy.KindNginx, proxy.FailurePhaseReload, err.Error(), err)
		}
	}
	return removed, nil
}

// Validate checks the live config (nginx -t) without applying changes. A test
// failure is returned with its attribution so the caller can distinguish our
// config from the operator's existing config (§10).
func (b *Backend) Validate(ctx context.Context) error {
	if b.runner == nil {
		return errors.New("nginx: no command runner configured")
	}
	out, err := b.runner.Test(ctx)
	if err != nil {
		return validationFailure(out, err, AttributeNginxTestError(out, ""))
	}
	return nil
}

// InstallCerts writes the centrally-issued cert bundles to the cert store (§7),
// before Apply of any config that references them (preflight ordering). When no
// cert store is configured it is a logged no-op (a TLS route then renders without
// a cert and nginxgen drops the TLS listener with a warning, invariant #4). Certs
// arrive over the agent-initiated stream — never an inbound probe (invariant #2).
func (b *Backend) InstallCerts(ctx context.Context, certs []proxy.CertBundle) error {
	if len(certs) == 0 {
		return nil
	}
	if b.certs == nil {
		slog.WarnContext(ctx, "nginx: no cert store configured; skipping central cert install (TLS listeners dropped)",
			slog.Int("bundles", len(certs)))
		return nil
	}
	changed := 0
	for _, c := range certs {
		paths, err := b.certs.Install(certstore.Bundle{Host: c.Host, CertPEM: c.CertPEM, KeyPEM: c.KeyPEM, MaterializePlain: c.MaterializeKey})
		if err != nil {
			return proxy.NewFailure(proxy.KindNginx, proxy.FailurePhaseCertInstall, err.Error(), err)
		}
		if !paths.Changed {
			continue
		}
		changed++
		slog.InfoContext(ctx, "nginx: installed central cert bundle",
			slog.String("host", c.Host),
			slog.String("cert_path", paths.CertPath),
			slog.Bool("key_encrypted_at_rest", paths.Encrypted))
	}
	slog.InfoContext(ctx, "nginx: central cert bundles checked", slog.Int("bundles", len(certs)), slog.Int("changed", changed))
	return nil
}

func validationFailure(output string, err error, attr ErrAttribution) *proxy.Failure {
	failure := proxy.NewFailure(proxy.KindNginx, proxy.FailurePhaseValidate, output, err)
	if attr.Located {
		failure.SetLocation(attr.File, attr.Line, attr.Ours)
	}
	failure.Permission = failure.Permission || attr.Permission
	return failure
}

// enabledLinkFor returns the sites-enabled symlink path for a sites-available
// file: same base name in the Enabled directory.
func (b *Backend) enabledLinkFor(availablePath string) string {
	return filepath.Join(b.layout.Enabled, filepath.Base(availablePath))
}

// htpasswdSuffix names the per-vhost basic-auth file the agent maintains beside the
// managed config. It is NOT a .conf, so nginx's include glob never loads it and
// ReadManaged/Prune treat it as auxiliary (skipped from the artifact set, removed
// alongside its vhost).
const htpasswdSuffix = ".htpasswd"

// errorPageDir holds the custom error pages, one file per page digest, in a
// subdirectory of the config dir: the workers can read it, no include
// pattern loads it, and agents before the error page feature skip
// directories when they read the config dir.
func (b *Backend) errorPageDir() string {
	return filepath.Join(b.layout.Available, proxy.ExistingErrorPageDirName)
}

// PruneErrorPages implements proxy.ErrorPagePruner.
func (b *Backend) PruneErrorPages() error {
	return b.errorPages.Prune(b.errorPageDir())
}

// SetErrorPages implements proxy.ErrorPageReceiver. It also removes the page
// files no recent push carries.
func (b *Backend) SetErrorPages(pages []proxymodel.ErrorPage, _ []string) {
	if err := b.errorPages.Set(b.errorPageDir(), pages); err != nil {
		slog.Warn("nginx: could not remove error pages no route uses", slog.Any("err", err))
	}
}

// authFilePath is the htpasswd path for a host's managed vhost: the same
// nurproxy-<host> base in the config dir, with a .htpasswd suffix.
func (b *Backend) authFilePath(host string) string {
	conf := b.layout.AvailablePath(host)
	return strings.TrimSuffix(conf, confSuffix) + htpasswdSuffix
}

// writeHtpasswd writes "user:hash" to the host's htpasswd file (creating the config
// dir if needed) and returns its path. The hash is the bcrypt entry from the intent.
func (b *Backend) writeHtpasswd(host, user, hash string) (string, error) {
	if err := os.MkdirAll(b.layout.Available, 0o755); err != nil {
		return "", fmt.Errorf("ensuring config dir %q: %w", b.layout.Available, err)
	}
	path := b.authFilePath(host)
	line := fmt.Sprintf("%s:%s\n", user, hash)
	if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
		return "", fmt.Errorf("writing htpasswd %q: %w", path, err)
	}
	return path, nil
}

// ProbeDirs reports the directories the agent must be able to write to manage
// nginx (§12): sites-available always, plus sites-enabled on the Debian layout
// (the symlink-activation dir). The RHEL conf.d layout has no separate enable
// dir, so only the one directory is returned. The startup permission probe
// (permcheck) writes a throwaway file in each to confirm the group/ownership
// grant before any real apply.
func (b *Backend) ProbeDirs() []string {
	if b.layout.IsConfD() {
		return []string{b.layout.Available}
	}
	return []string{b.layout.Available, b.layout.Enabled}
}

// Runner exposes the backend's config-validate/reload runner so the startup
// permission probe can confirm the scoped-sudoers reload grant (§12) without
// the backend depending on the probe package. It satisfies permcheck.TestRunner.
func (b *Backend) Runner() Runner { return b.runner }

// ReloadHint returns the reload command the operator must allow via a scoped
// sudoers entry (§12), woven into the probe's actionable health message. It is
// the per-agent override when set, else the default nginx reload invocation.
func (b *Backend) ReloadHint() string {
	if r, ok := b.runner.(*execRunner); ok && r.reloadCmd != "" {
		return r.reloadCmd
	}
	bin := b.binary
	if bin == "" {
		bin = "nginx"
	}
	return bin + " -s reload"
}

// ResolvedCommands returns the exact test and reload command strings this
// backend will run (binary+args), so a later slice can feed permcheck's
// remediation builder the scoped-sudoers commands without re-deriving them. It
// mirrors execRunner.command: a per-agent override is returned verbatim;
// otherwise the resolved binary is joined with the default args (-t, -s reload).
// When the runner is not the default execRunner (e.g. a test fake) the defaults
// are derived from the backend's resolved binary.
func (b *Backend) ResolvedCommands() (test string, reload string) {
	if r, ok := b.runner.(*execRunner); ok {
		// Return the privileged command the agent actually runs via sudo, with the
		// binary resolved to an absolute path — a scoped sudoers entry must name an
		// absolute command, and it has to match what the agent invokes.
		tn, ta := r.spec(r.testCmd, []string{"-t"})
		rn, ra := r.spec(r.reloadCmd, []string{"-s", "reload"})
		return joinCommand(tn, ta), joinCommand(rn, ra)
	}
	bin := b.binary
	if bin == "" {
		bin = "nginx"
	}
	return bin + " -t", bin + " -s reload"
}

func artifactTargets(arts []proxy.Artifact) []string {
	targets := make([]string, 0, len(arts))
	for _, art := range arts {
		if art.Target.Path != "" {
			targets = append(targets, art.Target.Path)
		}
	}
	return targets
}

// execRunner is the default Runner: it shells out to the nginx binary for -t and
// -s reload, honoring per-agent command overrides (§9, scoped sudoers). The
// integration package exercises this against a real nginx; unit tests inject a
// fake Runner instead.
type execRunner struct {
	binary    string
	testCmd   string
	reloadCmd string
}

// Test runs nginx -t (or the configured override) and returns combined output.
func (r *execRunner) Test(ctx context.Context) (string, error) {
	cmd, target, role := r.execution(ctx, r.testCmd, "-t")
	return proxy.RunTargetCombinedOutput(cmd, target, role)
}

// Reload runs nginx -s reload (or the configured override).
func (r *execRunner) Reload(ctx context.Context) error {
	cmd, target, role := r.execution(ctx, r.reloadCmd, "-s", "reload")
	out, err := proxy.RunTargetCombinedOutput(cmd, target, role)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// command builds the exec.Cmd for a step. It resolves the privileged command
// (see spec) and, when the agent runs unprivileged, invokes it through `sudo -n`
// so a scoped, passwordless sudoers entry (the §12 remediation) grants exactly
// these commands — instead of requiring the whole agent to run as root. nginx -t
// must read every vhost's TLS key, which are root-owned, so an unprivileged agent
// genuinely needs this elevation.
func (r *execRunner) command(ctx context.Context, override string, defaultArgs ...string) *exec.Cmd {
	cmd, _, _ := r.execution(ctx, override, defaultArgs...)
	return cmd
}

func (r *execRunner) execution(ctx context.Context, override string, defaultArgs ...string) (*exec.Cmd, string, proxy.ExecutionRole) {
	name, args := r.spec(override, defaultArgs)
	target := name
	targetRole := proxy.ExecutionRoleBackend
	if override != "" {
		targetRole = proxy.ExecutionRoleOverride
	}
	if elevateNeeded() && filepath.Base(name) != "sudo" {
		args = append([]string{"-n", name}, args...)
		name = "sudo"
	}
	return exec.CommandContext(ctx, name, args...), target, targetRole
}

// spec resolves a step to its (name, args) WITHOUT sudo: a per-agent override
// wins (split on whitespace), otherwise the resolved binary + default args. A
// bare binary name is resolved to an absolute path (skipping "sudo" and
// already-absolute paths) so it matches a scoped sudoers entry, which must name
// absolute commands. This is the single source of truth for both execution (which
// wraps it in sudo) and ResolvedCommands (which feeds the remediation).
func (r *execRunner) spec(override string, defaultArgs []string) (name string, args []string) {
	if override != "" {
		fields := strings.Fields(override)
		name, args = fields[0], fields[1:]
		// Resolve a bare override binary to an absolute path so a scoped sudoers
		// entry (which must name absolute commands) matches what the agent runs.
		if name != "sudo" && !filepath.IsAbs(name) {
			if abs, err := exec.LookPath(name); err == nil {
				name = abs
			}
		}
		return name, args
	}
	// No override: the binary is already resolved to an absolute path in New()
	// (exec.LookPath), so use it directly. An undetected binary falls back to the
	// bare name rather than emitting an empty command.
	name = r.binary
	if name == "" {
		name = "nginx"
	}
	return name, defaultArgs
}

// elevateNeeded reports whether privileged proxy commands should be run via sudo:
// true only when the agent runs as a non-root POSIX user. Geteuid() is 0 for root
// (no sudo needed) and -1 on Windows (no sudo available), both of which return
// false, so the command runs directly there. Setting NURPROXY_NO_SUDO=1 disables
// the sudo wrapper entirely — for operators who run the agent already-privileged
// or manage elevation themselves (and used to bypass it in tests).
func elevateNeeded() bool {
	if os.Getenv("NURPROXY_NO_SUDO") == "1" {
		return false
	}
	return os.Geteuid() > 0
}

// joinCommand renders a (name, args) pair back into a single command string for
// the remediation's sudoers line.
func joinCommand(name string, args []string) string {
	if len(args) == 0 {
		return name
	}
	return name + " " + strings.Join(args, " ")
}

var _ proxy.Proxy = (*Backend)(nil)
