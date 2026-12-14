package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
)

// caddyServiceHint is added to a failed :80/:443 bind when a distribution
// caddy.service runs next to the agent.
const caddyServiceHint = "the system service caddy.service is running and holds :80/:443; stop it with: systemctl disable --now caddy && systemctl mask caddy"

// checkBuiltinCaddy looks at the Caddy a built-in agent is about to run: its
// version (Route.ClientIP needs 2.7) and a distribution caddy.service that
// would hold :80/:443. Both are logged. It returns whether that service runs,
// so a failed bind can name it.
func checkBuiltinCaddy(ctx context.Context, serviceActive func(context.Context) bool) bool {
	active := serviceActive(ctx)
	if active {
		log.Printf("WARNING: %s", caddyServiceHint)
	}
	bin, err := caddy.FindBinary()
	if err != nil {
		return active // Process.Start reports the missing binary.
	}
	if v, err := caddy.ReadVersion(ctx, bin); err != nil {
		log.Printf("WARNING: could not read the Caddy version: %v", err)
	} else if !caddy.VersionAtLeast(v, caddy.MinClientIPVersion) {
		log.Printf("WARNING: Caddy %s at %s is older than %s: the real visitor IP behind Cloudflare (CF-Connecting-IP) cannot be used; install a newer Caddy or set NP_CADDY_BINARY", v, bin, caddy.MinClientIPVersion)
	} else {
		log.Printf("Caddy %s at %s", v, bin)
	}
	return active
}

// bindFailureMessage explains a failed :80/:443 bind of the built-in Caddy.
func bindFailureMessage(err error, caddyServiceActive bool) string {
	if caddyServiceActive {
		return "Caddy could not bind :80/:443: " + caddyServiceHint + " (" + err.Error() + ")"
	}
	return "Caddy could not bind :80/:443 — are the ports already in use (nginx/apache)? " + err.Error()
}

// distroCaddyServiceActive reports whether systemd runs a caddy.service,
// which a distribution caddy package installs and starts by default.
func distroCaddyServiceActive(ctx context.Context) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", "caddy.service").Output()
	if err != nil {
		return false // inactive, unknown unit or no systemd: all exit non-zero
	}
	return strings.TrimSpace(string(out)) == "active"
}

// caddyFacts is what setup learns about the Caddy a built-in agent would run.
type caddyFacts struct {
	Binary        string
	FindErr       error
	Version       string
	ServiceActive bool
}

func builtinCaddyFacts(ctx context.Context) caddyFacts {
	f := caddyFacts{ServiceActive: distroCaddyServiceActive(ctx)}
	f.Binary, f.FindErr = caddy.FindBinary()
	if f.FindErr == nil {
		f.Version, _ = caddy.ReadVersion(ctx, f.Binary)
	}
	return f
}

// reportBuiltinCaddy tells the operator during setup what the default
// built-in mode still needs. An agent that manages an existing nginx or
// Apache does not run Caddy, so this only warns.
func reportBuiltinCaddy(w io.Writer, f caddyFacts) {
	const existingNote = "  (Not needed if this agent will manage an existing nginx or Apache, NP_PROXY_MODE=existing.)"
	switch {
	case f.FindErr != nil:
		_, _ = fmt.Fprintf(w, "! no Caddy for the built-in proxy: %v\n", f.FindErr)
		_, _ = fmt.Fprintf(w, "  Install Caddy %s or newer (https://caddyserver.com/docs/install), then: sudo systemctl restart nurproxy-agent\n", caddy.MinClientIPVersion)
		_, _ = fmt.Fprintln(w, existingNote)
	case f.Version != "" && !caddy.VersionAtLeast(f.Version, caddy.MinClientIPVersion):
		_, _ = fmt.Fprintf(w, "! Caddy %s at %s is older than %s: domains behind Cloudflare will not see the visitor's address.\n", f.Version, f.Binary, caddy.MinClientIPVersion)
		_, _ = fmt.Fprintln(w, "  Install a newer Caddy (https://caddyserver.com/docs/install) or set NP_CADDY_BINARY.")
	default:
		v := f.Version
		if v == "" {
			v = "(version unknown)"
		}
		_, _ = fmt.Fprintf(w, "✓ Caddy %s at %s\n", v, f.Binary)
	}
	if f.ServiceActive {
		_, _ = fmt.Fprintln(w, "! caddy.service is running and would hold :80/:443 instead of the agent's own Caddy. Stop it with:")
		_, _ = fmt.Fprintln(w, "  sudo systemctl disable --now caddy && sudo systemctl mask caddy")
		_, _ = fmt.Fprintln(w, existingNote)
	}
}
