package main

import (
	"log"
	"os"
	"time"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/tunnel"
)

// tunnelStopWait is how long shutdown waits for the connector: longer than
// the connector's own SIGTERM grace before it is killed (tunnel.stopGrace).
const tunnelStopWait = 12 * time.Second

// The dry-run connector is checked and retried quickly, so sandbox tests see
// a failure and the recovery within seconds.
const (
	dryRunTunnelPoll       = time.Second
	dryRunTunnelBackoff    = time.Second
	dryRunTunnelMaxBackoff = 4 * time.Second
	dryRunTunnelGrace      = 3 * time.Second
)

// tunnelRunner picks how tunnel connectors run: cloudflared from the
// configured path or PATH, or the dry-run simulation (NP_DRY_RUN_TUNNEL_FAIL).
// ok is false when this agent cannot run a connector; it then does not
// announce the feature, and an assignment it still gets is reported as failed.
func tunnelRunner(cfg *agentconfig.Config) (tunnel.Runner, bool) {
	if cfg.DryRun {
		sim, err := tunnel.ParseSimulation(os.Getenv("NP_DRY_RUN_TUNNEL_FAIL"))
		if err != nil {
			log.Printf("WARNING: %v", err)
		} else if v := os.Getenv("NP_DRY_RUN_TUNNEL_FAIL"); v != "" {
			log.Printf("Dry-run: simulated tunnel connector, NP_DRY_RUN_TUNNEL_FAIL=%s", v)
		}
		return sim, true
	}
	path, err := tunnel.FindCloudflared(cfg.CloudflaredBinary)
	if err != nil {
		log.Printf("Tunnel connector unavailable: %v (this agent cannot be a Cloudflare tunnel edge)", err)
		return nil, false
	}
	proc := tunnel.NewProcess(path, tunnel.LogWriter{Prefix: "cloudflared: "})
	log.Printf("Tunnel connector: %s (version %s)", path, orUnknown(proc.Version()))
	return proc, true
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}
