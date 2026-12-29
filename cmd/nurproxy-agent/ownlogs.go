package main

import (
	"io"
	"log"
	"os"

	"github.com/NurRobin/NurProxy/internal/agent/logtail"
	"github.com/NurRobin/NurProxy/internal/shared/logging"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// ownLogs are the log files the agent writes under its data dir so the
// dashboard can tail them over the stream: the agent's own log always, and the
// bundled Caddy's output when Caddy actually runs (built-in, not dry-run).
type ownLogs struct {
	agentPath string
	proxyPath string
	// proxyOut is where the Caddy subprocess writes; nil when there is none.
	proxyOut io.Writer
}

// setupOwnLogs opens the rotating agent log, re-points the process logger at
// stderr plus that file, and opens the Caddy log when withProxy is true. A
// failure only costs the dashboard tail; the agent keeps logging to stderr.
func setupOwnLogs(dataDir string, withProxy bool) ownLogs {
	agentPath, proxyPath, err := logtail.OwnLogPaths(dataDir)
	if err != nil {
		log.Printf("WARNING: no log files for the dashboard: %v", err)
		return ownLogs{}
	}
	var o ownLogs
	if f, err := logtail.OpenRotating(agentPath, 0, 0); err != nil {
		log.Printf("WARNING: cannot write the agent log file: %v", err)
	} else {
		logging.SetupTo("agent", io.MultiWriter(os.Stderr, f))
		o.agentPath = agentPath
	}
	if withProxy {
		if f, err := logtail.OpenRotating(proxyPath, 0, 0); err != nil {
			log.Printf("WARNING: cannot write the Caddy log file: %v", err)
		} else {
			o.proxyPath = proxyPath
			o.proxyOut = f
		}
	}
	return o
}

// paths returns the files that exist for tailing.
func (o ownLogs) paths() []string {
	var out []string
	if o.agentPath != "" {
		out = append(out, o.agentPath)
	}
	if o.proxyPath != "" {
		out = append(out, o.proxyPath)
	}
	return out
}

// withOwnLogPaths adds the agent's own log files to a detection's log paths so
// the orchestrator's tail gate accepts them. It returns d unchanged when d is
// nil (detection failed; the orchestrator keeps its previous copy).
func withOwnLogPaths(d *models.ProxyDetection, own []string) *models.ProxyDetection {
	if d == nil || len(own) == 0 {
		return d
	}
	seen := make(map[string]bool, len(d.LogPaths))
	for _, p := range d.LogPaths {
		seen[p] = true
	}
	for _, p := range own {
		if !seen[p] {
			d.LogPaths = append(d.LogPaths, p)
			seen[p] = true
		}
	}
	return d
}
