package proxymodel

import (
	"encoding/json"
	"fmt"

	"github.com/NurRobin/NurProxy/internal/shared/certmodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// This file defines the agent↔orchestrator wire format for config sync (§3, B1).
//
// The flip (Phase 3): the orchestrator no longer pushes pre-rendered Caddy JSON.
// It pushes *intent* — a set of RouteIntent, each a backend-neutral Route plus a
// stable artifact identity. The agent renders the intent natively (only it knows
// the host's proxy binary/version/layout), applies it, and reports back the
// rendered content + checksum in one atomic apply-ACK (ArtifactReport). The
// orchestrator round-trips that rendered artifact into its central versioned
// store, so the store is authoritative without the orchestrator modeling every
// host.
//
// Bandwidth is a non-issue: configs are KB-sized — full content rides the ACK on
// change, checksums ride the heartbeat.

type RecoveryPolicy struct {
	SafeAutoRepair bool `json:"safe_auto_repair"`
}

type RecoveryReport struct {
	Capability  *recoverymodel.Capability       `json:"capability,omitempty"`
	Diagnostics []recoverymodel.Diagnostic      `json:"diagnostics"`
	Operations  []recoverymodel.OperationReport `json:"operations"`
}

type RecoveryPolicyEnvelope struct {
	Policy RecoveryPolicy `json:"policy"`
}

func (e RecoveryPolicyEnvelope) Validate() error { return nil }

type RepairRequestEnvelope struct {
	Request recoverymodel.RepairRequest `json:"request"`
}

func (e RepairRequestEnvelope) Validate() error { return e.Request.Validate() }

type RecoveryReportEnvelope struct {
	Report RecoveryReport `json:"report"`
}

func (e RecoveryReportEnvelope) Validate() error {
	if e.Report.Capability != nil {
		if err := e.Report.Capability.Validate(); err != nil {
			return err
		}
	}
	for i, diagnostic := range e.Report.Diagnostics {
		if err := diagnostic.Validate(); err != nil {
			return fmt.Errorf("diagnostic %d: %w", i, err)
		}
	}
	for i, operation := range e.Report.Operations {
		if err := operation.Validate(); err != nil {
			return fmt.Errorf("operation %d: %w", i, err)
		}
	}
	return nil
}

// RouteIntent is one unit of desired state pushed to an agent: a stable artifact
// identity plus the backend-neutral Route the agent must render natively. The
// orchestrator assigns ArtifactID (stable per domain) so the agent can echo it
// back in its ArtifactReport, letting the orchestrator round-trip the rendered
// content into the correct store row without re-deriving identity from content.
type RouteIntent struct {
	// ArtifactID is the orchestrator-assigned stable identity of the config
	// artifact this intent renders into. The agent echoes it in its report.
	ArtifactID string `json:"artifact_id"`
	// Backend names the proxy backend that must render this intent ("caddy" |
	// "nginx" | "apache"). The agent selects the matching renderer.
	Backend string `json:"backend"`
	// Route is the backend-neutral intent the agent renders natively.
	Route Route `json:"route"`
}

// IntentSet is the full desired set of route intents pushed to an agent in one
// "routes" event — a sync snapshot (the agent reconciles its whole managed set
// against it, exactly like the prior route snapshot).
//
// Certs ride the same push so the agent has everything it needs to go live in one
// message ("everything is ready, go live", §5 preflight). The orchestrator gathers
// or issues the certificates first, then pushes them alongside the intent set; the
// agent installs the certs (InstallCerts) BEFORE applying any referencing config
// (Apply), so a generated config that points at cert files never fails validation
// for a missing file. Certs ride the existing agent-initiated stream — there is no
// inbound probe of the agent (invariant #2).
type IntentSet struct {
	// Intents is the complete desired set; an empty slice means "manage nothing".
	Intents []RouteIntent `json:"intents"`
	// Certs are the certificate bundles the agent must install before Apply
	// (preflight ordering, §5/§7). Empty when the orchestrator has no cert material
	// for this agent (e.g. self-ACME fallback or no TLS).
	Certs []CertBundle `json:"certs,omitempty"`
	// Keep lists every NurProxy-generated artifact target that still exists for this
	// agent — including drifted ones the orchestrator is NOT pushing this round
	// (they await review). The agent prunes only generated files absent from Keep,
	// so a deleted domain's vhost is removed (§3, no ghost) while a drifted file is
	// retained (invariant #3, no overwrite while drifted). When nil, the agent falls
	// back to the applied targets (older orchestrators / no-prune behavior).
	Keep []string `json:"keep,omitempty"`
	// PruneCerts marks this as a FULL cert set (set on the orchestrator's complete
	// per-agent push, not the periodic intent-only push). When true, the agent
	// scrubs every cert-store entry whose host is not in CertKeep — so a deleted
	// host's certificate (notably a cert-only host with no vhost to drive cleanup,
	// §7) is removed from the agent rather than lingering. The periodic push leaves
	// this false to avoid touching certs it did not gather.
	PruneCerts bool `json:"prune_certs,omitempty"`
	// CertKeep is the set of hosts whose certs the agent should retain when
	// PruneCerts is set (every NurProxy cert host for this agent). Empty + PruneCerts
	// means "remove all NurProxy certs".
	CertKeep           []string                   `json:"cert_keep,omitempty"`
	CertificateExports *certmodel.ExportInventory `json:"certificate_exports,omitempty"`
	// ErrorPages carries each custom error page an intent's Route.ErrorPage
	// refers to, and each maintenance page a Route.Maintenance names, once per
	// push however many routes share it. Empty for agents without the error
	// page capability.
	ErrorPages []ErrorPage `json:"error_pages,omitempty"`
}

func (s IntentSet) Validate() error {
	if err := validateCertificateExportWireSize(s); err != nil {
		return err
	}
	if err := validateErrorPages(s.ErrorPages, s.Intents); err != nil {
		return err
	}
	if len(s.Certs) > certmodel.MaxCertificateBundles {
		return fmt.Errorf("too many certificate bundles")
	}
	if err := certmodel.ValidateCertificateMaterials(s.Certs); err != nil {
		return err
	}
	if s.CertificateExports != nil {
		if err := s.CertificateExports.Validate(); err != nil {
			return fmt.Errorf("certificate export inventory: %w", err)
		}
		bundles := make(map[string]struct{}, len(s.Certs))
		for _, bundle := range s.Certs {
			bundles[bundle.Host] = struct{}{}
		}
		for _, export := range s.CertificateExports.Exports {
			if export.Enabled {
				if _, ok := bundles[export.CertificateHost]; !ok {
					return fmt.Errorf("certificate export %q refers to missing certificate bundle host %q", export.ID, export.CertificateHost)
				}
			}
		}
	}
	return nil
}

// CertBundle is one leaf certificate plus its private key destined for an agent's
// cert store (§7). It is the wire form of the agent-side proxy.CertBundle: the
// orchestrator issues/gathers it centrally (DNS-01 via lego) and pushes it down
// the agent-initiated stream, where the agent writes it to disk (encrypting the
// key at rest) before applying the config that references it. The key is sensitive
// and only ever travels over the stream's TLS transport.
type CertBundle = certmodel.CertificateMaterial

// ArtifactReport is the agent's atomic apply-ACK for one artifact: the rendered
// native content + its checksum, plus whether the apply succeeded. The
// orchestrator round-trips Content into the versioned store as the live artifact
// (B1, §3); a non-empty Error attributes a per-artifact apply failure without
// failing the whole batch.
type ArtifactReport struct {
	// ArtifactID echoes the RouteIntent.ArtifactID this report answers.
	ArtifactID string `json:"artifact_id"`
	// Host is the FQDN the artifact serves, used to converge domain status.
	Host string `json:"host"`
	// Backend names the renderer that produced Content.
	Backend string `json:"backend"`
	// TargetKind locates the artifact ("file" | "caddy-route").
	TargetKind string `json:"target_kind"`
	// TargetPath is the file path or virtual route handle.
	TargetPath string `json:"target_path"`
	// Content is the rendered native config (Caddy route JSON for built-in).
	// Carried in the ACK so the orchestrator stores it as the versioned artifact.
	Content string `json:"content"`
	// Checksum is the SHA-256 (hex) of Content, computed by the agent.
	Checksum string `json:"checksum"`
	// Enabled reports whether the artifact is active on the host.
	Enabled bool `json:"enabled"`
	// Error is the per-artifact apply error, empty on success.
	Error string `json:"error,omitempty"`
	// Warnings lists proxy options the backend dropped because it cannot express
	// them (invariant #4). Each is "<option>: <reason>". The orchestrator audits
	// each entry so the operator sees, in the central audit log, exactly what was
	// silently dropped — the "audited" half of invariant #4 (the agent already
	// logged them locally).
	Warnings []string `json:"warnings,omitempty"`
}

// ApplyAck is the body the agent POSTs after applying a pushed IntentSet. It
// carries one ArtifactReport per intent it attempted, so the orchestrator can
// round-trip every rendered artifact into the store and converge domain status
// in a single message (atomic apply-report, §3/B1).
type ApplyAck struct {
	// Reports is one entry per attempted artifact (success or per-item error).
	Reports []ArtifactReport `json:"reports"`
	// Revision is the revision of the pushed desired state this ACK answers
	// (the SSE "id:" line of its push); empty from an older agent or for a
	// push without one.
	Revision string `json:"revision,omitempty"`
	// ApplyError is set when a step outside the per-artifact reports failed
	// (server, TLS policy, prune) while every report is clean, so the apply
	// was not clean. An orchestrator that predates it ignores it.
	ApplyError        string                             `json:"apply_error,omitempty"`
	ExportDeployments []certmodel.ExportDeployment       `json:"export_deployments,omitempty"`
	ExportCleanups    []certmodel.CleanupAcknowledgement `json:"export_cleanups,omitempty"`
}

func (a ApplyAck) Validate() error {
	if err := validateCertificateExportWireSize(a); err != nil {
		return err
	}
	if len(a.ExportDeployments) > certmodel.MaxExportsPerSnapshot || len(a.ExportCleanups) > certmodel.MaxExportsPerSnapshot {
		return fmt.Errorf("certificate export acknowledgements exceed bounds")
	}
	seenDeployments := map[string]struct{}{}
	for i, deployment := range a.ExportDeployments {
		if err := deployment.Validate(); err != nil {
			return fmt.Errorf("export deployment %d: %w", i, err)
		}
		key := deployment.ExportID + "\x00" + deployment.DeploymentID + "\x00" + string(deployment.Phase)
		if _, exists := seenDeployments[key]; exists {
			return fmt.Errorf("duplicate export deployment acknowledgement")
		}
		seenDeployments[key] = struct{}{}
	}
	seenCleanups := map[string]struct{}{}
	for i, cleanup := range a.ExportCleanups {
		if err := cleanup.Validate(); err != nil {
			return fmt.Errorf("export cleanup %d: %w", i, err)
		}
		key := fmt.Sprintf("%s\x00%d", cleanup.ExportID, cleanup.Revision)
		if _, exists := seenCleanups[key]; exists {
			return fmt.Errorf("duplicate export cleanup acknowledgement")
		}
		seenCleanups[key] = struct{}{}
	}
	return nil
}

func validateCertificateExportWireSize(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode certificate export wire event: %w", err)
	}
	if len(raw) > certmodel.MaxAssembledSnapshotBytes {
		return fmt.Errorf("certificate export wire event exceeds limit")
	}
	return nil
}

// LogTailRequest starts an on-demand log tail on the agent (§15). The
// orchestrator pushes it down the agent-initiated stream when an operator opens
// the log view in the dashboard; the agent tails the requested file and POSTs
// LogChunks back up the same control plane (the orchestrator never reads the
// agent inbound — invariant #2). The tail stops on a matching LogTailStop or when
// the agent's stream drops. This is deliberately on-demand: there is never a
// continuous log firehose.
type LogTailRequest struct {
	// SessionID is the orchestrator-assigned tail identity. The agent echoes it on
	// every LogChunk and matches it against a LogTailStop. One open dashboard view
	// owns one session.
	SessionID string `json:"session_id"`
	// Path is the log file to tail. The agent validates it against the proxy's
	// configured log paths (proxy_log_paths, §9): a path outside that allowlist is
	// refused with an error chunk, so a compromised orchestrator cannot read
	// arbitrary files off the agent.
	Path string `json:"path"`
	// Lines is how many trailing lines to send as the initial backlog before
	// following new writes. Zero means a backend default.
	Lines int `json:"lines,omitempty"`
}

// LogTailStop ends an on-demand tail session started by a LogTailRequest (§15).
// The orchestrator pushes it when the operator closes the log view; the agent
// stops the matching tailer and frees the open file. Stopping an unknown session
// is a no-op.
type LogTailStop struct {
	// SessionID identifies the tail to stop (matches a prior LogTailRequest).
	SessionID string `json:"session_id"`
}

// LogChunk is one batch of tailed log lines the agent POSTs back to the
// orchestrator over the agent-initiated control plane (§15). The orchestrator
// buffers chunks per session and serves them to the open dashboard view. A chunk
// carries either log lines, a terminal Error (e.g. path not allowed, file gone),
// or EOF when the tail has stopped.
type LogChunk struct {
	// SessionID ties the chunk to its tail session (echoes LogTailRequest).
	SessionID string `json:"session_id"`
	// Path is the file the lines came from, echoed for the UI.
	Path string `json:"path"`
	// Lines are the freshly read log lines (newline already stripped per line).
	Lines []string `json:"lines,omitempty"`
	// Error is a terminal tail error (path refused, open failed). When set the
	// session is finished and the agent has stopped the tailer.
	Error string `json:"error,omitempty"`
	// EOF reports that the tail session has ended (stop requested or stream gone).
	EOF bool `json:"eof,omitempty"`
}

// ArtifactChecksum is the agent's per-heartbeat report of one managed artifact's
// on-disk (or live admin-API) state (§11). The agent computes the checksum of
// the artifact it currently has applied; the orchestrator compares it against
// the accepted checksum in the store and marks the artifact drifted when they
// diverge. The checksum alone rides every beat; the full on-disk Content rides
// along ONLY when it diverges from the last-applied state, so the orchestrator
// can show the operator a real accepted-vs-on-disk diff and persist the on-disk
// bytes on Accept (§11). A matching beat carries no content (bandwidth-free).
type ArtifactChecksum struct {
	// ArtifactID is the stable identity the agent echoes from the RouteIntent it
	// applied (e.g. "dom-7"), matching a row in the central store.
	ArtifactID string `json:"artifact_id"`
	// Checksum is the SHA-256 (hex) of the artifact's current on-disk/live content,
	// computed by the agent the same way the orchestrator computes it.
	Checksum string `json:"checksum"`
	// Content is the artifact's current on-disk content, sent ONLY when it diverges
	// from the last-applied (accepted) state — so the orchestrator captures the
	// drifted bytes for the diff + Accept. Empty when the checksum matches.
	Content string `json:"content,omitempty"`
}

// AdoptedArtifact is one config file the agent read off the host (via the
// backend's ReadManaged) and reports into the central store on existing-mode
// startup (§17 "adoption reads all files"). It is independent of the apply path:
// the agent reports what it can READ even when it cannot reload the service, so a
// limited-permission agent still surfaces the operator's config under Config.
//
// The agent assigns a stable ArtifactID derived from backend + path
// (AdoptedArtifactID) so re-reporting the same file upserts the same row instead
// of spawning duplicates. Generated (NurProxy-authored) files report Adopted=false
// so the orchestrator tracks them for drift; operator-authored files report
// Adopted=true and are stored as Source: manual, never auto-overwritten.
type AdoptedArtifact struct {
	// ArtifactID is the stable identity derived from backend+path (AdoptedArtifactID).
	ArtifactID string `json:"artifact_id"`
	// Backend names the proxy this config belongs to ("nginx" | "apache" | "caddy").
	Backend string `json:"backend"`
	// TargetKind locates the artifact ("file" | "caddy-route").
	TargetKind string `json:"target_kind"`
	// TargetPath is the file path on the host.
	TargetPath string `json:"target_path"`
	// Content is the native config text read off disk.
	Content string `json:"content"`
	// Checksum is the SHA-256 (hex) of Content, computed by the agent.
	Checksum string `json:"checksum"`
	// Enabled reports whether the artifact is active on the host (nginx
	// sites-enabled symlink present, or conf.d presence).
	Enabled bool `json:"enabled"`
	// Adopted is true for operator-authored config (stored Source: manual), false
	// for a NurProxy-generated file (tracked for drift).
	Adopted bool `json:"adopted"`
}

// AdoptedArtifactReport is the agent's batch of read-off-host config artifacts,
// POSTed to the orchestrator on existing-mode startup. The orchestrator upserts
// each into the central versioned store keyed by ArtifactID.
type AdoptedArtifactReport struct {
	// Host is the agent's FQDN, for audit attribution.
	Host string `json:"host"`
	// Artifacts is the full set the agent read this cycle.
	Artifacts []AdoptedArtifact `json:"artifacts"`
}

// AdoptedArtifactID derives a stable, filesystem-safe artifact identity from an
// agent, a backend, and an on-host path, so re-reporting the same file upserts
// the same central row. It is AGENT-SCOPED: artifact IDs are a global namespace,
// so two hosts that both have e.g. /etc/nginx/sites-available/default would
// otherwise collide on one row and clobber each other's stored config. Including
// agentID gives every host its own row. The "adopt-" prefix keeps it distinct
// from generated per-domain IDs ("dom-<id>"), and slashes/dots/spaces in the path
// are replaced so the ID is a single token. Deterministic: same (agentID,
// backend, path) → same ID.
func AdoptedArtifactID(agentID, backend, path string) string {
	var b []byte
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c == '/' || c == '.' || c == ' ' {
			b = append(b, '-')
			continue
		}
		b = append(b, c)
	}
	cleaned := string(b)
	for len(cleaned) > 0 && cleaned[0] == '-' {
		cleaned = cleaned[1:]
	}
	return "adopt-" + agentID + "-" + backend + "-" + cleaned
}

// CertUploadRequest asks the agent to upload one certificate bundle it reported
// in its detection (#80). Only the fingerprint travels: the agent looks the
// bundle up among the bundles it discovered itself, so the orchestrator can
// never make it read an arbitrary path.
type CertUploadRequest struct {
	RequestID   string `json:"request_id"`
	Fingerprint string `json:"fingerprint"`
}

// CertUpload is the agent's answer to a CertUploadRequest, POSTed over the
// agent-authenticated control plane. Either the PEM bundle or Error is set.
type CertUpload struct {
	RequestID   string `json:"request_id"`
	Fingerprint string `json:"fingerprint"`
	CertPEM     string `json:"cert_pem,omitempty"`
	KeyPEM      string `json:"key_pem,omitempty"`
	// SourcePath is the certificate file the bundle was read from.
	SourcePath string `json:"source_path,omitempty"`
	Error      string `json:"error,omitempty"`
}
