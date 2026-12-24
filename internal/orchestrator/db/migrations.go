package db

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// migrations is an ordered list of SQL statements. Each entry corresponds to a
// schema version (1-indexed). They are executed inside a transaction when the
// current schema_version is lower than the list length.
var migrations = []string{
	// Migration 001: initial schema
	`
	CREATE TABLE IF NOT EXISTS providers (
		id         TEXT PRIMARY KEY,
		type       TEXT NOT NULL,
		name       TEXT NOT NULL,
		config     TEXT NOT NULL,
		zone_id    TEXT NOT NULL DEFAULT '',
		zone_name  TEXT NOT NULL DEFAULT '',
		is_default INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS agents (
		id            TEXT PRIMARY KEY,
		name          TEXT NOT NULL,
		fqdn          TEXT NOT NULL UNIQUE,
		api_url       TEXT NOT NULL DEFAULT '',
		token_hash    TEXT NOT NULL DEFAULT '',
		provider_id   TEXT NOT NULL DEFAULT '' REFERENCES providers(id),
		dns_mode      TEXT NOT NULL DEFAULT 'static',
		ddns_interval INTEGER NOT NULL DEFAULT 300,
		public_ip     TEXT NOT NULL DEFAULT '',
		dns_record_id TEXT NOT NULL DEFAULT '',
		status        TEXT NOT NULL DEFAULT 'pending',
		last_seen     TEXT,
		version       TEXT NOT NULL DEFAULT '',
		created_at    TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS servers (
		id         TEXT PRIMARY KEY,
		agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		name       TEXT NOT NULL,
		address    TEXT NOT NULL,
		notes      TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS domains (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		subdomain     TEXT NOT NULL,
		provider_id   TEXT NOT NULL REFERENCES providers(id),
		server_id     TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		port          INTEGER NOT NULL DEFAULT 80,
		proxy_config  TEXT NOT NULL DEFAULT '{}',
		manual_config INTEGER NOT NULL DEFAULT 0,
		websocket     INTEGER NOT NULL DEFAULT 0,
		force_https   INTEGER NOT NULL DEFAULT 0,
		ssl_mode      TEXT NOT NULL DEFAULT 'auto',
		dns_record_id TEXT NOT NULL DEFAULT '',
		status        TEXT NOT NULL DEFAULT 'pending',
		error_msg     TEXT NOT NULL DEFAULT '',
		last_synced   TEXT,
		created_at    TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at    TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(subdomain, provider_id)
	);

	CREATE TABLE IF NOT EXISTS notifiers (
		id         TEXT PRIMARY KEY,
		type       TEXT NOT NULL,
		name       TEXT NOT NULL,
		config     TEXT NOT NULL DEFAULT '{}',
		events     TEXT NOT NULL DEFAULT '[]',
		enabled    INTEGER NOT NULL DEFAULT 1,
		created_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS audit_log (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		entity_type TEXT NOT NULL,
		entity_id   TEXT NOT NULL,
		action      TEXT NOT NULL,
		actor       TEXT NOT NULL DEFAULT '',
		details     TEXT NOT NULL DEFAULT '',
		created_at  TEXT NOT NULL DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS settings (
		key        TEXT PRIMARY KEY,
		value      TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL DEFAULT (datetime('now'))
	);

	-- Seed default settings
	INSERT OR IGNORE INTO settings (key, value) VALUES ('mcp_enabled', 'false');
	INSERT OR IGNORE INTO settings (key, value) VALUES ('reconciler_interval', '60');
	`,

	// Migration 002: allow NULL provider_id on agents (pre-adoption agents have no provider)
	`
	CREATE TABLE agents_new (
		id            TEXT PRIMARY KEY,
		name          TEXT NOT NULL,
		fqdn          TEXT NOT NULL UNIQUE,
		api_url       TEXT NOT NULL DEFAULT '',
		token_hash    TEXT NOT NULL DEFAULT '',
		provider_id   TEXT DEFAULT '' REFERENCES providers(id),
		dns_mode      TEXT NOT NULL DEFAULT 'static',
		ddns_interval INTEGER NOT NULL DEFAULT 300,
		public_ip     TEXT NOT NULL DEFAULT '',
		dns_record_id TEXT NOT NULL DEFAULT '',
		status        TEXT NOT NULL DEFAULT 'pending',
		last_seen     TEXT,
		version       TEXT NOT NULL DEFAULT '',
		created_at    TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
	);

	INSERT INTO agents_new SELECT * FROM agents;
	DROP TABLE agents;
	ALTER TABLE agents_new RENAME TO agents;
	`,

	// Migration 003: separate zones from providers, agent-zone many-to-many
	`
	-- 1. Create zones table. Use provider.id as zone.id for seamless data migration
	--    (since old model was 1:1 provider-to-zone).
	CREATE TABLE IF NOT EXISTS zones (
		id          TEXT PRIMARY KEY,
		provider_id TEXT NOT NULL REFERENCES providers(id),
		external_id TEXT NOT NULL DEFAULT '',
		name        TEXT NOT NULL DEFAULT '',
		created_at  TEXT NOT NULL DEFAULT (datetime('now'))
	);

	-- 2. Create agent_zones junction table for many-to-many.
	CREATE TABLE IF NOT EXISTS agent_zones (
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		zone_id  TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
		PRIMARY KEY (agent_id, zone_id)
	);

	-- 3. Migrate existing provider zone data into zones table.
	--    Use provider.id as zone.id so existing domain.provider_id values
	--    will remain valid as zone_id references.
	INSERT OR IGNORE INTO zones (id, provider_id, external_id, name, created_at)
	SELECT id, id, zone_id, zone_name, created_at FROM providers
	WHERE zone_id != '' OR zone_name != '';

	-- 4. Migrate agent.provider_id into agent_zones entries.
	INSERT OR IGNORE INTO agent_zones (agent_id, zone_id)
	SELECT id, provider_id FROM agents
	WHERE provider_id IS NOT NULL AND provider_id != ''
	AND provider_id IN (SELECT id FROM zones);

	-- 5. Recreate domains table with zone_id instead of provider_id.
	CREATE TABLE domains_new (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		subdomain     TEXT NOT NULL,
		zone_id       TEXT NOT NULL DEFAULT '' REFERENCES zones(id),
		server_id     TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		port          INTEGER NOT NULL DEFAULT 80,
		proxy_config  TEXT NOT NULL DEFAULT '{}',
		manual_config INTEGER NOT NULL DEFAULT 0,
		websocket     INTEGER NOT NULL DEFAULT 0,
		force_https   INTEGER NOT NULL DEFAULT 0,
		ssl_mode      TEXT NOT NULL DEFAULT 'auto',
		dns_record_id TEXT NOT NULL DEFAULT '',
		status        TEXT NOT NULL DEFAULT 'pending',
		error_msg     TEXT NOT NULL DEFAULT '',
		last_synced   TEXT,
		created_at    TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at    TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(subdomain, zone_id)
	);
	INSERT INTO domains_new (id, subdomain, zone_id, server_id, port, proxy_config,
		manual_config, websocket, force_https, ssl_mode, dns_record_id, status,
		error_msg, last_synced, created_at, updated_at)
	SELECT id, subdomain, provider_id, server_id, port, proxy_config,
		manual_config, websocket, force_https, ssl_mode, dns_record_id, status,
		error_msg, last_synced, created_at, updated_at
	FROM domains;
	DROP TABLE domains;
	ALTER TABLE domains_new RENAME TO domains;

	-- 6. Recreate agents table without provider_id.
	CREATE TABLE agents_new (
		id            TEXT PRIMARY KEY,
		name          TEXT NOT NULL,
		fqdn          TEXT NOT NULL UNIQUE,
		api_url       TEXT NOT NULL DEFAULT '',
		token_hash    TEXT NOT NULL DEFAULT '',
		dns_mode      TEXT NOT NULL DEFAULT 'static',
		ddns_interval INTEGER NOT NULL DEFAULT 300,
		public_ip     TEXT NOT NULL DEFAULT '',
		dns_record_id TEXT NOT NULL DEFAULT '',
		status        TEXT NOT NULL DEFAULT 'pending',
		last_seen     TEXT,
		version       TEXT NOT NULL DEFAULT '',
		created_at    TEXT NOT NULL DEFAULT (datetime('now')),
		updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
	);
	INSERT INTO agents_new (id, name, fqdn, api_url, token_hash,
		dns_mode, ddns_interval, public_ip, dns_record_id, status,
		last_seen, version, created_at, updated_at)
	SELECT id, name, fqdn, api_url, token_hash,
		dns_mode, ddns_interval, public_ip, dns_record_id, status,
		last_seen, version, created_at, updated_at
	FROM agents;
	DROP TABLE agents;
	ALTER TABLE agents_new RENAME TO agents;

	-- 7. Recreate providers table without zone_id/zone_name.
	CREATE TABLE providers_new (
		id         TEXT PRIMARY KEY,
		type       TEXT NOT NULL,
		name       TEXT NOT NULL,
		config     TEXT NOT NULL,
		is_default INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL DEFAULT (datetime('now'))
	);
	INSERT INTO providers_new (id, type, name, config, is_default, created_at)
	SELECT id, type, name, config, is_default, created_at FROM providers;
	DROP TABLE providers;
	ALTER TABLE providers_new RENAME TO providers;
	`,

	// Migration 004: agent self-reported health (caddy state + last error), an
	// orchestrator-side DNS/config error channel, and a heartbeat-staleness
	// timeout that drives offline detection.
	//
	// last_error and dns_error are kept separate so the two writers never clobber
	// each other: the agent owns last_error (via heartbeat), the orchestrator
	// owns dns_error (via the reconciler).
	`
	ALTER TABLE agents ADD COLUMN caddy_running INTEGER NOT NULL DEFAULT 1;
	ALTER TABLE agents ADD COLUMN last_error TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN dns_error TEXT NOT NULL DEFAULT '';

	INSERT OR IGNORE INTO settings (key, value) VALUES ('agent_offline_timeout', '90');
	`,

	// Migration 005: categorize audit-log entries by source channel
	// (ui/api/mcp/agent/system) so the log distinguishes where each action
	// originated.
	`
	ALTER TABLE audit_log ADD COLUMN source TEXT NOT NULL DEFAULT '';
	`,

	// Migration 006: store the agent's Phase-0 read-only proxy detection (§13.0,
	// §2.1, §9) on the agent row. The agent dials out and reports which proxy is
	// installed (kind + version), the discovered config dir / binary / log paths,
	// and which process holds :80/:443; the orchestrator persists it here and
	// exposes it read-only so the dashboard can show "nginx 1.24 at /etc/nginx".
	//
	// Scalars get their own columns (queryable); the list-valued fields
	// (log_paths, port_conflicts) are stored as JSON. detected_at records when the
	// last detection report arrived (NULL until the first one).
	`
	ALTER TABLE agents ADD COLUMN detected_proxy_kind     TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_proxy_version  TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_binary_path    TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_config_dir     TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_log_paths      TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_port_conflicts TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN detected_installed      INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE agents ADD COLUMN detected_at             TEXT;
	`,

	// Migration 007: store the agent's reported capability matrix (§8) on the
	// agent row. The agent reports which proxy options its selected backend
	// supports — including module-probed ones (e.g. is caddy-ratelimit compiled
	// in?) — at adoption and on every heartbeat. The orchestrator persists it here
	// (a single JSON blob, since it is read as a unit by the dashboard) and exposes
	// it read-only so unsupported options are greyed out per the selected backend.
	// NULL until the first capability report arrives.
	`
	ALTER TABLE agents ADD COLUMN detected_capabilities TEXT;
	`,

	// Migration 008: the central managed-config store (§4, §11, Phase 3). The
	// agent renders native config and round-trips the rendered artifact back here
	// (B1, §3); the orchestrator versions, diffs, backs up, rolls back, and
	// drift-reviews it. Built-in Caddy participates with target_kind ==
	// "caddy-route" and content == route JSON.
	//
	// config_artifacts holds the live/accepted state of each artifact (one row
	// per managed config); config_artifact_versions is the append-only full
	// content history (a new row only on semantic change, §4 — no pruning).
	// domain_id is nullable: set for generated (model-backed) artifacts, NULL for
	// manual/adopted ones. live_version references the version currently on disk.
	`
	CREATE TABLE IF NOT EXISTS config_artifacts (
		id            TEXT PRIMARY KEY,
		agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		backend       TEXT NOT NULL,
		target_kind   TEXT NOT NULL,
		target_path   TEXT NOT NULL,
		source        TEXT NOT NULL DEFAULT 'generated',
		domain_id     INTEGER REFERENCES domains(id) ON DELETE SET NULL,
		content       TEXT NOT NULL DEFAULT '',
		checksum      TEXT NOT NULL DEFAULT '',
		live_version  INTEGER NOT NULL DEFAULT 0,
		enabled       INTEGER NOT NULL DEFAULT 1,
		drifted       INTEGER NOT NULL DEFAULT 0,
		apply_state   TEXT NOT NULL DEFAULT 'live',
		last_error    TEXT NOT NULL DEFAULT '',
		updated_at    TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(agent_id, target_kind, target_path)
	);

	CREATE INDEX IF NOT EXISTS idx_config_artifacts_agent  ON config_artifacts(agent_id);
	CREATE INDEX IF NOT EXISTS idx_config_artifacts_domain ON config_artifacts(domain_id);

	CREATE TABLE IF NOT EXISTS config_artifact_versions (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		artifact_id TEXT NOT NULL REFERENCES config_artifacts(id) ON DELETE CASCADE,
		version     INTEGER NOT NULL,
		content     TEXT NOT NULL DEFAULT '',
		checksum    TEXT NOT NULL DEFAULT '',
		source      TEXT NOT NULL DEFAULT 'generated',
		actor       TEXT NOT NULL DEFAULT '',
		note        TEXT NOT NULL DEFAULT '',
		created_at  TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(artifact_id, version)
	);

	CREATE INDEX IF NOT EXISTS idx_config_artifact_versions_artifact
		ON config_artifact_versions(artifact_id);
	`,

	// Migration 009: opt-in per-agent "auto-reconcile config" policy (§11). By
	// default drift is a review, not a bulldoze: NurProxy never overwrites an
	// artifact the operator changed on-disk without an explicit Accept. An operator
	// who wants the old hands-off behavior sets this flag on the agent, restoring
	// automatic re-apply of generated artifacts over drift. DNS reconciliation is
	// unaffected (it stays automatic regardless).
	`
	ALTER TABLE agents ADD COLUMN auto_reconcile_config INTEGER NOT NULL DEFAULT 0;
	`,

	// Migration 010: central TLS cert store (§7). The orchestrator issues certs
	// centrally via DNS-01 and stores cert+key here. The private key is encrypted
	// at rest with the existing AES-256-GCM key (cert_pem is public, stored plain;
	// key_pem_enc is the base64 AES-256-GCM ciphertext). Per-host certs by default;
	// is_wildcard flags the opt-in shared-key case. names is a JSON array of all
	// SANs covered. expires_at drives ≥30-day-early renewal.
	`
	CREATE TABLE IF NOT EXISTS certificates (
		id          TEXT PRIMARY KEY,
		host        TEXT NOT NULL,
		names       TEXT NOT NULL DEFAULT '[]',
		is_wildcard INTEGER NOT NULL DEFAULT 0,
		cert_pem    TEXT NOT NULL,
		key_pem_enc TEXT NOT NULL,
		issued_at   TEXT NOT NULL DEFAULT (datetime('now')),
		expires_at  TEXT NOT NULL DEFAULT '',
		updated_at  TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE(host)
	);

	CREATE INDEX IF NOT EXISTS idx_certificates_expires ON certificates(expires_at);
	`,

	// Migration 11: agent admin-change channel (§19). A generic "pending agent
	// admin op" gated by a short-lived, single-use confirmation code. Only the
	// hash of the code is ever stored; the plaintext is shown once at mint time.
	// op_type drives the payload schema (e.g. set_proxy_mode). status walks
	// pending -> applied | expired | canceled.
	`
	CREATE TABLE IF NOT EXISTS agent_admin_ops (
		id         TEXT PRIMARY KEY,
		agent_id   TEXT NOT NULL,
		op_type    TEXT NOT NULL,
		payload    TEXT NOT NULL DEFAULT '{}',
		code_hash  TEXT NOT NULL,
		status     TEXT NOT NULL DEFAULT 'pending',
		result     TEXT NOT NULL DEFAULT '',
		created_by TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		applied_at TEXT
	);

	CREATE INDEX IF NOT EXISTS idx_agent_admin_ops_agent_status
		ON agent_admin_ops(agent_id, status);
	`,

	// Migration 12: store the agent's CURRENT live reverse-proxy mode (§19) on the
	// agent row. After a hot-switch to Existing mode the agent reports its mode via
	// heartbeat; the orchestrator persists it here and exposes it so the dashboard
	// reflects reality (existing vs built-in) instead of always assuming built-in.
	// Defaults to 'built-in' for every existing row.
	`
	ALTER TABLE agents ADD COLUMN proxy_mode TEXT NOT NULL DEFAULT 'built-in';
	`,

	// Migration 13: store the agent's §12 permission self-test (config-dir writable?
	// service reloadable?) + targeted remediation as a JSON blob on the agent row.
	// The agent re-probes each heartbeat in existing mode; the orchestrator persists
	// the latest so the dashboard can show exactly which grant is missing and the
	// fix. NULL means built-in mode / not yet reported.
	`
	ALTER TABLE agents ADD COLUMN proxy_permissions TEXT;
	`,

	// Migration 14: capture the drifted on-disk content (§11). The heartbeat now
	// ships the on-disk bytes when they diverge from the accepted state; we store
	// them here (separate from content, which stays the accepted state) so the
	// dashboard can show a real accepted-vs-on-disk diff and Accept can persist the
	// operator's edit. Empty when the artifact is in agreement.
	`
	ALTER TABLE config_artifacts ADD COLUMN drift_content TEXT NOT NULL DEFAULT '';
	`,

	// Migration 15: backend targets discovered in an existing nginx config (§52),
	// stored as a JSON array on the agent row alongside the other detection
	// columns. Read-only suggestions for Servers; empty until an agent reports them.
	`
	ALTER TABLE agents ADD COLUMN detected_upstreams TEXT NOT NULL DEFAULT '';
	`,

	// Migration 16: IP subnets attached to the agent host's interfaces (§38), a
	// JSON array alongside the other detection columns. Suggestions for the Server
	// dialog; empty until an agent reports them.
	`
	ALTER TABLE agents ADD COLUMN detected_networks TEXT NOT NULL DEFAULT '';
	`,

	// Migration 17: track whether NurProxy CREATED a domain's DNS record or merely
	// ADOPTED a matching pre-existing one. On teardown we must only delete records
	// we created — deleting an adopted record would destroy DNS the operator owned
	// before NurProxy ever touched it. Default 0 (not managed) is the safe value
	// for existing rows: a record whose provenance we don't know is treated as
	// adopted and never auto-deleted.
	`
	ALTER TABLE domains ADD COLUMN dns_managed INTEGER NOT NULL DEFAULT 0;
	`,

	// Migration 18: IPv6 support. public_ip6 holds the agent's detected public
	// IPv6 address; dns_record_id6 tracks the provider ID of its AAAA record,
	// separate from the A record's dns_record_id so each family updates
	// independently under DDNS. Empty for IPv4-only hosts.
	`
	ALTER TABLE agents ADD COLUMN public_ip6     TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN dns_record_id6 TEXT NOT NULL DEFAULT '';
	`,

	// Migration 19: token_enc holds the agent token encrypted with the master key
	// (AES-256-GCM, like provider configs and cert keys). The orchestrator
	// presents the decrypted token on inbound agent-API calls; hash-only storage
	// had made the hash itself pass-equivalent (the agent had to accept it as a
	// credential, so a DB leak yielded working agent credentials). Empty for
	// pre-existing rows; backfilled from the plaintext bearer on the agent's next
	// authenticated request.
	`
	ALTER TABLE agents ADD COLUMN token_enc TEXT NOT NULL DEFAULT '';
	`,

	// Migration 20: cert_only marks a domain NurProxy issues + renews a TLS
	// certificate for and installs on the agent's cert store WITHOUT serving a
	// vhost (§7) — the operator hand-writes the engine config and points it at the
	// stable cert path. Default 0 keeps every existing domain a normal served
	// route.
	`
	ALTER TABLE domains ADD COLUMN cert_only INTEGER NOT NULL DEFAULT 0;
	`,

	// Migration 21: per-host issuance backoff after an ACME rate limit (#70).
	// Keyed by host (NOT by certificate id) so first-issuance hosts — which have
	// no certificates row yet — get backoff too. next_attempt_at gates the
	// renewal/first-issuance scans; attempts drives the exponential step;
	// last_error is surfaced for operators. Rows are deleted on successful
	// issuance.
	`
	CREATE TABLE IF NOT EXISTS cert_backoff (
		host            TEXT PRIMARY KEY,
		attempts        INTEGER NOT NULL DEFAULT 0,
		next_attempt_at TEXT NOT NULL,
		last_error      TEXT NOT NULL DEFAULT '',
		updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
	);
	`,

	// Migration 22: deferred parent deletions for the opt-in cascade (#104).
	// A cascade delete of a server/agent/zone must tear its domains down
	// THROUGH the reconciler (DNS record, cert, artifacts) — never a raw DB
	// cascade — so the parent row is only removed once its domains are gone.
	// This table records that intent; the reconciler finalizes it.
	`
	CREATE TABLE IF NOT EXISTS pending_parent_deletions (
		entity_type TEXT NOT NULL,
		entity_id   TEXT NOT NULL,
		actor       TEXT NOT NULL DEFAULT '',
		created_at  TEXT NOT NULL DEFAULT (datetime('now')),
		PRIMARY KEY (entity_type, entity_id)
	);
	`,

	// Migration 23: structured recovery state and nullable per-agent policy.
	`
	ALTER TABLE agents ADD COLUMN safe_auto_repair_override INTEGER;
	ALTER TABLE agents ADD COLUMN recovery_capability TEXT;
	INSERT OR IGNORE INTO settings (key, value) VALUES ('safe_auto_repair', 'true');

	CREATE TABLE recovery_diagnostics (
		id TEXT PRIMARY KEY,
		agent_id TEXT NOT NULL REFERENCES agents(id),
		code TEXT NOT NULL CHECK (code IN (
			'managed_orphan_config', 'managed_stale_temp', 'managed_cert_file_missing',
			'managed_runtime_key_missing', 'managed_runtime_key_mismatch',
			'generated_config_invalid', 'operator_config_invalid', 'permission_denied',
			'systemd_sandbox_denied', 'proxy_reload_failed', 'proxy_not_running',
			'port_conflict', 'proxy_binary_missing', 'unknown_proxy_error'
		)),
		subsystem TEXT NOT NULL,
		severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
		ownership TEXT NOT NULL CHECK (ownership IN ('nurproxy', 'operator', 'system', 'unknown')),
		summary TEXT NOT NULL,
		evidence TEXT NOT NULL DEFAULT '',
		affected_paths TEXT NOT NULL DEFAULT '[]',
		resource_fingerprint TEXT NOT NULL,
		proposed_action TEXT NOT NULL DEFAULT '' CHECK (proposed_action IN (
			'', 'prune_managed_orphan', 'remove_managed_temp', 'rematerialize_cert_bundle',
			'rematerialize_runtime_key', 'restore_last_live_artifact'
		)),
		auto_repair_eligible INTEGER NOT NULL DEFAULT 0 CHECK (auto_repair_eligible IN (0, 1)),
		hard_change INTEGER NOT NULL DEFAULT 0 CHECK (hard_change IN (0, 1)),
		first_seen_at INTEGER NOT NULL,
		last_seen_at INTEGER NOT NULL,
		occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
		resolved_at INTEGER,
		UNIQUE(agent_id, id)
	);
	CREATE UNIQUE INDEX idx_recovery_diagnostics_identity
		ON recovery_diagnostics(agent_id, code, resource_fingerprint);
	CREATE INDEX idx_recovery_diagnostics_agent_active
		ON recovery_diagnostics(agent_id, resolved_at, last_seen_at DESC, id);
	CREATE INDEX idx_recovery_diagnostics_agent_seen
		ON recovery_diagnostics(agent_id, last_seen_at DESC, id);

	CREATE TABLE recovery_operations (
		id TEXT PRIMARY KEY,
		agent_id TEXT NOT NULL REFERENCES agents(id),
		diagnostic_id TEXT NOT NULL,
		action TEXT NOT NULL CHECK (action IN (
			'prune_managed_orphan', 'remove_managed_temp', 'rematerialize_cert_bundle',
			'rematerialize_runtime_key', 'restore_last_live_artifact'
		)),
		resource_fingerprint TEXT NOT NULL,
		risk TEXT NOT NULL DEFAULT 'safe' CHECK (risk = 'safe'),
		request_source TEXT NOT NULL CHECK (request_source IN ('automatic', 'user')),
		state TEXT NOT NULL CHECK (state IN (
			'detected', 'diagnosis_only', 'planned', 'snapshotted', 'applying',
			'validating', 'succeeded', 'rolling_back', 'rolled_back',
			'rollback_failed', 'suppressed'
		)),
		step_summaries TEXT NOT NULL DEFAULT '[]',
		snapshot_reference TEXT NOT NULL DEFAULT '',
		validation_outcome TEXT NOT NULL DEFAULT '',
		rollback_outcome TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT '',
		started_at INTEGER NOT NULL,
		created_at INTEGER NOT NULL,
		received_at INTEGER NOT NULL,
		finished_at INTEGER,
		FOREIGN KEY (agent_id, diagnostic_id) REFERENCES recovery_diagnostics(agent_id, id)
	);
	CREATE INDEX idx_recovery_operations_agent_created
		ON recovery_operations(agent_id, created_at DESC, id DESC);
	CREATE INDEX idx_recovery_operations_agent_received
		ON recovery_operations(agent_id, received_at);
	CREATE INDEX idx_recovery_operations_breaker
		ON recovery_operations(agent_id, action, resource_fingerprint, state, received_at);
	`,

	// Migration 24: monotonic recovery-operation counters survive receipt retention
	// and agent deletion. Existing terminal receipts are folded into the rollup once
	// while this migration and its schema-version record share one transaction.
	`
	CREATE TABLE recovery_operation_totals (
		action TEXT NOT NULL CHECK (action IN (
			'prune_managed_orphan', 'remove_managed_temp', 'rematerialize_cert_bundle',
			'rematerialize_runtime_key', 'restore_last_live_artifact'
		)),
		outcome TEXT NOT NULL CHECK (outcome IN (
			'diagnosis_only', 'succeeded', 'rolled_back', 'rollback_failed', 'suppressed'
		)),
		request_source TEXT NOT NULL CHECK (request_source IN ('automatic', 'user')),
		count INTEGER NOT NULL CHECK (count >= 1),
		PRIMARY KEY (action, outcome, request_source)
	);
	INSERT INTO recovery_operation_totals (action, outcome, request_source, count)
		SELECT action, state, request_source, COUNT(*)
		FROM recovery_operations
		WHERE state IN ('diagnosis_only', 'succeeded', 'rolled_back', 'rollback_failed', 'suppressed')
		GROUP BY action, state, request_source;
	`,

	// Migration 25: support bounded latest-outcome breaker projection lookups.
	`
	CREATE INDEX idx_recovery_operations_breaker_source
		ON recovery_operations(agent_id, action, resource_fingerprint, state, request_source, received_at DESC);
	`,

	// Migration 26: separate diagnosis, ownership confidence, repair scope and
	// resolution mechanism so "resolved" never implies a repair succeeded.
	`
	ALTER TABLE recovery_diagnostics ADD COLUMN ownership_confidence TEXT NOT NULL DEFAULT 'unknown'
		CHECK (ownership_confidence IN ('certain', 'inferred', 'unknown'));
	ALTER TABLE recovery_diagnostics ADD COLUMN repair_scope TEXT NOT NULL DEFAULT 'ambiguous'
		CHECK (repair_scope IN (
			'exact_provenanced_file', 'exclusive_managed_directory', 'shared_backend_namespace',
			'agent_sandbox', 'detected_proxy_service', 'supported_package', 'local_firewall',
			'outside_managed_roots', 'ambiguous', 'unsupported_environment'
		));
	ALTER TABLE recovery_diagnostics ADD COLUMN repair_eligible INTEGER NOT NULL DEFAULT 0
		CHECK (repair_eligible IN (0, 1));
	ALTER TABLE recovery_diagnostics ADD COLUMN repair_refusal_code TEXT NOT NULL DEFAULT '';
	ALTER TABLE recovery_diagnostics ADD COLUMN resolution_reason TEXT NOT NULL DEFAULT ''
		CHECK (resolution_reason IN (
			'', 'repaired', 'resource_disappeared', 'desired_state_changed',
			'operator_resolved', 'superseded', 'condition_no_longer_observed'
		));
	ALTER TABLE recovery_diagnostics ADD COLUMN resolution_operation_id TEXT NOT NULL DEFAULT '';
	UPDATE recovery_diagnostics SET repair_eligible = auto_repair_eligible;
	UPDATE recovery_diagnostics SET
		resolution_reason = 'repaired',
		resolution_operation_id = COALESCE((
			SELECT operation.id FROM recovery_operations AS operation
			WHERE operation.agent_id = recovery_diagnostics.agent_id
				AND operation.diagnostic_id = recovery_diagnostics.id
				AND operation.state = 'succeeded'
			ORDER BY operation.received_at DESC LIMIT 1
		), '')
		WHERE resolved_at IS NOT NULL AND EXISTS (
			SELECT 1 FROM recovery_operations AS operation
			WHERE operation.agent_id = recovery_diagnostics.agent_id
				AND operation.diagnostic_id = recovery_diagnostics.id
				AND operation.state = 'succeeded'
		);
	UPDATE recovery_diagnostics SET resolution_reason = 'condition_no_longer_observed'
		WHERE resolved_at IS NOT NULL AND resolution_reason = '';
	`,

	// Migration 27: root-helper attestation identities are explicitly enrolled
	// per agent and cannot be silently rebound across hosts.
	`
	CREATE TABLE recovery_helper_instances (
		agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
		helper_instance_id TEXT NOT NULL UNIQUE,
		helper_build_id TEXT NOT NULL,
		attestation_key_id TEXT NOT NULL,
		attestation_public_key TEXT NOT NULL,
		hello_digest TEXT NOT NULL,
		enrolled_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX idx_recovery_helper_attestation_key
		ON recovery_helper_instances(attestation_key_id);
	CREATE UNIQUE INDEX idx_recovery_helper_agent_instance
		ON recovery_helper_instances(agent_id, helper_instance_id);
	`,

	// Migration 28: helper-attested hard-recovery plans and the two independent
	// confirmation events that authorize an orchestrator-signed execution grant.
	`
	CREATE UNIQUE INDEX IF NOT EXISTS idx_recovery_helper_agent_instance
		ON recovery_helper_instances(agent_id, helper_instance_id);
	CREATE TABLE recovery_execution_plans (
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		helper_plan_id TEXT NOT NULL,
		operation_id TEXT NOT NULL UNIQUE,
		helper_instance_id TEXT NOT NULL,
		diagnostic_id TEXT NOT NULL,
		action TEXT NOT NULL,
		logical_target TEXT NOT NULL,
		display_plan_hash TEXT NOT NULL,
		execution_plan_hash TEXT NOT NULL,
		resource_fingerprint TEXT NOT NULL,
		rollback_coverage TEXT NOT NULL,
		signed_plan TEXT NOT NULL,
		plan_digest TEXT NOT NULL,
		received_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		confirmation_1_id TEXT NOT NULL DEFAULT '',
		confirmation_1_at INTEGER,
		confirmation_2_id TEXT NOT NULL DEFAULT '',
		confirmation_2_at INTEGER,
		signed_grant TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (agent_id, helper_plan_id),
		FOREIGN KEY (agent_id, helper_instance_id)
			REFERENCES recovery_helper_instances(agent_id, helper_instance_id)
	);
	CREATE INDEX idx_recovery_execution_plans_agent_received
		ON recovery_execution_plans(agent_id, received_at DESC, helper_plan_id);
	`,

	// Migration 29: helper-attested execution outcomes remain bound to the exact
	// canonical execute request and survive agent retries and restarts.
	`
	ALTER TABLE recovery_execution_plans ADD COLUMN signed_receipt TEXT NOT NULL DEFAULT '';
	ALTER TABLE recovery_execution_plans ADD COLUMN receipt_digest TEXT NOT NULL DEFAULT '';
	ALTER TABLE recovery_execution_plans ADD COLUMN receipt_received_at INTEGER;
	`,

	// Migration 30: ordinary desired-state changes use the same attested helper
	// protocol without borrowing the interactive hard-repair confirmation flow.
	`
	CREATE TABLE managed_apply_executions (
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		operation_id TEXT NOT NULL,
		helper_instance_id TEXT NOT NULL,
		desired_state_revision TEXT NOT NULL,
		signed_intent TEXT NOT NULL,
		intent_digest TEXT NOT NULL,
		intent_received_at INTEGER NOT NULL,
		intent_expires_at INTEGER NOT NULL,
		is_current INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
		helper_plan_id TEXT NOT NULL DEFAULT '',
		signed_plan TEXT NOT NULL DEFAULT '',
		plan_digest TEXT NOT NULL DEFAULT '',
		plan_received_at INTEGER,
		plan_expires_at INTEGER,
		signed_grant TEXT NOT NULL DEFAULT '',
		grant_digest TEXT NOT NULL DEFAULT '',
		signed_receipt TEXT NOT NULL DEFAULT '',
		receipt_digest TEXT NOT NULL DEFAULT '',
		receipt_received_at INTEGER,
		PRIMARY KEY (agent_id, operation_id),
		FOREIGN KEY (agent_id, helper_instance_id)
			REFERENCES recovery_helper_instances(agent_id, helper_instance_id)
	);
	CREATE UNIQUE INDEX idx_managed_apply_current_agent
		ON managed_apply_executions(agent_id) WHERE is_current = 1;
	CREATE UNIQUE INDEX idx_managed_apply_helper_plan
		ON managed_apply_executions(agent_id, helper_plan_id) WHERE helper_plan_id != '';
	CREATE INDEX idx_managed_apply_agent_received
		ON managed_apply_executions(agent_id, intent_received_at DESC);
	`,

	// Migration 31: route deletions survive domain/artifact teardown and offline
	// agents until a helper-attested managed apply receipt proves removal.
	`
	CREATE TABLE managed_route_tombstones (
		agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		resource_id TEXT NOT NULL,
		host TEXT NOT NULL,
		backend TEXT NOT NULL CHECK (backend IN ('nginx', 'apache')),
		created_at INTEGER NOT NULL,
		PRIMARY KEY (agent_id, resource_id)
	);
	CREATE INDEX idx_managed_route_tombstones_agent_created
		ON managed_route_tombstones(agent_id, created_at, resource_id);
	`,

	// Migration 32: ownership of the agent anchor records (#152). The *_owned
	// columns say whether NurProxy CREATED the A / AAAA record (1) or adopted one
	// that already existed (0); the *_zone_id columns name the zone it was made
	// in. Existing rows default to 0 — provenance unknown means "adopted", so a
	// pre-existing anchor is never auto-deleted (fail closed).
	//
	// agent_anchor_cleanups holds anchor records released by an agent rename or
	// delete. A row stays until the provider delete succeeds (or the record is
	// already gone), so a failed delete is retried by the next reconcile cycle.
	// provider_id / zone_external_id snapshot the ORIGINAL provider and zone, so
	// later zone reassignment cannot redirect the delete. No FK to agents: the
	// agent row may already be gone.
	`
	ALTER TABLE agents ADD COLUMN dns_record_owned    INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE agents ADD COLUMN dns_record_owned6   INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE agents ADD COLUMN dns_record_zone_id  TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN dns_record_zone_id6 TEXT NOT NULL DEFAULT '';
	CREATE TABLE agent_anchor_cleanups (
		id               INTEGER PRIMARY KEY AUTOINCREMENT,
		agent_id         TEXT NOT NULL,
		fqdn             TEXT NOT NULL,
		record_type      TEXT NOT NULL CHECK (record_type IN ('A', 'AAAA')),
		record_id        TEXT NOT NULL,
		owned            INTEGER NOT NULL DEFAULT 0 CHECK (owned IN (0, 1)),
		zone_id          TEXT NOT NULL DEFAULT '',
		provider_id      TEXT NOT NULL DEFAULT '',
		zone_external_id TEXT NOT NULL DEFAULT '',
		reason           TEXT NOT NULL DEFAULT '',
		attempts         INTEGER NOT NULL DEFAULT 0,
		last_error       TEXT NOT NULL DEFAULT '',
		created_at       TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE (zone_id, record_id)
	);
	`,

	// Migration 33: per-domain Cloudflare proxy (orange cloud) setting (#126).
	// NULL means "not set": the reconciler keeps whatever proxy state the live
	// record has, so existing domains keep today's behavior. 0 / 1 are an
	// explicit operator choice that the reconciler enforces.
	`
	ALTER TABLE domains ADD COLUMN proxied INTEGER CHECK (proxied IS NULL OR proxied IN (0, 1));
	`,

	// Migration 34: where a stored certificate came from (#80). 'acme' is a
	// centrally issued cert; 'imported' is an operator-uploaded bundle. Renewal
	// re-issues an imported cert for its host only, not for the SAN list the
	// operator's CA chose. Existing rows were all issued by NurProxy.
	`
	ALTER TABLE certificates ADD COLUMN source TEXT NOT NULL DEFAULT 'acme'
		CHECK (source IN ('acme', 'imported'));
	`,

	// Migration 35: domain CNAME records released by a rename or zone move
	// (#151). Same contract as agent_anchor_cleanups: a row stays until the
	// provider delete succeeds or the record is already gone, and provider_id /
	// zone_external_id snapshot the ORIGINAL provider and zone so a
	// cross-provider move still deletes through the old one. Adopted rows
	// (owned=0) are never deleted; they stay until the new record exists so
	// their proxied snapshot can still be inherited. content is the target the
	// record had when it was released, proxied the record's Cloudflare proxy
	// state read once from the provider (NULL until read). deleted=1 marks an
	// owned record already deleted by the wait bound while the domain still has
	// no new record; the row then only keeps the proxied snapshot. No FK to
	// domains: the domain may be deleted before the cleanup runs.
	`
	CREATE TABLE domain_dns_cleanups (
		id               INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id        INTEGER NOT NULL,
		fqdn             TEXT NOT NULL,
		record_id        TEXT NOT NULL,
		owned            INTEGER NOT NULL DEFAULT 0 CHECK (owned IN (0, 1)),
		content          TEXT NOT NULL DEFAULT '',
		proxied          INTEGER CHECK (proxied IS NULL OR proxied IN (0, 1)),
		deleted          INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
		zone_id          TEXT NOT NULL DEFAULT '',
		provider_id      TEXT NOT NULL DEFAULT '',
		zone_external_id TEXT NOT NULL DEFAULT '',
		attempts         INTEGER NOT NULL DEFAULT 0,
		last_error       TEXT NOT NULL DEFAULT '',
		created_at       TEXT NOT NULL DEFAULT (datetime('now')),
		UNIQUE (zone_id, record_id)
	);
	CREATE INDEX idx_domain_dns_cleanups_record
		ON domain_dns_cleanups(zone_external_id, record_id);
	`,

	// Migration 36: domains.server_id, domains.zone_id and servers.agent_id
	// become ON DELETE RESTRICT (#104). A parent with children can then only
	// be removed after its domains went through the reconciler teardown; no
	// raw DB cascade can skip the DNS/cert/artifact cleanup. SQLite cannot
	// alter a constraint, so the tables are rebuilt in Go (see
	// rebuildParentFKsRestrict) from their live schema, which keeps every
	// column, CHECK, index and trigger later migrations added.
	migrationRestrictParentFKs,

	// Migration 37: dns_error holds the reason the domain's public DNS record
	// could not be created, adopted or corrected, separately from error_msg.
	// A route apply rewrites status and error_msg; while dns_error is set it
	// keeps the domain in error with that reason instead of reporting it
	// active or degraded for an unrelated cause. Empty means the last DNS pass
	// worked.
	`ALTER TABLE domains ADD COLUMN dns_error TEXT NOT NULL DEFAULT '';`,

	// Migration 38: server discovery sources (#25). config is the source's
	// credentials, AES-256-GCM encrypted like providers.config. last_result is
	// the JSON result of the last successful run (machines and addresses, no
	// secrets); sync_interval is in seconds, 0 = run only on demand. An
	// imported server remembers its source and the machine's external_id; the
	// partial unique index keeps one server per machine.
	// discovery_missing_since is set while a re-sync no longer finds the
	// machine ('' = present).
	`
	CREATE TABLE discovery_sources (
		id            TEXT PRIMARY KEY,
		type          TEXT NOT NULL,
		name          TEXT NOT NULL,
		config        TEXT NOT NULL,
		sync_interval INTEGER NOT NULL DEFAULT 0,
		last_run_at   TEXT NOT NULL DEFAULT '',
		last_error    TEXT NOT NULL DEFAULT '',
		last_result   TEXT NOT NULL DEFAULT '',
		created_at    TEXT NOT NULL DEFAULT (datetime('now'))
	);
	ALTER TABLE servers ADD COLUMN discovery_source_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE servers ADD COLUMN external_id TEXT NOT NULL DEFAULT '';
	ALTER TABLE servers ADD COLUMN discovery_missing_since TEXT NOT NULL DEFAULT '';
	CREATE UNIQUE INDEX idx_servers_discovery_external
		ON servers(discovery_source_id, external_id) WHERE external_id <> '';
	`,

	// Migration 39: per-domain failover to backup servers on other agents
	// (#74). domain_backups lists the backups in priority order (lower first;
	// the primary is domains.server_id and not stored here). domain_failover
	// is the reconciler's decision state for a domain with backups: the server
	// whose agent the CNAME points at, the more preferred candidate waiting out
	// the failback delay and since when, whether every candidate was down at
	// the last pass, how often the target switched, when the last pass ran
	// and since when a settle period holds the target. domain_standby_status
	// is the last standby apply a backup agent acknowledged: ready when the
	// route applied and the certificate it needs was in the store.
	`
	CREATE TABLE domain_backups (
		domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
		server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
		priority  INTEGER NOT NULL,
		PRIMARY KEY (domain_id, server_id)
	);
	CREATE INDEX idx_domain_backups_server ON domain_backups(server_id);
	CREATE TABLE domain_failover (
		domain_id         INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
		active_server_id  TEXT NOT NULL DEFAULT '',
		pending_server_id TEXT NOT NULL DEFAULT '',
		pending_since     TEXT,
		all_down          INTEGER NOT NULL DEFAULT 0 CHECK (all_down IN (0, 1)),
		switched_at       TEXT,
		switches          INTEGER NOT NULL DEFAULT 0,
		evaluated_at      TEXT,
		settle_since      TEXT
	);
	CREATE TABLE domain_standby_status (
		domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
		agent_id   TEXT NOT NULL,
		ready      INTEGER NOT NULL DEFAULT 0 CHECK (ready IN (0, 1)),
		reason     TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL,
		PRIMARY KEY (domain_id, agent_id)
	);
	INSERT OR IGNORE INTO settings (key, value) VALUES ('failover_grace', '30');
	INSERT OR IGNORE INTO settings (key, value) VALUES ('failover_failback', 'true');
	INSERT OR IGNORE INTO settings (key, value) VALUES ('failover_failback_delay', '300');
	INSERT OR IGNORE INTO settings (key, value) VALUES ('failover_settle', '90');
	`,

	// Migration 40: agent self-update (#73). agent_upgrades records every
	// operator-requested upgrade and its progress; the partial unique index
	// keeps at most one unfinished upgrade per agent. agent_self_update holds
	// the per-agent auto-upgrade opt-in (off by default) and the agent's last
	// self-update capability report. Both live beside the agents table so the
	// hot agent row and its scanner stay unchanged; rows go with the agent.
	`
	CREATE TABLE agent_upgrades (
		id             TEXT PRIMARY KEY,
		agent_id       TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		from_version   TEXT NOT NULL DEFAULT '',
		target_version TEXT NOT NULL,
		state          TEXT NOT NULL CHECK (state IN ('requested', 'downloading', 'installed', 'restarting', 'done', 'failed', 'rolled_back')),
		error          TEXT NOT NULL DEFAULT '',
		triggered_by   TEXT NOT NULL DEFAULT 'manual' CHECK (triggered_by IN ('manual', 'rollout', 'auto')),
		rollout_id     TEXT NOT NULL DEFAULT '',
		requested_by   TEXT NOT NULL DEFAULT '',
		created_at     TEXT NOT NULL,
		updated_at     TEXT NOT NULL
	);
	CREATE INDEX idx_agent_upgrades_agent ON agent_upgrades(agent_id, created_at);
	CREATE UNIQUE INDEX idx_agent_upgrades_active ON agent_upgrades(agent_id)
		WHERE state IN ('requested', 'downloading', 'installed', 'restarting');
	CREATE TABLE agent_self_update (
		agent_id     TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
		auto_upgrade INTEGER NOT NULL DEFAULT 0 CHECK (auto_upgrade IN (0, 1)),
		capability   TEXT,
		updated_at   TEXT NOT NULL
	);
	`,

	// Migration 41: certificate bundles the agent found on its host (#80), as
	// a JSON array of models.DiscoveredCert. Metadata only, never key material;
	// the operator adopts one explicitly and only then the agent uploads it.
	// domains.cert_adoption_skipped records that the operator chose to issue a
	// new certificate instead of adopting one, which ends the issuance hold.
	`
	ALTER TABLE agents ADD COLUMN detected_certs TEXT NOT NULL DEFAULT '';
	ALTER TABLE domains ADD COLUMN cert_adoption_skipped INTEGER NOT NULL DEFAULT 0
		CHECK (cert_adoption_skipped IN (0, 1));
	`,

	// Migration 42: cert_status keeps the outcome of the last issuance or
	// renewal per certificate host (F4), so the dashboard can show why a host
	// has no current certificate instead of only an audit line. last_error and
	// attempts are set on every failed order and cleared by the next success.
	// adopted_from names the agent and path an adopted certificate came from;
	// the certificates row only knows it was imported.
	`
	CREATE TABLE IF NOT EXISTS cert_status (
		host          TEXT PRIMARY KEY,
		last_error    TEXT NOT NULL DEFAULT '',
		last_error_at TEXT NOT NULL DEFAULT '',
		attempts      INTEGER NOT NULL DEFAULT 0,
		adopted_from  TEXT NOT NULL DEFAULT '',
		updated_at    TEXT NOT NULL DEFAULT (datetime('now'))
	);
	`,

	// Migration 43: a discovered machine can be imported once per agent
	// instead of once overall, so a failover agent gets its own server for the
	// same VM (discovery "lock per agent and guest").
	`
	DROP INDEX IF EXISTS idx_servers_discovery_external;
	CREATE UNIQUE INDEX idx_servers_discovery_external_agent
		ON servers(discovery_source_id, external_id, agent_id) WHERE external_id <> '';
	`,

	// Migration 44: keep_imported marks an uploaded or adopted certificate the
	// operator wants to keep. Central renewal then leaves it alone instead of
	// replacing it with an ACME certificate once it enters the renew window.
	// Storing any non-imported certificate for the host resets it.
	`
	ALTER TABLE certificates ADD COLUMN keep_imported INTEGER NOT NULL DEFAULT 0
		CHECK (keep_imported IN (0, 1));
	`,

	// Migration 45: named admin API keys. Creates api_keys and moves the single
	// admin_api_key setting into it as "default" (Go step, see api_keys.go).
	migrationNamedAPIKeys,

	// Migration 46: the notifiers table was created by the first migration for a
	// per-channel notification model that was never built; notifications are
	// one webhook stored in settings. Nothing ever read or wrote it.
	`
	DROP TABLE IF EXISTS notifiers;
	`,

	// Migration 47: discovery_sources.last_result_at is when last_result was stored,
	// i.e. the last successful run. last_run_at also moves on a failed run,
	// so it cannot say how old the stored view of the source is.
	`
	ALTER TABLE discovery_sources ADD COLUMN last_result_at TEXT NOT NULL DEFAULT '';
	UPDATE discovery_sources SET last_result_at = last_run_at WHERE last_error = '' AND last_result <> '';
	`,

	// Migration 48: audit retention. One-time cleanup of the routine rows that
	// are no longer written: every managed apply grant and success (the
	// execution itself stays in managed_apply_executions), and repeated
	// apply_failed rows, of which the first and last per artifact and error
	// text remain. managed_apply_executions keeps at most 32 rows per agent
	// (maxManagedApplyExecutionsPerAgent), always with the current one and the
	// newest receipted one. The indexes serve the activity page's order and
	// count and the per-object lookups of the audit log.
	`
	DELETE FROM audit_log WHERE entity_type = 'managed_apply' AND action IN ('grant_issued', 'succeeded');
	DELETE FROM audit_log WHERE entity_type = 'config_artifact' AND action = 'apply_failed' AND id NOT IN (
		SELECT MIN(id) FROM audit_log WHERE entity_type = 'config_artifact' AND action = 'apply_failed' GROUP BY entity_id, details
		UNION ALL
		SELECT MAX(id) FROM audit_log WHERE entity_type = 'config_artifact' AND action = 'apply_failed' GROUP BY entity_id, details);
	DELETE FROM managed_apply_executions WHERE is_current = 0
		AND rowid IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (
			PARTITION BY agent_id ORDER BY intent_received_at DESC) AS n FROM managed_apply_executions) WHERE n > 32)
		AND rowid NOT IN (SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (
			PARTITION BY agent_id ORDER BY receipt_received_at DESC) AS n FROM managed_apply_executions WHERE signed_receipt != '') WHERE n = 1);
	CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at, id);
	CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id, id);
	`,

	// Migration 49: anchor_families picks the address records of the agent's
	// anchor: both (every reported family, the behavior so far), v4 (A only)
	// or v6 (AAAA only, for IPv6-only and DS-Lite hosts).
	`
	ALTER TABLE agents ADD COLUMN anchor_families TEXT NOT NULL DEFAULT 'both'
		CHECK (anchor_families IN ('both', 'v4', 'v6'));
	`,

	// Migration 50: a domain's own custom error page (REQ-768). Kept out of
	// domains.proxy_config, which every domain list carries, so a 64 KiB page
	// never rides along there. digest is the SHA-256 of html and lets the
	// reconciler send a page shared by several domains once.
	`
	CREATE TABLE IF NOT EXISTS domain_error_pages (
		domain_id  INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
		html       TEXT NOT NULL,
		digest     TEXT NOT NULL,
		size       INTEGER NOT NULL,
		updated_at TEXT NOT NULL
	);
	`,

	// Migration 51: agent_reachability is the latest outside check of each
	// agent per address family and port, one row per vantage point (the
	// orchestrator, later other agents). It never gates a domain.
	`
	CREATE TABLE IF NOT EXISTS agent_reachability (
		agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		family     TEXT NOT NULL CHECK (family IN ('v4', 'v6')),
		port       INTEGER NOT NULL CHECK (port IN (80, 443)),
		state      TEXT NOT NULL CHECK (state IN ('reachable', 'unreachable', 'unknown')),
		cause      TEXT NOT NULL DEFAULT '',
		vantage    TEXT NOT NULL,
		detail     TEXT NOT NULL DEFAULT '',
		checked_at TEXT NOT NULL,
		PRIMARY KEY (agent_id, vantage, family, port)
	);
	`,

	// Migration 52: tunnel edges (REQ-766). tunnel_providers holds the
	// tunnel accesses, kept apart from the DNS providers, with their config
	// encrypted like a provider config. agent_tunnels is the tunnel of one
	// tunnel edge; token is its connector token, encrypted. Both foreign keys
	// RESTRICT: the tunnel has to be deleted at the provider before its agent
	// or access can go, or the connector token keeps working.
	`
	CREATE TABLE IF NOT EXISTS tunnel_providers (
		id         TEXT PRIMARY KEY,
		type       TEXT NOT NULL,
		name       TEXT NOT NULL,
		config     TEXT NOT NULL,
		created_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS agent_tunnels (
		agent_id           TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE RESTRICT,
		tunnel_provider_id TEXT NOT NULL REFERENCES tunnel_providers(id) ON DELETE RESTRICT,
		external_id        TEXT NOT NULL DEFAULT '',
		target             TEXT NOT NULL DEFAULT '',
		token              TEXT NOT NULL DEFAULT '',
		status             TEXT NOT NULL DEFAULT 'pending'
			CHECK (status IN ('pending', 'active', 'degraded', 'down', 'error')),
		status_detail      TEXT NOT NULL DEFAULT '',
		connections        INTEGER NOT NULL DEFAULT 0,
		status_at          TEXT NOT NULL DEFAULT '',
		created_at         TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_agent_tunnels_provider ON agent_tunnels(tunnel_provider_id);
	`,

	// Migration 53: what the agent reports about itself each heartbeat.
	// cert_dir is the directory its proxy loads pushed certificates from, shown
	// in cert-only paths and the config preview; never used to write anything.
	// instance is its validated instance name, '' for the default instance.
	`
	ALTER TABLE agents ADD COLUMN cert_dir TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN instance TEXT NOT NULL DEFAULT '';
	`,

	// Migration 54: a domain's maintenance mode (REQ-775). maintenance_until
	// is RFC 3339 in UTC with whole seconds ('' = no end time), so the
	// reconciler's switch-off compares it as text. maintenance_allow is a JSON
	// list of IPs and CIDR ranges. The domain's own maintenance page is kept
	// out of the domains row for the same reason as its error page
	// (migration 50); without one the domain shows the standard page.
	`
	ALTER TABLE domains ADD COLUMN maintenance_enabled INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE domains ADD COLUMN maintenance_until TEXT NOT NULL DEFAULT '';
	ALTER TABLE domains ADD COLUMN maintenance_allow TEXT NOT NULL DEFAULT '[]';
	CREATE TABLE IF NOT EXISTS domain_maintenance_pages (
		domain_id  INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
		html       TEXT NOT NULL,
		digest     TEXT NOT NULL,
		size       INTEGER NOT NULL,
		updated_at TEXT NOT NULL
	);
	`,

	// Migration 55: the A/AAAA records of an apex domain on a DNS provider
	// without CNAME flattening (REQ-778). Such a domain gets a copy of its
	// active agent's addresses instead of a CNAME, one record per family,
	// so it cannot live in the single dns_record_id of the domains row.
	// managed has the meaning of domains.dns_managed. agent_id is the agent
	// whose address NurProxy last wrote or adopted ('' = unknown) and content
	// that address: only a DDNS agent's own new address moves a record
	// written for it, and a record that no longer holds content was changed
	// at the provider.
	`
	CREATE TABLE IF NOT EXISTS domain_apex_records (
		domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
		type      TEXT NOT NULL CHECK (type IN ('A', 'AAAA')),
		record_id TEXT NOT NULL,
		managed   INTEGER NOT NULL DEFAULT 0,
		agent_id  TEXT NOT NULL DEFAULT '',
		content   TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (domain_id, type)
	);
	`,

	// Migration 56: the content NurProxy last wrote to (or adopted at) an
	// agent's anchor records and a domain's CNAME, next to id and ownership,
	// also while an anchor waits for cleanup (domain_dns_cleanups and
	// domain_apex_records already have it). On providers with record sets the
	// id changes with the content, so a record whose stored id went stale is
	// found again by it. '' = not known: such a record set value is never
	// deleted, and providers with stable ids do not need it.
	`
	ALTER TABLE agents ADD COLUMN dns_record_content TEXT NOT NULL DEFAULT '';
	ALTER TABLE agents ADD COLUMN dns_record_content6 TEXT NOT NULL DEFAULT '';
	ALTER TABLE domains ADD COLUMN dns_record_content TEXT NOT NULL DEFAULT '';
	ALTER TABLE agent_anchor_cleanups ADD COLUMN content TEXT NOT NULL DEFAULT '';
	`,

	// Migration 57: the address an agent outside DDNS mode had at its name when
	// it was last read at the provider, one row per family, when it is not the
	// one NurProxy wrote (agents.dns_record_content, which proves ownership and
	// so must not take over a value the operator put there). An apex domain
	// keeps it while the name cannot be read. record_id and written are the
	// agent's anchor id and content at that time and fqdn its name: the row
	// counts only while they are unchanged.
	`
	CREATE TABLE IF NOT EXISTS agent_anchor_seen (
		agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		type      TEXT NOT NULL CHECK (type IN ('A', 'AAAA')),
		fqdn      TEXT NOT NULL,
		record_id TEXT NOT NULL,
		written   TEXT NOT NULL,
		content   TEXT NOT NULL,
		PRIMARY KEY (agent_id, type)
	);
	`,
}

// migrationRestrictParentFKs is the placeholder text of the migration that
// rebuilds servers and domains with RESTRICT foreign keys. It is a plain SQL
// comment, so executing it as text is a no-op; migrate runs the Go step from
// goMigrations instead.
const migrationRestrictParentFKs = "-- migration 36: rebuildParentFKsRestrict (Go)"

// goMigrations maps a migration's placeholder text to the Go step that
// performs it. Keyed by text, not by version, so renumbering on a rebase
// cannot attach a step to the wrong migration.
var goMigrations = map[string]func(ctx context.Context, tx *sql.Tx) error{
	migrationRestrictParentFKs: rebuildParentFKsRestrict,
	migrationNamedAPIKeys:      migrateNamedAPIKeys,
}

// migrate applies any outstanding migrations. It uses a simple
// schema_version table to track which migrations have already run.
//
// All pending migrations are applied inside a SINGLE transaction: begin once,
// apply every version > current and record its schema_version row, then commit
// once. This is both faster on a fresh database (one WAL fsync instead of one
// per migration — a cold boot of N migrations no longer pays N fsyncs, which
// previously pushed first-boot readiness past the sandbox health-wait) and
// strictly all-or-nothing: any failure rolls the whole batch back, so the
// schema is never left at a partially-migrated version. Idempotency is
// preserved — only versions strictly greater than the recorded maximum are
// applied, so a second call with nothing pending opens no transaction at all.
//
// The batch runs with foreign key enforcement OFF on a pinned connection, the
// procedure SQLite prescribes for table rebuilds: with enforcement on, DROP
// TABLE runs an implicit DELETE that fires ON DELETE actions in other tables
// (CASCADE, SET NULL) and would wipe or detach rows the rebuild is about to
// copy back. PRAGMA foreign_keys is a no-op inside a transaction, so it is
// switched before BEGIN and restored after COMMIT. Before committing,
// PRAGMA foreign_key_check must not report any violation that was not already
// there before the batch.
func (d *DB) migrate() error {
	ctx := context.Background()

	// Ensure the version tracking table exists.
	if _, err := d.sql.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("creating schema_version table: %w", err)
	}

	var current int
	row := d.sql.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_version")
	if err := row.Scan(&current); err != nil {
		return fmt.Errorf("reading schema version: %w", err)
	}

	// A newer NurProxy already migrated this database: its tables and data
	// may mean things this binary does not know, so it must not run on it.
	if current > len(migrations) {
		return &SchemaTooNewError{Current: current, Known: len(migrations)}
	}
	// Nothing pending — no transaction, no work.
	if current == len(migrations) {
		return nil
	}

	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pinning migration connection: %w", err)
	}
	defer conn.Close()

	if err := setForeignKeys(ctx, conn, false); err != nil {
		return err
	}
	migErr := applyMigrations(ctx, conn, current)
	// Restore enforcement even when the batch failed: the connection goes back
	// to the pool. If restoring fails, Open fails and closes the pool anyway.
	if err := setForeignKeys(ctx, conn, true); err != nil && migErr == nil {
		migErr = err
	}
	return migErr
}

// SchemaTooNewError means the database was migrated by a newer NurProxy than
// this binary. Migrations are not reversible, so the only way back to an
// older release is a backup taken before the upgrade.
type SchemaTooNewError struct {
	Current, Known int
}

func (e *SchemaTooNewError) Error() string {
	return fmt.Sprintf("database schema version %d is newer than this NurProxy knows (%d): "+
		"it was upgraded by a newer release. Run that release again, or restore a backup taken before the upgrade; "+
		"downgrading a migrated database is not supported", e.Current, e.Known)
}

// applyMigrations runs every migration after version current in one
// transaction on conn and commits only if no new foreign key violation
// appeared.
func applyMigrations(ctx context.Context, conn *sql.Conn, current int) error {
	before, err := foreignKeyViolations(ctx, conn)
	if err != nil {
		return err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning migrations: %w", err)
	}
	defer tx.Rollback()

	for i := current; i < len(migrations); i++ {
		if step, ok := goMigrations[migrations[i]]; ok {
			err = step(ctx, tx)
		} else {
			_, err = tx.ExecContext(ctx, migrations[i])
		}
		if err != nil {
			return fmt.Errorf("executing migration %d: %w", i+1, err)
		}

		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_version (version) VALUES (?)", i+1); err != nil {
			return fmt.Errorf("recording migration %d: %w", i+1, err)
		}
	}

	after, err := foreignKeyViolations(ctx, tx)
	if err != nil {
		return err
	}
	var added []string
	for edge, n := range after {
		if n > before[edge] {
			added = append(added, fmt.Sprintf("%s (%d new)", edge, n-before[edge]))
		}
	}
	if len(added) > 0 {
		sort.Strings(added)
		return fmt.Errorf("migrations would introduce foreign key violations: %s", strings.Join(added, ", "))
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing migrations: %w", err)
	}
	return nil
}

// setForeignKeys switches foreign key enforcement on conn and reads it back,
// because SQLite silently ignores the pragma inside an open transaction.
func setForeignKeys(ctx context.Context, conn *sql.Conn, on bool) error {
	want := 0
	if on {
		want = 1
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA foreign_keys = %d", want)); err != nil {
		return fmt.Errorf("setting foreign_keys=%d: %w", want, err)
	}
	var got int
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&got); err != nil {
		return fmt.Errorf("reading foreign_keys: %w", err)
	}
	if got != want {
		return fmt.Errorf("foreign_keys is %d after setting it to %d", got, want)
	}
	return nil
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// foreignKeyViolations counts PRAGMA foreign_key_check rows per
// "child -> parent" edge. Counting per edge rather than per rowid keeps the
// comparison stable across a table rebuild.
func foreignKeyViolations(ctx context.Context, q queryer) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return nil, fmt.Errorf("checking foreign keys: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return nil, fmt.Errorf("scanning foreign key check: %w", err)
		}
		out[table+" -> "+parent]++
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("checking foreign keys: %w", err)
	}
	return out, nil
}

// SchemaVersion reports the applied schema version of the database at dbPath
// and the target version this binary migrates to — WITHOUT running migrations
// or requiring the encryption key. It is the read-only backing of the
// `nurproxy db version` CLI (#75): safe against a live orchestrator's database
// (WAL readers don't block the writer) and against a copy/backup. A database
// with no schema_version table reports version 0.
func SchemaVersion(dbPath string) (current, target int, err error) {
	conn, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	if err != nil {
		return 0, 0, fmt.Errorf("opening database read-only: %w", err)
	}
	defer conn.Close()
	target = len(migrations)
	row := conn.QueryRow("SELECT COALESCE(MAX(version), 0) FROM schema_version")
	if err := row.Scan(&current); err != nil {
		// A pre-migration database (or an empty file) has no schema_version table.
		if strings.Contains(err.Error(), "no such table") {
			return 0, target, nil
		}
		return 0, target, fmt.Errorf("reading schema version: %w", err)
	}
	return current, target, nil
}
