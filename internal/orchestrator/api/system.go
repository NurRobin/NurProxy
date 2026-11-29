package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// caFailingSince remembers, per server, the probe time at which the ACME CA
// was first seen unreachable in the current outage. It is cleared on the
// first successful probe. Observed when /health is read (the dashboard polls
// it), so it is the earliest failing probe anyone looked at.
var caFailingSince sync.Map // *Server -> time.Time

// GET /api/v1/health — liveness + a real database check. Returns 503 (not 200)
// when the DB is unreachable, so a load balancer or monitor can detect a wedged
// orchestrator instead of seeing a hollow "ok".
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	checks := map[string]string{"database": "ok"}
	since := map[string]string{}
	// ACME-CA reachability (#91): a CA-egress problem on the orchestrator host
	// is surfaced here (and as a dashboard banner) so it can never be mistaken
	// for per-domain issuance flakiness. Absent when not wired (ACME dry-run) or
	// before the first probe.
	if s.caStatus != nil {
		if st := s.caStatus(); !st.CheckedAt.IsZero() {
			if st.OK {
				checks["acme_ca"] = "ok"
				caFailingSince.Delete(s)
			} else {
				checks["acme_ca"] = st.Detail
				first, _ := caFailingSince.LoadOrStore(s, st.CheckedAt)
				since["acme_ca"] = first.(time.Time).UTC().Format(time.RFC3339)
			}
		}
	}
	// Old agent anchor records queued for deletion (#152). Counts only: the
	// endpoint is unauthenticated, so the provider errors stay in the log.
	if pending, failing, err := s.db.AgentAnchorCleanupCounts(ctx); err == nil && pending > 0 {
		if failing > 0 {
			checks["agent_dns_cleanup"] = fmt.Sprintf("%d old agent DNS record(s) queued for deletion, %d failing (see orchestrator log)", pending, failing)
		} else {
			checks["agent_dns_cleanup"] = fmt.Sprintf("ok (%d old agent DNS record(s) queued for deletion)", pending)
		}
	}
	// Old domain records released by renames / zone moves (#151), same rules.
	if pending, failing, err := s.db.DomainDNSCleanupCounts(ctx); err == nil && pending > 0 {
		if failing > 0 {
			checks["domain_dns_cleanup"] = fmt.Sprintf("%d old domain DNS record(s) queued for deletion, %d failing (see orchestrator log)", pending, failing)
		} else {
			checks["domain_dns_cleanup"] = fmt.Sprintf("ok (%d old domain DNS record(s) queued for deletion)", pending)
		}
	}
	resp := map[string]any{
		"status":  "ok",
		"version": s.version,
		"checks":  checks,
		// since: when a failing check was first seen failing (RFC 3339), so the
		// dashboard can say "since 14:20" instead of only "failing".
		"since":        since,
		"dry_run":      s.dnsDryRun || s.acmeDryRun || (s.discovery != nil && s.discovery.DryRun()),
		"dns_dry_run":  s.dnsDryRun,
		"acme_dry_run": s.acmeDryRun,
		// discovery_dry_run: discovery sources return a fixed sandbox set.
		"discovery_dry_run": s.discovery != nil && s.discovery.DryRun(),
	}
	if err := s.db.Ping(ctx); err != nil {
		// Log the raw error for operators, but never reflect the database
		// error string to unauthenticated callers — it can leak internal
		// detail (paths, driver internals). Return a generic message.
		log.Printf("health: database ping failed: %v", err)
		resp["status"] = "degraded"
		resp["checks"] = map[string]string{"database": "database unavailable"}
		writeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/v1/audit-log — newest first, paginated with ?limit=&offset=.
// Filters (all optional, combined with AND): source, entity_type (comma
// list), entity_id, result=error|ok, severity (comma list of
// info|warn|error), q (text search incl. resolved names), since/until
// (RFC 3339), access=exclude|only (read-only events such as an opened log
// tail). Each entry carries its severity and the resolved entity name.
func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := db.AuditFilter{
		Limit:    50,
		Source:   q.Get("source"), // ui|api|mcp|agent|system|dryrun
		EntityID: strings.TrimSpace(q.Get("entity_id")),
		Q:        q.Get("q"),
	}

	if l := q.Get("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v <= 1000 {
			f.Limit = v
		}
	}
	if o := q.Get("offset"); o != "" {
		if v, err := strconv.Atoi(o); err == nil && v >= 0 {
			f.Offset = v
		}
	}
	f.EntityTypes = splitList(q.Get("entity_type"))
	switch res := q.Get("result"); res {
	case "", "error", "ok":
		f.Result = res
	default:
		writeError(w, http.StatusBadRequest, "result must be error or ok")
		return
	}
	switch acc := q.Get("access"); acc {
	case "", "exclude", "only":
		f.Access = acc
	default:
		writeError(w, http.StatusBadRequest, "access must be exclude or only")
		return
	}
	for _, sev := range splitList(q.Get("severity")) {
		if sev != db.AuditSeverityInfo && sev != db.AuditSeverityWarn && sev != db.AuditSeverityError {
			writeError(w, http.StatusBadRequest, "severity must be info, warn or error")
			return
		}
		f.Severities = append(f.Severities, sev)
	}
	for _, p := range []struct {
		name string
		dst  *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := q.Get(p.name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, http.StatusBadRequest, p.name+" must be an RFC 3339 time")
				return
			}
			*p.dst = t
		}
	}

	entries, total, err := s.db.QueryAuditLog(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit log")
		return
	}
	s.db.ResolveAuditEntities(entries)
	if entries == nil {
		entries = []models.AuditLogEntry{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"entries": entries,
		"total":   total,
		"limit":   f.Limit,
		"offset":  f.Offset,
		"source":  f.Source,
	})
}

// splitList splits a comma-separated query value, dropping empty items.
func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// apiKeyHintSetting stores a short display preview ("abcd…wxyz") written at
// generation time, since only the key's hash is persisted (the plaintext is
// shown once and never recoverable from storage).
const apiKeyHintSetting = "admin_api_key_hint"

// GET /api/v1/api-key — reports whether an admin API key exists (never returns
// the key itself, only the masked preview captured at generation time).
func (s *Server) handleGetAPIKey(w http.ResponseWriter, r *http.Request) {
	key, err := s.db.GetSetting("admin_api_key")
	if err != nil || key == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{"exists": false})
		return
	}
	masked, _ := s.db.GetSetting(apiKeyHintSetting)
	writeJSON(w, http.StatusOK, map[string]interface{}{"exists": true, "masked": masked})
}

// POST /api/v1/api-key — generates (or regenerates) the admin API key and
// returns it once. Only the key's SHA-256 is persisted — the full-access
// credential must not be readable from a leaked DB or backup, exactly like
// agent tokens and the admin password — plus a short hint for the dashboard's
// masked preview.
func (s *Server) handleGenerateAPIKey(w http.ResponseWriter, r *http.Request) {
	key, err := auth.GenerateAPIKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate API key")
		return
	}
	if err := s.db.SetSetting("admin_api_key", auth.HashToken(key)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save API key")
		return
	}
	hint := ""
	if len(key) > 8 {
		hint = key[:4] + "…" + key[len(key)-4:]
	}
	if err := s.db.SetSetting(apiKeyHintSetting, hint); err != nil {
		log.Printf("api-key: failed to save display hint: %v", err)
	}
	s.audit(r, "system", "admin", "generate_api_key", "admin API key generated")
	writeJSON(w, http.StatusCreated, map[string]string{"api_key": key})
}

// DELETE /api/v1/api-key — revokes the admin API key.
func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if err := s.db.SetSetting("admin_api_key", ""); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke API key")
		return
	}
	if err := s.db.SetSetting(apiKeyHintSetting, ""); err != nil {
		log.Printf("api-key: failed to clear display hint: %v", err)
	}
	s.audit(r, "system", "admin", "revoke_api_key", "admin API key revoked")
	writeJSON(w, http.StatusOK, map[string]string{"message": "API key revoked"})
}

// GET /api/v1/settings
func (s *Server) handleListSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.db.ListSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list settings")
		return
	}

	// Filter out credentials and internal state; write-only secrets are listed
	// with an empty value and a flag saying whether one is stored.
	filtered := make([]map[string]interface{}, 0, len(settings))
	for _, setting := range settings {
		if hiddenSettings[setting.Key] {
			continue
		}
		entry := map[string]interface{}{
			"key":        setting.Key,
			"value":      setting.Value,
			"updated_at": setting.UpdatedAt,
		}
		if writeOnlySettings[setting.Key] {
			entry["value"] = ""
			entry["is_set"] = setting.Value != ""
		}
		filtered = append(filtered, entry)
	}

	writeJSON(w, http.StatusOK, filtered)
}

// PUT /api/v1/settings/{key}
func (s *Server) handleUpdateSetting(w http.ResponseWriter, r *http.Request) {
	key := pathParam(r, "key")
	if key == "" {
		writeError(w, http.StatusBadRequest, "setting key is required")
		return
	}

	// Prevent updating sensitive settings via this endpoint
	if key == "admin_password_hash" {
		writeError(w, http.StatusForbidden, "cannot update password via settings endpoint")
		return
	}
	if key == "admin_api_key" {
		writeError(w, http.StatusForbidden, "use the /api/v1/api-key endpoint to manage the API key")
		return
	}
	if key == sessionSecretSetting {
		writeError(w, http.StatusForbidden, "the session secret is managed internally and cannot be set")
		return
	}

	var req struct {
		Value string `json:"value"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	value, err := validateSetting(key, req.Value)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "field": key})
		return
	}
	req.Value = value

	before, _ := s.db.GetSetting(key)
	if err := s.db.SetSetting(key, req.Value); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update setting")
		return
	}

	// Saving an unchanged value is not a change worth a line in the activity log.
	if before != req.Value {
		s.audit(r, "setting", key, "update", settingChange(key, before, req.Value))
	}
	if key == "safe_auto_repair" {
		agents, err := s.db.ListAgents()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to publish recovery policy")
			return
		}
		for _, agent := range agents {
			s.publishRecoveryPolicy(agent.ID, agent.SafeAutoRepairEffective)
		}
	}

	resp := map[string]string{"key": key, "value": req.Value}
	if writeOnlySettings[key] {
		resp["value"] = ""
	}
	writeJSON(w, http.StatusOK, resp)
}

// settingChange is the details text of a setting's audit entry: "old → new"
// with "–" for an empty value. Secrets never appear: a write-only setting
// reads "set", "replaced" or "cleared", a webhook URL (whose path is often
// the credential) shows only its host.
func settingChange(key, before, after string) string {
	if writeOnlySettings[key] {
		switch {
		case before == "":
			return "set"
		case after == "":
			return "cleared"
		default:
			return "replaced"
		}
	}
	if key == "webhook_url" {
		before, after = urlHost(before), urlHost(after)
		if before == after {
			return "replaced"
		}
	}
	show := func(v string) string {
		if v == "" {
			return "–"
		}
		return v
	}
	return show(before) + " → " + show(after)
}

// urlHost returns the host of a URL value, or "" for an empty or unparsable one.
func urlHost(v string) string {
	if v == "" {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return u.Host
}

// hiddenSettings never leave the server through GET /settings: credentials and
// internal session state.
var hiddenSettings = map[string]bool{
	"admin_password_hash": true,
	"admin_api_key":       true,
	apiKeyHintSetting:     true,
	sessionSecretSetting:  true,
	revokedSessionsKey:    true,
}

// writeOnlySettings can be set through PUT /settings/{key} but are listed
// without their value.
var writeOnlySettings = map[string]bool{
	"webhook_secret": true,
}

// settingRule validates (and may normalize) one writable setting value.
type settingRule func(value string) (string, error)

// writableSettings is the allow-list for PUT /settings/{key}. Every key the
// orchestrator reads is here with its type and range; anything else is
// rejected so a typo ("acme_emial") cannot silently create a dead setting.
var writableSettings = map[string]settingRule{
	"reconciler_interval":     intRule(5, 86400, "seconds"),
	"agent_offline_timeout":   intRule(10, 86400, "seconds"),
	"session_expiry_hours":    intRule(1, 8760, "hours"),
	"failover_grace":          failoverRule("failover_grace"),
	"failover_failback_delay": failoverRule("failover_failback_delay"),
	"failover_settle":         failoverRule("failover_settle"),
	"failover_failback":       failoverRule("failover_failback"),
	"safe_auto_repair":        boolRule,
	"mcp_enabled":             boolRule,
	"setup_complete":          boolRule,
	"secure_cookies":          optionalBoolRule,
	"acme_email":              emailRule,
	"acme_directory":          optionalURLRule("https"),
	"webhook_url":             optionalURLRule("http", "https"),
	"webhook_secret":          maxLenRule(256),
	"webhook_format":          webhookFormatRule,
	"webhook_events":          webhookEventsRule,
}

// validateSetting checks a PUT /settings/{key} write and returns the value to
// store. The error text is shown to the operator next to the field.
func validateSetting(key, value string) (string, error) {
	rule, ok := writableSettings[key]
	if !ok {
		return "", fmt.Errorf("unknown setting %q", key)
	}
	return rule(value)
}

func intRule(min, max int, unit string) settingRule {
	return func(value string) (string, error) {
		v := strings.TrimSpace(value)
		n, err := strconv.Atoi(v)
		if err != nil || n < min || n > max {
			return "", fmt.Errorf("must be a whole number of %s between %d and %d", unit, min, max)
		}
		return strconv.Itoa(n), nil
	}
}

// failoverRule reuses the failover package's own setting checks.
func failoverRule(key string) settingRule {
	return func(value string) (string, error) {
		v := strings.TrimSpace(value)
		if err := validFailoverSetting(key, v); err != nil {
			return "", err
		}
		return v, nil
	}
}

func boolRule(value string) (string, error) {
	if value != "true" && value != "false" {
		return "", fmt.Errorf("must be true or false")
	}
	return value, nil
}

func optionalBoolRule(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	return boolRule(value)
}

// emailRule accepts an empty value (no ACME contact) or one bare address with
// a dotted domain. Let's Encrypt rejects account registration for anything
// else, so a typo here would make every later issuance fail.
func emailRule(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", nil
	}
	addr, err := mail.ParseAddress(v)
	if err != nil || addr.Address != v || addr.Name != "" {
		return "", fmt.Errorf("must be an e-mail address like you@example.com")
	}
	at := strings.LastIndexByte(v, '@')
	domain := v[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("must be an e-mail address like you@example.com")
	}
	return v, nil
}

func optionalURLRule(schemes ...string) settingRule {
	return func(value string) (string, error) {
		v := strings.TrimSpace(value)
		if v == "" {
			return "", nil
		}
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || !slices.Contains(schemes, u.Scheme) {
			return "", fmt.Errorf("must be a full %s:// URL", strings.Join(schemes, ":// or "))
		}
		return v, nil
	}
}

func maxLenRule(n int) settingRule {
	return func(value string) (string, error) {
		if len(value) > n {
			return "", fmt.Errorf("must be at most %d characters", n)
		}
		return value, nil
	}
}

func webhookFormatRule(value string) (string, error) {
	if !webhook.ValidFormat(value) {
		return "", fmt.Errorf("must be one of generic, ntfy, discord, slack")
	}
	return value, nil
}

// webhookEventsRule accepts a comma-separated list of audit actions, empty
// (the curated defaults) or notifier.NoEvents. It normalizes spacing and case
// and drops duplicates.
func webhookEventsRule(value string) (string, error) {
	var out []string
	for _, part := range strings.Split(value, ",") {
		a := strings.ToLower(strings.TrimSpace(part))
		if a == "" {
			continue
		}
		for _, c := range a {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
				return "", fmt.Errorf("%q is not an event name", a)
			}
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if slices.Contains(out, notifier.NoEvents) && len(out) > 1 {
		return "", fmt.Errorf("%q cannot be combined with other events", notifier.NoEvents)
	}
	return strings.Join(out, ","), nil
}
