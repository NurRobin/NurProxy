package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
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
	// endpoint is unauthenticated; GET /dns/cleanups lists the records and
	// their provider errors to a signed-in operator.
	if pending, failing, err := s.db.AgentAnchorCleanupCounts(ctx); err == nil && pending > 0 {
		if failing > 0 {
			checks["agent_dns_cleanup"] = fmt.Sprintf("%d old agent DNS record(s) queued for deletion, %d failing", pending, failing)
		} else {
			checks["agent_dns_cleanup"] = fmt.Sprintf("ok (%d old agent DNS record(s) queued for deletion)", pending)
		}
	}
	// Old domain records released by renames / zone moves (#151), same rules.
	if pending, failing, err := s.db.DomainDNSCleanupCounts(ctx); err == nil && pending > 0 {
		if failing > 0 {
			checks["domain_dns_cleanup"] = fmt.Sprintf("%d old domain DNS record(s) queued for deletion, %d failing", pending, failing)
		} else {
			checks["domain_dns_cleanup"] = fmt.Sprintf("ok (%d old domain DNS record(s) queued for deletion)", pending)
		}
	}
	// Notifications that do not get through. Only the fact: the endpoint is
	// unauthenticated, the error text is in GET /notifications/webhook.
	if d := lastWebhookDelivery(s.db); d != nil && !d.OK {
		checks["notifications"] = "last delivery failed"
		if d.FailingSince != nil {
			since["notifications"] = d.FailingSince.UTC().Format(time.RFC3339)
		}
	}
	resp := map[string]any{
		"status":  "ok",
		"version": s.version,
		"checks":  checks,
		// since: when a failing check was first seen failing (RFC 3339), so the
		// dashboard can say "since 14:20" instead of only "failing".
		"since":        since,
		"dry_run":      s.dnsDryRun || s.acmeDryRun || s.tunnelDryRun || (s.discovery != nil && s.discovery.DryRun()),
		"dns_dry_run":  s.dnsDryRun,
		"acme_dry_run": s.acmeDryRun,
		// tunnel_dry_run: tunnel provider calls are simulated.
		"tunnel_dry_run": s.tunnelDryRun,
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

// apiKeyHintSetting is the pre-named-keys home of the key preview. Keys live
// in the api_keys table now; the name stays masked from the settings API.
const apiKeyHintSetting = "admin_api_key_hint"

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
		writeError(w, http.StatusForbidden, "use the /api/v1/api-keys endpoints to manage API keys")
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
		// What was observed about deliveries belongs to the old destination.
		if key == "webhook_url" || key == "webhook_format" || key == "webhook_secret" {
			clearWebhookDelivery(s.db)
		}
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
	// Whether the last notification got through; shown as last_delivery by
	// GET /notifications/webhook.
	webhookDeliveryStateSetting: true,
	// Up to 64 KiB of HTML; read and written through /settings/error-page.
	errorpage.SettingKey: true,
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
	"reconciler_interval": intRule(5, 86400, "seconds"),
	// route_resync_interval is the full push every agent gets even when its
	// desired state did not change; at or below reconciler_interval (or 0)
	// every cycle pushes, as before revisions. API/CLI only.
	"route_resync_interval":   intRule(0, 86400, "seconds"),
	"agent_offline_timeout":   intRule(10, 86400, "seconds"),
	"session_expiry_hours":    intRule(1, 8760, "hours"),
	db.AuditRetentionSetting:  auditRetentionRule,
	"failover_grace":          failoverRule("failover_grace"),
	"failover_failback_delay": failoverRule("failover_failback_delay"),
	"failover_settle":         failoverRule("failover_settle"),
	"failover_failback":       failoverRule("failover_failback"),
	"safe_auto_repair":        boolRule,
	// The reconciler's direct call of an agent API without a stream; off by
	// default, loopback and private addresses only. API/CLI only.
	"agent_inbound_fallback": boolRule, // reconciler.InboundFallbackSetting
	"mcp_enabled":            boolRule,
	"setup_complete":         boolRule,
	"secure_cookies":         optionalBoolRule,
	"acme_email":             emailRule,
	"acme_directory":         optionalURLRule("https"),
	"webhook_url":            optionalURLRule("http", "https"),
	// The orchestrator address agents and the recovery helper connect to,
	// prefilled into the install and bootstrap commands instead of the
	// address the dashboard happens to be opened at.
	agentURLSetting:  agentURLRule,
	"webhook_secret": maxLenRule(256),
	"webhook_format": webhookFormatRule,
	"webhook_events": webhookEventsRule,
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

// auditRetentionRule takes 0 (keep every entry) or 7 to 3650 days.
func auditRetentionRule(value string) (string, error) {
	v := strings.TrimSpace(value)
	if n, err := strconv.Atoi(v); err == nil && (n == 0 || (n >= 7 && n <= 3650)) {
		return strconv.Itoa(n), nil
	}
	return "", fmt.Errorf("must be 0 (keep everything) or a whole number of days between 7 and 3650")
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

// agentURLSetting holds the orchestrator base URL that install and bootstrap
// commands hand to agents (agent --orchestrator). Empty: the dashboard uses its
// own origin.
const agentURLSetting = "agent_url"

// agentURLHost is a host name, IPv4 or bracketed IPv6 address with an
// optional port: nothing a shell would read as syntax.
var agentURLHost = regexp.MustCompile(`^[A-Za-z0-9._-]+(:[0-9]+)?$|^\[[0-9A-Fa-f:.]+\](:[0-9]+)?$`)

// agentURLRule accepts an empty value or a bare http(s) origin with an optional
// port. A path, query, fragment or credentials would end up in every command an
// agent is installed with and break how the agent builds its API URLs, so they
// are refused; a lone trailing slash is dropped.
func agentURLRule(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", nil
	}
	const msg = "must be an http:// or https:// address without a path, like https://proxy.example.com:8080"
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return "", errors.New(msg)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(v, "#") {
		return "", errors.New(msg)
	}
	// The value goes unquoted into shell commands people paste as root.
	if !agentURLHost.MatchString(u.Host) {
		return "", errors.New(msg)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", errors.New("port must be between 1 and 65535")
		}
	}
	return u.Scheme + "://" + u.Host, nil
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
