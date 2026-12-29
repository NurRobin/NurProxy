package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
)

// webhookTestTimeout bounds the dashboard's "Send test" round trip.
const webhookTestTimeout = 10 * time.Second

// dashboardURLSetting is the address people open the dashboard at. Alerts
// link back to it; without it they carry no link. The first browser login
// fills it in when it is empty, and Settings → Notifications can change it.
const dashboardURLSetting = "dashboard_url"

func init() {
	writableSettings[dashboardURLSetting] = optionalURLRule("http", "https")
}

// NotificationEnricher returns the dispatcher hook that names an event's
// subject (agent name, domain FQDN, server name) and links it into the
// dashboard, so an alert reads "edge2 is offline" instead of an agent UUID.
func NotificationEnricher(database *db.DB) func(*notifier.Event) {
	return func(ev *notifier.Event) {
		name, path := resolveEntity(database, ev.EntityType, ev.EntityID, ev.Action)
		if ev.EntityName == "" {
			ev.EntityName = name
		}
		if ev.Link == "" && path != "" {
			if base := dashboardBase(database); base != "" {
				ev.Link = base + path
			}
		}
	}
}

// dashboardBase is the stored dashboard URL without a trailing slash.
func dashboardBase(database *db.DB) string {
	v, err := database.GetSetting(dashboardURLSetting)
	if err != nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(v), "/")
}

// resolveEntity maps an audit subject to a display name and the dashboard
// path that shows it. Unknown or deleted subjects keep an empty name.
func resolveEntity(database *db.DB, entityType, entityID, action string) (name, path string) {
	switch entityType {
	case "agent":
		if a, err := database.GetAgent(entityID); err == nil && a != nil {
			name = a.Name
			if name == "" {
				name = a.FQDN
			}
			return name, "/agents?agent=" + url.QueryEscape(name)
		}
		return "", "/agents"
	case "domain":
		id, err := strconv.ParseInt(entityID, 10, 64)
		if err != nil {
			return "", "/domains"
		}
		if d, err := database.GetDomain(id); err == nil && d != nil {
			zone := ""
			if z, err := database.GetZone(d.ZoneID); err == nil && z != nil {
				zone = z.Name
			}
			name = d.FQDN(zone)
		}
		if action == "delete" {
			return name, "/activity"
		}
		return name, "/domains?edit=" + entityID
	case "server":
		if sv, err := database.GetServer(entityID); err == nil && sv != nil {
			name = sv.Name
		}
		return name, "/servers?edit=" + url.QueryEscape(entityID)
	case "certificate":
		return entityID, "/certificates"
	case "zone":
		if z, err := database.GetZone(entityID); err == nil && z != nil {
			name = z.Name
		}
		return name, "/settings#providers"
	case "provider":
		if p, err := database.GetProvider(entityID); err == nil && p != nil {
			name = p.Name
		}
		return name, "/settings#providers"
	case "tunnel_provider":
		if p, err := database.GetTunnelProvider(entityID); err == nil && p != nil {
			name = p.Name
		}
		return name, "/settings#tunnels"
	}
	if strings.HasPrefix(action, "cert_") {
		return "", "/certificates"
	}
	return "", "/"
}

// rememberDashboardURL stores the browser's origin as the dashboard URL when
// none is set yet, so alerts can link back without extra setup.
func (s *Server) rememberDashboardURL(r *http.Request) {
	if dashboardBase(s.db) != "" {
		return
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return
	}
	_ = s.db.SetSetting(dashboardURLSetting, u.Scheme+"://"+u.Host)
}

// GET /api/v1/notifications/webhook — the webhook configuration as the
// Notifications settings section shows it. The secret is never returned, only
// whether one is stored. events is the effective action list (the curated
// defaults when nothing was chosen), custom says whether it was chosen.
// last_delivery is the outcome of the most recent delivery.
func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request) {
	url, _ := s.db.GetSetting("webhook_url")
	secret, _ := s.db.GetSetting("webhook_secret")
	format, _ := s.db.GetSetting("webhook_format")
	raw, _ := s.db.GetSetting("webhook_events")
	if format == "" {
		format = webhook.FormatGeneric
	}
	events := notifier.DefaultEvents
	custom := strings.TrimSpace(raw) != ""
	switch {
	case raw == notifier.NoEvents:
		events = []string{}
	case custom:
		events = strings.Split(raw, ",")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":            url,
		"format":         format,
		"secret_set":     secret != "",
		"events":         events,
		"custom":         custom,
		"default_events": notifier.DefaultEvents,
		"dashboard_url":  dashboardBase(s.db),
		// null until something was delivered to the current URL, format and
		// secret.
		"last_delivery": lastWebhookDelivery(s.db),
	})
}

// POST /api/v1/notifications/webhook/test — sends one test event right away
// and reports the receiver's answer. Fields left out of the body fall back to
// the stored settings, so the operator can test before saving (a new URL)
// without retyping the stored secret.
func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL    *string `json:"url"`
		Secret *string `json:"secret"`
		Format *string `json:"format"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg := webhook.Config{}
	cfg.URL, _ = s.db.GetSetting("webhook_url")
	cfg.Secret, _ = s.db.GetSetting("webhook_secret")
	cfg.Format, _ = s.db.GetSetting("webhook_format")
	if req.URL != nil {
		cfg.URL = *req.URL
	}
	if req.Secret != nil && *req.Secret != "" {
		cfg.Secret = *req.Secret
	}
	if req.Format != nil {
		cfg.Format = *req.Format
	}
	if strings.TrimSpace(cfg.URL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enter a webhook URL first", "field": "webhook_url"})
		return
	}
	if _, err := validateSetting("webhook_url", cfg.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "field": "webhook_url"})
		return
	}
	if !webhook.ValidFormat(cfg.Format) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown format", "field": "webhook_format"})
		return
	}

	actor, _ := r.Context().Value(ctxActor).(string)
	source, _ := r.Context().Value(ctxSource).(string)
	ev := notifier.Event{
		Action:     "test",
		EntityType: "system",
		EntityID:   "webhook",
		Actor:      actor,
		Source:     source,
		Details:    "Alerts reach this channel. They name what is affected, e.g. \"edge2 is offline\", and link to it.",
		Time:       time.Now().UTC(),
	}
	if base := dashboardBase(s.db); base != "" {
		ev.Link = base + "/"
	}
	ctx, cancel := context.WithTimeout(r.Context(), webhookTestTimeout)
	defer cancel()
	if err := webhook.Send(ctx, cfg, ev); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"delivered": false,
			"error":     strings.TrimPrefix(err.Error(), "webhook: "),
		})
		return
	}
	recordWebhookTest(s.db, cfg)
	s.audit(r, "system", "webhook", "webhook_test", "test notification delivered")
	writeJSON(w, http.StatusOK, map[string]any{"delivered": true})
}
