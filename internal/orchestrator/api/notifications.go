package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
)

// webhookTestTimeout bounds the dashboard's "Send test" round trip.
const webhookTestTimeout = 10 * time.Second

// GET /api/v1/notifications/webhook — the webhook configuration as the
// Notifications settings section shows it. The secret is never returned, only
// whether one is stored. events is the effective action list (the curated
// defaults when nothing was chosen), custom says whether it was chosen.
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
		Details:    "Test notification from NurProxy. Alerts reach this channel.",
		Time:       time.Now().UTC(),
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
	s.audit(r, "system", "webhook", "webhook_test", "test notification delivered")
	writeJSON(w, http.StatusOK, map[string]any{"delivered": true})
}
