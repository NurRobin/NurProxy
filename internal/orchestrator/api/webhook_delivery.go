package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/notifier"
	"github.com/NurRobin/NurProxy/internal/notifier/webhook"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// webhookDeliveryStateSetting holds whether the last notification got
// through (JSON, see webhookDeliveryState). Internal state: hidden from GET
// /settings and not writable through PUT /settings/{key}.
const webhookDeliveryStateSetting = "webhook_delivery_state"

// maxDeliveryError caps the stored error text.
const maxDeliveryError = 200

// webhookDelivery is the outcome of the most recent notification delivery as
// GET /notifications/webhook shows it.
type webhookDelivery struct {
	OK bool `json:"ok"`
	// At is when the last delivery finished, Action the event it carried
	// ("test" for the dashboard's test button).
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	// Error is the receiver's status or a short cause, never the webhook URL.
	Error string `json:"error,omitempty"`
	// FailingSince is the first failure of the current run of failures and
	// FailedCount how many events were lost in it.
	FailingSince *time.Time `json:"failing_since,omitempty"`
	FailedCount  int        `json:"failed_count,omitempty"`
}

// webhookDeliveryState is what is stored: the outcome and which webhook
// configuration it was observed for. An outcome of another URL, format or
// secret says nothing about the current one.
type webhookDeliveryState struct {
	webhookDelivery
	Config string `json:"config"`
}

// webhookDeliveryMu serializes read-modify-write of the stored state between
// the dispatcher's delivery goroutine and the test endpoint.
var webhookDeliveryMu sync.Mutex

// webhookConfigMark identifies the stored webhook configuration without
// repeating it.
func webhookConfigMark(database *db.DB) (mark, webhookURL string) {
	webhookURL, _ = database.GetSetting("webhook_url")
	secret, _ := database.GetSetting("webhook_secret")
	format, _ := database.GetSetting("webhook_format")
	if format == "" {
		format = webhook.FormatGeneric
	}
	sum := sha256.Sum256([]byte(webhookURL + "\x00" + format + "\x00" + secret))
	return hex.EncodeToString(sum[:8]), webhookURL
}

// lastWebhookDelivery returns the stored outcome for the current webhook
// configuration, or nil when nothing was delivered to it yet (or no webhook
// is set).
func lastWebhookDelivery(database *db.DB) *webhookDelivery {
	mark, webhookURL := webhookConfigMark(database)
	if strings.TrimSpace(webhookURL) == "" {
		return nil
	}
	raw, err := database.GetSetting(webhookDeliveryStateSetting)
	if err != nil || raw == "" {
		return nil
	}
	var st webhookDeliveryState
	if err := json.Unmarshal([]byte(raw), &st); err != nil || st.Config != mark {
		return nil
	}
	return &st.webhookDelivery
}

func storeWebhookDelivery(database *db.DB, mark string, d webhookDelivery) {
	raw, err := json.Marshal(webhookDeliveryState{webhookDelivery: d, Config: mark})
	if err == nil {
		err = database.SetSetting(webhookDeliveryStateSetting, string(raw))
	}
	if err != nil {
		log.Printf("notifications: storing the delivery state: %v", err)
	}
}

// WebhookDeliveryRecorder returns the dispatcher callback that remembers
// whether notifications get through. Every outcome updates the stored state;
// the audit log gets one entry when delivery starts failing and one when it
// works again, not one per event.
//
// It is called before a delivery and notes the webhook configuration at that
// moment. An outcome that arrives after the operator changed the URL, format
// or secret belongs to the old configuration and is dropped.
func WebhookDeliveryRecorder(database *db.DB) func(notifier.Event) func(error) {
	return func(ev notifier.Event) func(error) {
		mark, webhookURL := webhookConfigMark(database)
		return func(deliveryErr error) {
			recordWebhookDelivery(database, mark, webhookURL, ev, deliveryErr)
		}
	}
}

// recordWebhookDelivery stores the outcome of a delivery that started with
// the webhook configuration mark (URL webhookURL).
func recordWebhookDelivery(database *db.DB, mark, webhookURL string, ev notifier.Event, deliveryErr error) {
	webhookDeliveryMu.Lock()
	defer webhookDeliveryMu.Unlock()
	// Without a URL the sink delivers nothing and reports no error.
	if strings.TrimSpace(webhookURL) == "" {
		return
	}
	if current, _ := webhookConfigMark(database); current != mark {
		return
	}
	prev := lastWebhookDelivery(database)
	now := time.Now().UTC().Truncate(time.Second)
	next := webhookDelivery{OK: deliveryErr == nil, At: now, Action: ev.Action}
	var action, details string
	if deliveryErr != nil {
		next.Error = deliveryErrorText(deliveryErr, webhookURL)
		next.FailingSince, next.FailedCount = &now, 1
		if prev != nil && !prev.OK {
			next.FailedCount = prev.FailedCount + 1
			if prev.FailingSince != nil {
				next.FailingSince = prev.FailingSince
			}
		} else {
			action, details = notifier.ActionDeliveryFailed, fmt.Sprintf("%s (event: %s)", next.Error, ev.Action)
		}
	} else if prev != nil && !prev.OK {
		action, details = notifier.ActionDelivered, fmt.Sprintf("delivery works again (event: %s)", ev.Action)
	}
	storeWebhookDelivery(database, mark, next)
	if action == "" {
		return
	}
	if err := database.InsertAuditLog(&models.AuditLogEntry{
		EntityType: "system", EntityID: "webhook", Action: action,
		Actor: "system", Source: models.AuditSourceSystem, Details: details,
	}); err != nil {
		log.Printf("notifications: auditing %s: %v", action, err)
	}
}

// recordWebhookTest notes a successful test from the dashboard as a working
// delivery, when it tested the stored configuration. A failed test changes
// nothing: its answer is shown next to the button, and it may have tested a
// URL that was never saved.
func recordWebhookTest(database *db.DB, tested webhook.Config) {
	webhookDeliveryMu.Lock()
	defer webhookDeliveryMu.Unlock()
	mark, webhookURL := webhookConfigMark(database)
	secret, _ := database.GetSetting("webhook_secret")
	format, _ := database.GetSetting("webhook_format")
	sameFormat := tested.Format == format || (tested.Format == "" || tested.Format == webhook.FormatGeneric) && (format == "" || format == webhook.FormatGeneric)
	if tested.URL != webhookURL || tested.Secret != secret || !sameFormat {
		return
	}
	storeWebhookDelivery(database, mark, webhookDelivery{OK: true, At: time.Now().UTC().Truncate(time.Second), Action: "test"})
}

// clearWebhookDelivery forgets the stored outcome: the webhook it was
// observed for was changed.
func clearWebhookDelivery(database *db.DB) {
	webhookDeliveryMu.Lock()
	defer webhookDeliveryMu.Unlock()
	if err := database.SetSetting(webhookDeliveryStateSetting, ""); err != nil {
		log.Printf("notifications: clearing the delivery state: %v", err)
	}
}

// deliveryErrorText words a delivery error for storage and display: the
// receiver's HTTP status or a short cause. With ntfy, Discord and Slack the
// webhook URL is the credential, so it never appears; where an error text
// quotes it, only its host is left.
func deliveryErrorText(err error, webhookURL string) string {
	var status *webhook.StatusError
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &status):
		if text := http.StatusText(status.Code); text != "" {
			return fmt.Sprintf("%d %s", status.Code, text)
		}
		return fmt.Sprintf("HTTP %d", status.Code)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "host not found"
	}
	msg := strings.TrimPrefix(err.Error(), "webhook: ")
	msg = strings.TrimPrefix(msg, "delivering: ")
	msg = redactWebhookURL(msg, webhookURL)
	msg = strings.Join(strings.Fields(msg), " ")
	if r := []rune(msg); len(r) > maxDeliveryError {
		msg = string(r[:maxDeliveryError-1]) + "…"
	}
	return msg
}

// redactWebhookURL replaces the webhook URL in msg by its host, and removes
// its path and query wherever they are quoted on their own.
func redactWebhookURL(msg, webhookURL string) string {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" {
		return msg
	}
	host := urlHost(webhookURL)
	if host == "" {
		host = "the webhook"
	}
	msg = strings.ReplaceAll(msg, webhookURL, host)
	u, err := url.Parse(webhookURL)
	if err != nil {
		return msg
	}
	for _, part := range []string{u.RequestURI(), u.EscapedPath(), u.Path, u.RawQuery, strings.Trim(u.Path, "/")} {
		// A bare "/" or a two-letter path would blank out unrelated text.
		if len(part) >= 4 {
			msg = strings.ReplaceAll(msg, part, "…")
		}
	}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && len(pw) >= 4 {
			msg = strings.ReplaceAll(msg, pw, "…")
		}
	}
	return msg
}
