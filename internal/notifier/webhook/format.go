package webhook

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/NurRobin/NurProxy/internal/notifier"
)

// Payload formats. Generic posts the event JSON as-is (for scripts and
// automation tools); the others post a short human-readable message in the
// shape the named chat service expects at its incoming-webhook URL.
const (
	FormatGeneric = "generic"
	FormatNtfy    = "ntfy"
	FormatDiscord = "discord"
	FormatSlack   = "slack"
)

// ValidFormat reports whether f names a supported payload format. The empty
// string is valid and means FormatGeneric.
func ValidFormat(f string) bool {
	switch f {
	case "", FormatGeneric, FormatNtfy, FormatDiscord, FormatSlack:
		return true
	}
	return false
}

// payload is one encoded request body plus the headers it needs.
type payload struct {
	body        []byte
	contentType string
	headers     map[string]string
}

// discordLimit is Discord's maximum message length.
const discordLimit = 2000

func buildPayload(format string, ev notifier.Event) (payload, error) {
	switch format {
	case "", FormatGeneric:
		body, err := json.Marshal(ev)
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding event: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	case FormatNtfy:
		// ntfy takes the message as the plain-text body and the title,
		// priority and tags as headers on a POST to the topic URL.
		h := map[string]string{"Title": "NurProxy: " + Title(ev)}
		if IsFailure(ev) {
			h["Priority"] = "high"
			h["Tags"] = "warning"
		}
		return payload{body: []byte(Body(ev)), contentType: "text/plain; charset=utf-8", headers: h}, nil
	case FormatDiscord:
		msg := "**NurProxy: " + Title(ev) + "**\n" + Body(ev)
		if r := []rune(msg); len(r) > discordLimit {
			msg = string(r[:discordLimit-1]) + "…"
		}
		body, err := json.Marshal(map[string]string{"content": msg})
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding discord message: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	case FormatSlack:
		body, err := json.Marshal(map[string]string{"text": "*NurProxy: " + Title(ev) + "*\n" + Body(ev)})
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding slack message: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	}
	return payload{}, fmt.Errorf("webhook: unknown format %q", format)
}

// Title turns an event into a short headline, e.g. "agent status change".
func Title(ev notifier.Event) string {
	action := strings.ReplaceAll(ev.Action, "_", " ")
	if ev.EntityType == "" {
		return action
	}
	return strings.ReplaceAll(ev.EntityType, "_", " ") + " " + action
}

// Body is the message text: the event's description and what it is about.
func Body(ev notifier.Event) string {
	var b strings.Builder
	if ev.Details != "" {
		b.WriteString(ev.Details)
	} else {
		b.WriteString(ev.Action)
	}
	if ev.EntityID != "" {
		fmt.Fprintf(&b, "\n%s: %s", ev.EntityType, ev.EntityID)
	}
	if !ev.Time.IsZero() {
		fmt.Fprintf(&b, "\n%s", ev.Time.UTC().Format("2006-01-02 15:04:05 MST"))
	}
	return b.String()
}

// IsFailure reports whether an event is something going wrong, used to raise
// the priority on services that support it. An agent coming back online is a
// status_change too, but good news.
func IsFailure(ev notifier.Event) bool {
	action := ev.Action
	if action == "status_change" {
		return !strings.Contains(ev.Details, "online")
	}
	switch action {
	case "failover", "failover_all_down", "drifted", "drift_detected", "cert_ca_unreachable", "cert_rate_limited":
		return true
	}
	return strings.HasSuffix(action, "_failed")
}
