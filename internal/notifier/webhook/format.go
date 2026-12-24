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
		// The event as-is, plus the same headline the chat formats use, so a
		// script can forward it without rebuilding the wording.
		body, err := json.Marshal(struct {
			notifier.Event
			Title string `json:"title"`
		}{ev, Title(ev)})
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding event: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	case FormatNtfy:
		// ntfy takes the message as the plain-text body and the title,
		// priority, tags and tap target as headers on a POST to the topic URL.
		h := map[string]string{"Title": Title(ev)}
		if IsFailure(ev) {
			h["Priority"] = "high"
			h["Tags"] = "warning"
		}
		if ev.Link != "" {
			h["Click"] = ev.Link
		}
		return payload{body: []byte(Body(ev)), contentType: "text/plain; charset=utf-8", headers: h}, nil
	case FormatDiscord:
		msg := "**" + Title(ev) + "**\n" + withLink(Body(ev), ev.Link)
		if r := []rune(msg); len(r) > discordLimit {
			msg = string(r[:discordLimit-1]) + "…"
		}
		body, err := json.Marshal(map[string]string{"content": msg})
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding discord message: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	case FormatSlack:
		text := "*" + Title(ev) + "*\n" + Body(ev)
		if ev.Link != "" {
			text += "\n<" + ev.Link + "|Open in NurProxy>"
		}
		body, err := json.Marshal(map[string]string{"text": text})
		if err != nil {
			return payload{}, fmt.Errorf("webhook: encoding slack message: %w", err)
		}
		return payload{body: body, contentType: "application/json"}, nil
	}
	return payload{}, fmt.Errorf("webhook: unknown format %q", format)
}

func withLink(body, link string) string {
	if link == "" {
		return body
	}
	return body + "\n" + link
}

// subject names what an event is about: the resolved name, else the raw ID,
// else the entity type.
func subject(ev notifier.Event) string {
	switch {
	case ev.EntityName != "":
		return ev.EntityName
	case ev.EntityID != "":
		return ev.EntityID
	case ev.EntityType != "":
		return strings.ReplaceAll(ev.EntityType, "_", " ")
	}
	return "NurProxy"
}

// headlines words the events an operator subscribes to as a sentence about
// the subject; %s is the subject. Other actions fall back to "<subject>:
// <action>".
var headlines = map[string]string{
	"upgrade_failed":        "%s: upgrade failed",
	"failover":              "%s: switched to a backup server",
	"failover_all_down":     "%s: all servers down",
	"issue_failed":          "%s: certificate could not be issued",
	"renew_failed":          "%s: certificate renewal failed",
	"renewed":               "%s: certificate renewed",
	"cert_issued":           "%s: certificate issued",
	"cert_rate_limited":     "%s: Let's Encrypt rate limit hit",
	"dns_create_failed":     "%s: DNS record could not be created",
	"dns_update_failed":     "%s: DNS update failed",
	"dns_takeover":          "%s: DNS record taken over",
	"apply_failed":          "%s: config could not be applied",
	"route_push_failed":     "%s: config could not be pushed",
	"config_push_failed":    "%s: configuration too large to send",
	"config_push_recovered": "%s: configuration sent again",
	"drifted":               "%s: config was changed on the host",
	"drift_detected":        "%s: config was changed on the host",
	"adopt":                 "%s adopted",
	"delete":                "%s deleted",
	"cert_ca_unreachable":   "Let's Encrypt is not reachable",
	"backend_down":          "%s: backend not reachable",
	"backend_recovered":     "%s: backend reachable again",
	"edge_unreachable":      "%s: not reachable from outside",
	"tunnel_down":           "%s: tunnel down",
	"tunnel_recovered":      "%s: tunnel connected again",
}

// backendNoLongerChecked marks the details of a backend_recovered event that
// closes an outage whose target is no longer in use (see the orchestrator's
// backend watch).
const backendNoLongerChecked = " no longer checked from "

// proxyStopped is the details text of a caddy_state event that reports the
// built-in proxy as not running.
const proxyStopped = "caddy_running=false"

// Title is the headline of a notification, e.g. "edge2 is offline" or
// "app1.example.com: DNS update failed".
func Title(ev notifier.Event) string {
	name := subject(ev)
	switch ev.Action {
	case "test":
		return "NurProxy test notification"
	case "status_change":
		details := strings.ToLower(ev.Details)
		switch {
		case strings.Contains(details, "offline"):
			return name + " is offline"
		case strings.Contains(details, "online"):
			return name + " is back online"
		}
		return name + ": status changed"
	case "caddy_state":
		if ev.Details == proxyStopped {
			return "Proxy on " + name + " stopped"
		}
		return "Proxy on " + name + " is running again"
	case "backend_recovered":
		// The outage ended because the target went out of use, not because
		// it answered again.
		if strings.Contains(ev.Details, backendNoLongerChecked) {
			return name + ": backend no longer checked"
		}
	}
	if h, ok := headlines[ev.Action]; ok {
		if strings.Contains(h, "%s") {
			return fmt.Sprintf(h, name)
		}
		return h
	}
	return name + ": " + strings.ReplaceAll(ev.Action, "_", " ")
}

// Body is the message text: what happened in detail, and when. The subject
// is already named in the title.
func Body(ev notifier.Event) string {
	var b strings.Builder
	switch {
	case ev.Action == "caddy_state" && ev.Details == proxyStopped:
		// The details of this event are a flag, not a sentence.
		b.WriteString("The built-in proxy is not running. Domains on this agent are not served.")
	case ev.Action == "caddy_state":
		b.WriteString("The built-in proxy is running again.")
	case ev.Details != "":
		b.WriteString(ev.Details)
	default:
		b.WriteString(strings.ReplaceAll(ev.Action, "_", " "))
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
	case "caddy_state":
		return ev.Details == proxyStopped
	case "failover", "failover_all_down", "drifted", "drift_detected", "cert_ca_unreachable", "cert_rate_limited", "backend_down", "edge_unreachable", "tunnel_down":
		return true
	}
	return strings.HasSuffix(action, "_failed")
}
