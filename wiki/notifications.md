# Notifications

NurProxy can send a message when something goes wrong: an agent goes offline,
a certificate cannot be renewed, a DNS record cannot be written. It is sent
by the orchestrator, so you get it even when nobody has the dashboard open.

## Set it up

**Settings → Notifications**:

1. Pick the **service**: a generic webhook (JSON), **ntfy**, **Discord** or
   **Slack**.
2. Paste the **URL**:
   - ntfy: the topic URL, e.g. `https://ntfy.sh/my-nurproxy-alerts` or your
     own server's topic.
   - Discord: channel settings → Integrations → Webhooks → *Copy Webhook URL*.
   - Slack: the incoming-webhook URL of a Slack app
     (`https://hooks.slack.com/services/…`).
   - Webhook: any URL that accepts a `POST`.
3. Choose the **events** (the defaults are listed below).
4. **Send test** posts a test message right away and shows the receiver's
   answer (for example `receiver returned 404`). It uses what is in the form,
   so you can test before saving.
5. **Save**.

Leaving the URL empty switches notifications off.

## Events

| Group | Event | Action name | Default |
|---|---|---|---|
| Agents | Agent offline or back online | `status_change` | yes |
| Agents | Agent upgrade failed | `upgrade_failed` | yes |
| Failover | Domain moved to a backup server | `failover` | yes |
| Failover | All servers of a domain down | `failover_all_down` | yes |
| Certificates | Certificate not issued | `issue_failed` | yes |
| Certificates | Renewal failed | `renew_failed` | yes |
| Certificates | Let's Encrypt rate limit hit | `cert_rate_limited` | yes |
| Certificates | Let's Encrypt unreachable | `cert_ca_unreachable` | yes |
| Certificates | Certificate renewed | `renewed` | yes |
| DNS | DNS record not created | `dns_create_failed` | yes |
| DNS | DNS record not updated | `dns_update_failed` | yes |
| DNS | Existing DNS record taken over | `dns_takeover` | yes |
| Config | Config not applied | `apply_failed` | yes |
| Config | Route not sent to agent | `route_push_failed` | yes |
| Config | Config changed on the host | `drifted` | yes |
| Config | Manual config drifted | `drift_detected` | yes |
| Changes | Agent approved | `adopt` | yes |
| Changes | Something deleted | `delete` | yes |

Every event is also in the activity log. A delivery is tried three times over
a few seconds; if the receiver stays down, that message is dropped (the
orchestrator log says so). Alerts are best-effort: for a hard guarantee,
monitor `/api/v1/health` or `/metrics` from outside as well.

## What gets sent

**Webhook (JSON)** posts the event as `application/json`:

```json
{
  "action": "status_change",
  "entity_type": "agent",
  "entity_id": "0b6f…",
  "actor": "system",
  "source": "system",
  "details": "marked offline: no heartbeat for > 1m30s",
  "time": "2026-11-29T20:41:07Z"
}
```

With a **signing secret** every request carries
`X-NurProxy-Signature: sha256=<hex>`, the HMAC-SHA256 of the body keyed with
the secret. Check it on the receiver to make sure the message came from your
NurProxy. The secret is write-only: the dashboard and the API only say whether
one is stored.

**ntfy** gets the text as the message body, the event as `Title`, and
`Priority: high` for failures. **Discord** and **Slack** get a short message
with the event, its description and the time.

## API and settings

The section stores four settings, which you can also set directly:

| Setting | Value |
|---|---|
| `webhook_url` | `http(s)://…` URL, empty = off |
| `webhook_format` | `generic` (default), `ntfy`, `discord`, `slack` |
| `webhook_events` | comma-separated action names; empty = the defaults above; `none` = nothing |
| `webhook_secret` | signing secret (write-only), empty = unsigned |

```bash
# Current configuration (never includes the secret)
curl -H "Authorization: Bearer $KEY" https://nurproxy.example.com/api/v1/notifications/webhook

# Send a test with the stored settings, or override url/format/secret in the body
curl -X POST -H "Authorization: Bearer $KEY" -d '{}' \
  https://nurproxy.example.com/api/v1/notifications/webhook/test
# → {"delivered": true}   or   {"delivered": false, "error": "receiver returned 404"}

# Change a setting
curl -X PUT -H "Authorization: Bearer $KEY" -d '{"value":"ntfy"}' \
  https://nurproxy.example.com/api/v1/settings/webhook_format
```

An invalid value (for example a URL without `https://`) is rejected with
`400` and `{"error": "…", "field": "webhook_url"}`.
