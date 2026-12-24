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
3. Check the **dashboard link**. Alerts link to the affected agent, domain or
   certificate under this address. It is filled in with the address of your
   first sign-in; change it if you reach the dashboard under another name.
   Empty means alerts carry no link.
4. Choose the **events** (the defaults are listed below).
5. **Send test** posts a test message right away and shows the receiver's
   answer (for example `receiver returned 404`). It uses what is in the form,
   so you can test before saving. Alerts start only after **Save**; the test
   result says so while the form has unsaved changes.
6. **Save**. Leaving the page with unsaved changes asks first.

Leaving the URL empty switches notifications off.

## Events

| Group | Event | Action name | Default |
|---|---|---|---|
| Agents | Agent offline or back online | `status_change` | yes |
| Agents | Agent upgrade failed | `upgrade_failed` | yes |
| Agents | Built-in proxy stopped or running again | `caddy_state` | yes |
| Servers | Backend not reachable | `backend_down` | yes |
| Servers | Backend reachable again | `backend_recovered` | yes |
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
| Config | Configuration too large to send | `config_push_failed` | yes |
| Config | Configuration sent again | `config_push_recovered` | yes |
| Config | Config changed on the host | `drifted` | yes |
| Config | Manual config drifted | `drift_detected` | yes |
| Changes | Agent approved | `adopt` | yes |
| Changes | Something deleted | `delete` | yes |

`caddy_state` is only written for agents that run the built-in proxy. An
agent that manages an existing nginx or Apache has the built-in one switched
off on purpose, so nothing is sent for it.

`backend_down` is written once a backend has refused connections from its
agent for 60 seconds without a break, `backend_recovered` once it has
answered again for 60 seconds. A container restart or a deploy sends nothing.
Each affected [server](servers#backend-outages-in-the-activity-log) gets
its own message.

`config_push_failed` is written once when an agent's configuration no longer
fits into one push (4 MiB with all routes, certificates and error pages). The
agent keeps what it runs but gets no changes and no renewed certificates until
the configuration is smaller; then `config_push_recovered` follows.

A list of events you chose yourself is never extended: after an upgrade the
events above are off there until you tick them. With the default
selection they are on.

Every event is also in the activity log. A delivery is tried three times over
a few seconds; if the receiver stays down, that message is dropped. Alerts
are best-effort: for a hard guarantee, monitor NurProxy from outside as well
(see [Monitoring from outside](#monitoring-from-outside)).

## When delivery fails

NurProxy remembers whether the last message got through. When it did not,
**Settings → Notifications** shows "Delivery failed" with the time, the
receiver's answer (for example `401 Unauthorized`, `timeout`,
`connection refused`) and how many events were lost, and the overview shows a
warning. The activity log gets one entry when delivery starts failing
(`webhook_delivery_failed`) and one when it works again (`webhook_delivered`),
not one per lost event. These two are never sent to the webhook.

The state is cleared by the next successful delivery, by a successful
**Send test**, and when you change the URL, the service or the signing
secret. The stored error never contains the webhook URL; where an error text
quotes it, only the host is kept.

## What gets sent

Every message is titled by what happened to which object, with names instead
of IDs: "edge2 is offline", "edge2 is back online", "Proxy on edge2 stopped",
"app-vm: backend not reachable", "app1.example.com: DNS update failed",
"app1.example.com: certificate renewal failed", "app4.example.com deleted",
"Let's Encrypt is not reachable".

**Webhook (JSON)** posts the event as `application/json`:

```json
{
  "action": "status_change",
  "entity_type": "agent",
  "entity_id": "0b6f…",
  "entity_name": "edge2",
  "actor": "system",
  "source": "system",
  "details": "marked offline: no heartbeat for > 1m30s",
  "link": "https://nurproxy.example.com/agents?agent=edge2",
  "time": "2026-11-29T20:41:07Z",
  "title": "edge2 is offline"
}
```

`entity_name` and `link` are left out when unknown (a deleted object, no
dashboard link set).

`details` is the activity log's text, unchanged. For a backend outage it
reads `<address>:<port> unreachable from <agent>: <error>` and
`<address>:<port> reachable again from <agent> (down for 4m30s)`; for the
built-in proxy `caddy_running=false` or `caddy_running=true`. The chat
formats turn the latter into a sentence.

With a **signing secret** every request carries
`X-NurProxy-Signature: sha256=<hex>`, the HMAC-SHA256 of the body keyed with
the secret. Check it on the receiver to make sure the message came from your
NurProxy. The secret is write-only: the dashboard and the API only say whether
one is stored.

**ntfy** gets the text as the message body, the title as `Title`, the
dashboard link as `Click` (tapping the notification opens it), and
`Priority: high` for failures. **Discord** and **Slack** get the title in bold,
the description, the time and the link.

## API and settings

The section stores five settings, which you can also set directly:

| Setting | Value |
|---|---|
| `webhook_url` | `http(s)://…` URL, empty = off |
| `webhook_format` | `generic` (default), `ntfy`, `discord`, `slack` |
| `webhook_events` | comma-separated action names; empty = the defaults above; `none` = nothing |
| `webhook_secret` | signing secret (write-only), empty = unsigned |
| `dashboard_url` | `http(s)://…` address alerts link to; empty = no links. Set on the first sign-in when empty |

`GET /api/v1/notifications/webhook` also returns `dashboard_url` and
`last_delivery`, the outcome of the most recent delivery:

```json
"last_delivery": { "ok": false, "at": "2026-11-30T13:20:05Z", "action": "status_change",
                   "error": "401 Unauthorized", "failing_since": "2026-11-30T09:02:11Z", "failed_count": 3 }
```

It is `null` until something was delivered to the current URL, service and
secret. After a success it is `{"ok": true, "at": …, "action": …}`; `action`
is `test` after a successful **Send test**. While it is failing,
`GET /api/v1/health` carries `checks.notifications = "last delivery failed"`
and `since.notifications` (no error text there: the endpoint needs no login).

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

## Monitoring from outside

A webhook cannot tell you that the orchestrator itself is down, or that the
webhook stopped working. Two endpoints are made for a monitor that runs
somewhere else:

- `GET /api/v1/health` needs no login. It answers `200` with
  `"status": "ok"` while the orchestrator and its database work and `503`
  otherwise. `checks` names what needs a look (`acme_ca`, `notifications`,
  `agent_dns_cleanup`, `domain_dns_cleanup`), `since` when it started.
- `GET /metrics` is a Prometheus scrape endpoint with the fleet's state
  (agents online, domains by status, certificate expiry). It needs an API
  key, because it names your hosts:

  ```yaml
  scrape_configs:
    - job_name: nurproxy
      metrics_path: /metrics
      authorization:
        credentials: "<an API key>"
      static_configs:
        - targets: ["nurproxy.example.com"]
  ```

  Create a key of its own for the monitor (**Settings → API & tools**, or
  `nurproxy apikey create --name prometheus`), so you can revoke it without
  touching your scripts.

  The same scrape also carries the orchestrator's own process: the standard
  Go runtime metrics (`go_goroutines`, `go_memstats_heap_alloc_bytes`,
  `go_gc_duration_seconds`, …) and process metrics (`process_resident_memory_bytes`,
  `process_cpu_seconds_total`, `process_open_fds`). Agents have no `/metrics`.

## Profiling (pprof)

For a closer look at CPU or memory, the orchestrator and the agent can serve
Go's `net/http/pprof` on a second port. It is off unless you set
`NP_PPROF_ADDR`, and it only accepts a loopback address (`127.0.0.1:<port>`,
`[::1]:<port>` or `localhost:<port>`). Anything else (`:6060`, `0.0.0.0:6060`,
a LAN address) stops the process at startup with an error naming
`NP_PPROF_ADDR`. The endpoint has no login, and loopback only keeps out other
machines: every local user and process on the host (and any container sharing
its network) can read it, including heap profiles that may contain API keys,
session secrets or certificate keys. Enable it only while you profile, and only
on a host where you trust every local account. The API port never serves `/debug/pprof`, and the agent's root
helper has no pprof endpoint.

```bash
# systemd: add to the unit's environment file, then restart the service
NP_PPROF_ADDR=127.0.0.1:6060

# from your machine, through SSH
ssh -L 6060:127.0.0.1:6060 <host>
go tool pprof http://127.0.0.1:6060/debug/pprof/heap
go tool pprof 'http://127.0.0.1:6060/debug/pprof/profile?seconds=60'
```

Orchestrator and agent on the same host need two different ports. Remove the
variable again when you are done.
