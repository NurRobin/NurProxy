# Troubleshooting

A short list of the problems people actually hit, and where to look.

## Locked out: forgot the admin password

Run `sudo nurproxy auth reset-password --data-dir /var/lib/nurproxy` on the orchestrator host (Docker: `docker exec -it nurproxy nurproxy auth reset-password --data-dir /data`). It asks for the new password, signs out every session and logs the reset. "Too many failed login attempts" clears by itself after 15 minutes. See [Security → Forgot the password](security#forgot-the-password).

## Alerts arrive without names or links

Alerts name the object ("edge2 is offline") once NurProxy can look it up; a deleted object keeps its ID. The link uses **Settings → Notifications → Dashboard link in alerts**, which is empty until someone signs in to the dashboard or sets it. See [Notifications](notifications).

## The agent never shows up for approval

The agent dials out to the orchestrator; the orchestrator never reaches in. So the agent needs a URL it can reach from its own network, which is often not the URL in your browser's address bar. This is the most common snag. See [Agent can't connect](agent-reachability).

## Existing nginx/Apache: "missing permissions"

In Existing mode the agent validates and reloads the host proxy, which means it has to write the config directory, reload the service, and read the proxy's TLS keys. The dashboard shows a checklist with the exact, least-privilege commands for whatever is missing. The fix depends on how the agent runs (root under a systemd sandbox vs an unprivileged user), and the dashboard picks the right one. See [Existing-mode permissions](existing-proxy-permissions).

## Reload fails with "exit status 1"

The reload self-test runs the proxy's own config test (`nginx -t`). The dashboard now shows the proxy's real output, so look there first — it usually names the file it could not open. A `permission denied` on a TLS key or log is a capability/ownership issue, not a config error. A genuine config error (a missing `include` or certificate) shows up the same way when you run `sudo nginx -t` on the host.

## Logs won't tail

The agent tails a log only while the viewer is open, and dials out for every line. If a log shows nothing, confirm the path exists on the host and that the agent can read it.

## On-disk config changed and the dashboard flags drift

NurProxy owns only its own `nurproxy-*` artifacts. If one is edited on the host, the Config page flags it as drift and stops pushing that route until you decide. Both choices open a confirm dialog with the diff first:

- **Keep host change** saves the host's version as the new version in NurProxy. It is available once the agent has sent the changed content. Built-in Caddy only reports a checksum, so there you can only overwrite.
- **Overwrite host change** puts the last version back on the host.

With more than three drifts, **Bulk review** shows each diff and lets you tick which ones to keep or overwrite (`POST /api/v1/artifacts/bulk` with `action` and `ids`; rows without host content are skipped on keep). Hand-written vhosts are never touched without an explicit decision.

## Old DNS records are not deleted

When an agent or a domain is renamed or deleted, the DNS record of the old name is queued for deletion and the reconciler tries on every cycle. If the provider keeps refusing (a token without edit permission, a zone that was removed), **Settings → System** shows "N old DNS record(s) queued for deletion, M failing". Open the line: it lists each record with its type, name, number of attempts and the provider's error. Fix the cause at the provider (usually the token, see [Cloudflare token](cloudflare-token)); the next cycle deletes the record, nothing has to be retried by hand.

`GET /api/v1/dns/cleanups` (login required, read-only) returns the same list:

```json
{ "pending": 2, "failing": 1,
  "cleanups": [
    { "kind": "agent", "id": 12, "fqdn": "edge-old.example.com", "record_type": "AAAA",
      "zone": "example.com", "provider": "cloudflare-main", "owner": "edge2", "reason": "rename",
      "attempts": 4, "last_error": "403 Forbidden: token lacks DNS edit permission",
      "queued_at": "2026-11-29T22:10:00Z" } ] }
```

`kind` is `agent` (an A or AAAA record) or `domain` (a CNAME), `reason` says why the record was released, for example `rename`, `delete`, `stale`, `zone` (the zone was removed or the name is in another one now) or `retry` (NurProxy took the record back but could not update it yet). `owner` is the agent's name or the domain's host name today, empty when it no longer exists; `zone` and `provider` are empty when they were deleted. Records that keep failing come first. `/api/v1/health` only carries the two numbers (`agent_dns_cleanup`, `domain_dns_cleanup`), because it needs no login.

## A domain ignores its settings ("Manual")

A raw edit on the Config page, a kept host change on a generated route, or **Restore this version** makes the route manual: NurProxy pushes exactly that text and the domain's settings (port, HTTPS, headers) stop applying. A restore is manual on purpose, otherwise the next reconcile would render the route from the settings again and undo it. The Config page shows "Manual", the domain dialog shows the manual-config warning, and saving domain settings answers with a warning instead of a plain success (`PUT /api/v1/domains/{id}` returns `manual_override: true`). **Reset to settings** (Config page or domain dialog) hands the route back to the domain.

## The orchestrator or an agent uses a lot of CPU or memory

`/metrics` shows the orchestrator's memory, goroutines and CPU time
(`process_resident_memory_bytes`, `go_goroutines`, `process_cpu_seconds_total`).
For a profile of either process, start it with `NP_PPROF_ADDR=127.0.0.1:6060`
and read it through an SSH tunnel, see [Profiling](notifications#profiling-pprof).
Attach the profile when you report the problem.

## A config change stays on "Applying…"

A saved edit, restore, overwrite or reset stays "Applying…" until the agent confirms it. An offline agent applies it when it reconnects. A refused apply turns into "Apply failed" with the agent's error and a button to restore the version before it. The editor checks the syntax before saving (`PUT /api/v1/artifacts/{id}/content` answers 400 with line and column for broken JSON or unbalanced braces), so a typo never becomes the live version.

## The dashboard updates only every minute behind a reverse proxy

Open pages listen on `GET /api/v1/events` (Server-Sent Events) and reload as soon as something changes; while that stream is up they poll only once a minute. A reverse proxy in front of the orchestrator has to pass the stream through unbuffered and keep it open. The orchestrator sends `X-Accel-Buffering: no` (nginx honors it) and a keepalive comment every 20 seconds, so the proxy's read timeout must be longer than that (nginx `proxy_read_timeout`, default 60 s, is fine). If the stream cannot connect, pages fall back to their normal polling after 5 seconds, so nothing is wrong, just slower. Each session may hold 4 streams at once; a fifth tab gets 429 and polls instead.

See also: [Agents](agents), [Managing existing proxies](existing-proxies), [Security](security), [Backup & restore](backup).
