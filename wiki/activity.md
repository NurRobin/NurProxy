# Activity

Everything NurProxy changes, and everything that goes wrong, lands in the
activity log: who created or deleted a domain, which certificate failed to
renew, when an agent went offline, what changed on a host behind NurProxy's
back.

## In the dashboard

**Activity** in the navigation lists it newest first.

- One line per thing that happened. Creating a domain writes several entries
  (the domain, its DNS record, its certificate, its config); they show as one
  line that names the steps, "app4.example.com created · certificate, config,
  DNS". The arrow at the end unfolds the single entries with their details.
  Two different problems of one object (a DNS failure, then drift) stay two
  lines; the same event repeated reads "· 3×". A certificate failure and the
  rate limit that caused it are one line, headed by the rate limit.
- Certificate actions a person takes are their own lines and never fold into
  the creation: a manual renewal, an upload ("own certificate uploaded"),
  keeping an upload, and a download. Downloading the private key is marked
  amber ("private key downloaded") so it stands out; it is not counted as a
  problem.
- Every line names the kind of object along with its name, and a server its
  agent: "Server app on edge2 created", "Discovery source pve-dry created",
  "Agent edge1 approved". Domains are named by their host. Objects are
  created and deleted ("angelegt"/"gelöscht" in German), whatever their kind.
- Changes say what changed: "Sync interval: 60 s → 120 s → 60 s" for two
  changes in a row, "DNS provider cf2 changed · name cf → cf2, token
  replaced". Secrets never appear: the notification secret reads "set",
  "replaced" or "cleared", a notification URL shows only its host. Saving a
  setting without changing it writes no entry.
- Opening an agent log and running a discovery are views, not changes. They
  are left out unless you pick **Views (logs, discovery runs)** in the object
  filter.
- A red icon marks a failure, an amber one something to look at (drift, an
  agent going offline, a failover). **Problems only** hides the rest, also
  inside a line: a grouped line then shows only its problem entries.
- The name links to the object, as long as it still exists.
- Filter by object type, time range or text. The text search also finds a
  domain, agent or server by its name.
- The Overview shows five lines in time order. An open problem (an agent
  still offline) is always among them until its own counter-event arrives (the
  agent is back), not just any later event of that object.
- An agent's **History** link opens this page filtered to that agent.

The filters are part of the address, so a link such as
`/activity?result=error&range=24h` opens the same view for someone else.

## How long entries are kept

Entries older than 90 days are deleted once a day (first run 5 minutes after
the orchestrator starts). **Settings → Activity log** offers 30, 90, 180 or 365
days or unlimited; any value from 7 to 3650 days, or 0 for unlimited, can be
set with `nurproxy settings set audit_retention_days <days>`.

A few old entries stay longer because NurProxy still reads them: the newest
"backend not reachable / reachable again" of each backend, and the newest entry
that carries the name of a domain, agent, server, zone, DNS provider,
discovery source or certificate, so a deleted object keeps its name in the
history.

Routine work is not logged: when the root helper re-applies a configuration and
finds the host already matching it, nothing is written. Changes it made,
rollbacks and failures are. A config that keeps failing with the same error is
logged once, and again when the error changes.

The space of deleted entries is reused by the database and given back to the
file system a little at a time. After a large cleanup (the first start of this
version deletes the routine entries of earlier versions) the orchestrator
rebuilds the file once at start when more than half of it is free and it is
larger than 16 MB. `nurproxy db vacuum` does the same by hand, see
[Backup & restore](backup.md#database-size).

## API

`GET /api/v1/audit-log` returns the log newest first. All parameters are
optional and combine:

| Parameter | Meaning |
|---|---|
| `limit`, `offset` | Paging (`limit` 1–1000, default 50). |
| `source` | Channel: `ui`, `api`, `mcp`, `agent`, `system`, `dryrun`. |
| `entity_type` | Comma list, e.g. `domain,certificate`. |
| `entity_id` | One object. With `entity_type=domain` it also returns the domain's config and certificate entries. |
| `result` | `error`: failures and warnings. `ok`: the rest. |
| `severity` | Comma list of `info`, `warn`, `error`. |
| `q` | Text in the action, details or id, or the name of a live domain, agent or server. |
| `since`, `until` | RFC 3339 times. |
| `access` | `exclude`: leave out read-only events (`log_tail_start`, `log_tail_stop`, `discovery_run`). `only`: just those. |

Each entry carries `severity` (`info`, `warn`, `error`, derived from the
action) and `entity_name`, the readable name (domain FQDN, agent or server
name). `entity_gone: true` means the object has been deleted; the name then
comes from its own earlier entries.

```sh
curl -H "Authorization: Bearer $NURPROXY_API_KEY" \
  "https://nurproxy.example.com/api/v1/audit-log?result=error&since=2026-11-28T00:00:00Z"
```

The response also has `total`, the number of matching entries, for paging.

Details of a few actions have a fixed shape, so scripts can read them:

| Entry | `details` |
|---|---|
| `setting` / `update` | `old → new`, `–` for empty; `set`, `replaced` or `cleared` for the notification secret; only the host for the notification URL. |
| `provider` / `update` | Comma list of `name <old> → <new>` and `token replaced`. |
| `zone` / `create`, `delete` | The zone name (`… (with its provider)` when the provider took it along). |
| `server` / `create`, `update`, `delete` | `<name> (on <agent>)`; a server imported by discovery: `<name> (imported from <source>, <path>)`. |
| `certificate` / `cert_downloaded` | `private key downloaded via domain <fqdn>` or `full chain downloaded via domain <fqdn>`. |
| `certificate` / `cert_exported` | `zip export, private key included, via domain <fqdn>` or `zip export, no private key, via domain <fqdn>`. Never the key itself. |
| `certificate` / `cert_rate_limited` | The CA's message and `(next attempt <RFC 3339>)`. Since this version a rate-limited attempt writes only this entry, no `renew_failed`/`issue_failed` next to it, so a notification goes out once. |
