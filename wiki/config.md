# Config, history and drift

Every route NurProxy puts on an agent is stored centrally as a **config**: the
Caddy route JSON for the built-in proxy, or the vhost file for nginx and Apache
in existing mode. Each change is a new **version**; nothing is overwritten. The
**Config** page lists them, shows the history and compares versions.

## Generated and manual

| Source | Where the content comes from | What a domain change does |
|---|---|---|
| **Generated** | Rendered from the domain's settings (server, port, HTTPS, headers …). | Renders a new version. |
| **Manual** | Your own text: a raw edit, a restored older version, or a host change you kept. Shown as *Manual* on a domain. | Nothing. The settings stop applying until you reset. |

A manual config stays exactly as you left it, so a later reconcile cannot undo
a hand edit. **Reset to settings** (Config page, or the domain dialog's
Advanced tab) renders it from the domain's settings again and makes it
generated. The dialog shows the difference before you confirm.

A manual config also gets no [error page](error-pages): the global page and
the domain's own page only go into generated configs. On the built-in Caddy it
keeps the domain's certificate, see
[Domains](domains#advanced-manual-caddy-config).

## Changed on the host (drift)

The agent reports a checksum of every config it applied. When someone edits
the file on the host (or Caddy's route via its admin API), the checksums
differ and the config shows **Changed on the host**. NurProxy then pushes
nothing to that route until you decide:

- **Keep the host change**: the host's content becomes the next version and
  the config turns manual.
- **Overwrite**: the live version is pushed again and replaces the host's edit.

Keeping needs the changed content. The built-in Caddy reports only a checksum;
until the agent sends the content, only Overwrite is possible. A config
without a domain is never pushed, so it cannot be overwritten; wait for the
content and keep it.

With **Overwrite host changes automatically** on an agent, its host edits are
replaced right away instead of waiting for you.

## When configs are sent to an agent

A change (a domain edit, a renewed certificate, a reset) is sent to the
serving agent right away. Apart from that, an agent is only sent its configs
again when something says it needs them:

- its heartbeat (every 30 seconds) names a different version of its configs
  than the orchestrator expects, for example after the agent restarted or a
  push got lost;
- it found a certificate or config file of its own missing on the host;
- a config drifted (see above) or an operator action asked for it;
- a domain on it is not active yet, or a config waits for or failed its apply.
  A failure that repeats unchanged (same configs, same error) is retried after
  1, 2, 4, 8 and then every 15 minutes. That wait only holds back the failure
  itself: a changed config, a retry from the dashboard, another domain on the
  agent changing its status, or the agent finding a file missing after the
  failure sends at once. An apply step outside a single domain that fails
  (the agent's own TLS or prune step) counts as such a failure too;
- nothing was sent for `route_resync_interval` seconds (default 1800). This
  full sync catches what no heartbeat shows, such as a root-owned certificate
  removed on a host where the privileged helper writes them.

Agents older than this behaviour, and agents during the first heartbeat after
an orchestrator restart, get their configs on every reconcile cycle as
before.

`route_resync_interval` is set through the API or the CLI only:

```bash
nurproxy settings set route_resync_interval 300   # full sync every 5 minutes
nurproxy settings set route_resync_interval 0     # every cycle, the old behaviour
```

A value of 0, or one at or below `reconciler_interval`, sends every agent its
configs on every cycle again, without a restart. Note that a domain that stays in `error`, or a config that stays
`applying` (for example because the agent never answers for it), keeps its
agent on a push every cycle, as before, until it is fixed or deleted; only a
failure the agent reports again and again backs off. "Last synced" on a domain
stays current either way: it shows when the agent last confirmed its configs,
by its apply or its heartbeat.

## Restore an older version

**Restore this version** in the history pushes that version's content again.
It is saved as a new version (the history keeps everything) and the config
turns manual, so the settings do not overwrite it on the next change. Reset to
settings when you want them back.

On nginx and Apache the [error page](error-pages) and maintenance parts of an
older version are left out, because a manual config cannot carry them. The
history keeps the version as it was. If the host's root helper refuses the
restored text (a generated nginx config with basic auth or a rate limit, for
example), only this domain goes to **Error** with the reason. The host keeps
serving its previous config, and the agent's other domains are applied as
usual.

A version whose content is the same as the config in effect cannot be
restored: there is nothing to change, and the config stays as it is.

The history belongs to the domain. Deleting a domain deletes its config and
every version with it; the delete dialog says how many.

## Recovery from the host

When the dashboard is unreachable, the same actions work from a shell on the
orchestrator host (or anywhere that reaches its API, see [CLI](cli)):

```bash
export NP_API_URL=http://localhost:8080 NP_API_PASSWORD=...   # or NP_API_KEY

nurproxy config list [--agent edge1] [--drifted]
nurproxy config history app.example.com        # domain name, domain ID or config ID
nurproxy config show app.example.com [--version 3 | --host]
nurproxy config rollback app.example.com 3     # restore version 3
nurproxy config accept app.example.com         # keep the host change
nurproxy config overwrite app.example.com      # replace the host change
nurproxy config reset app.example.com          # generate from the settings again
```

A domain served by several agents (failover) has one config per agent; name it
by config ID (`dom-3`, see `config list`).

Settings the dashboard can change are available as well:

```bash
nurproxy settings list
nurproxy settings get reconciler_interval
nurproxy settings set reconciler_interval 120
printf '%s' "$SECRET" | nurproxy settings set webhook_secret -   # value from stdin
```

If the orchestrator itself will not start, see [Backup and restore](backup)
and `nurproxy auth reset-password` for a lost password.

## API

| Method | Path | Does |
|---|---|---|
| GET | `/api/v1/artifacts` | Every config. Filters: `agent_id`, `domain_id`, `source`, `apply_state`, `drifted=true`. |
| GET | `/api/v1/artifacts/{id}` | One config with its live content and, while drifted, `drift_content`. |
| GET | `/api/v1/artifacts/{id}/versions` | The history, newest first. |
| POST | `/api/v1/artifacts/{id}/rollback` | `{"version": n}` restores a version as a new manual one, on nginx and Apache without its error page and maintenance parts. A version equal to the config in effect is refused with `409` and `reason: "already_current"`; nothing changes then. A config without a domain is refused with `409` and `reason: "no_domain"`; nothing changes then. |
| POST | `/api/v1/artifacts/{id}/accept` | Keeps the host change (`409` while only a checksum arrived). |
| POST | `/api/v1/artifacts/{id}/reject` | Overwrites the host change with the live version. A config without a domain is refused with `409` and `reason: "no_domain"`; nothing changes then. |
| POST | `/api/v1/artifacts/bulk` | `{"action": "accept"\|"reject", "agent_id"?, "ids"?}` for several drifted configs. `reject` skips configs without a domain and counts them in `skipped` and `skipped_no_domain`. |
| PUT | `/api/v1/artifacts/{id}/content` | Raw edit; the config turns manual. A config without a domain is refused with `409` and `reason: "no_domain"`; nothing changes then. |
| POST | `/api/v1/artifacts/{id}/reset-to-model` | Generate from the domain's settings again; `?dry=1` previews the content. |
| GET | `/api/v1/settings` | Stored settings (secrets only as `is_set`). |
| PUT | `/api/v1/settings/{key}` | `{"value": "..."}`; only keys on the allow-list, each validated. |
