# Maintenance mode

Maintenance mode takes a domain off the air on purpose: while it is on,
visitors get a maintenance page with status `503 Service Unavailable` instead
of reaching the backend. Search engines and monitors read 503 as a temporary
outage. Addresses you allow keep reaching the backend, so you can test your
work while everyone else waits.

Maintenance mode is per domain. It is served by the **built-in Caddy** and by
**nginx and Apache** in existing mode (see
[Which agents serve it](#which-agents-serve-it)).

## Switching it on

Open the domain, tab **General**, section **Maintenance mode**:

- **Put this domain in maintenance** switches it on or off. The change is
  pushed to the domain's agents right away.
- **End time** (optional): maintenance switches off by itself then. The
  `Retry-After` header names that time, so clients know when to come back.
  Without an end time maintenance stays on until you switch it off, and no
  `Retry-After` is sent.
- **Still let through**: IP addresses or CIDR ranges, one per line, whose
  requests still reach the backend, for example your own address. At most
  512 entries.
- **Use an own maintenance page**: your HTML instead of the standard page.

**Apply maintenance settings** saves only this section. **Save changes** at the
bottom of the dialog saves it together with the other tabs. Until then the
settings are a draft: the dialog marks the tab and asks before it closes.

The domain list shows a **Maintenance** chip while a domain is in maintenance.

From a shell the same is `nurproxy domain maintenance <id>`:

```bash
nurproxy domain maintenance 12 --on --for 2h --allow 203.0.113.7
nurproxy domain maintenance 12 --page-file maintenance.html
nurproxy domain maintenance 12 --off
nurproxy domain maintenance 12            # show the current state
```

`--until 2026-12-24T18:00:00Z` sets an absolute end time, `--no-end` removes
it, `--allow none` empties the list and `--standard-page` drops the own page.

## What visitors get

Every request to the domain, whatever its path or method, gets:

- status **503** and the maintenance page as the body;
- `Retry-After: <end time>` as an HTTP date, when an end time is set;
- `Cache-Control: no-store`, so nobody keeps the page once maintenance is
  over;
- the domain's own response headers (Headers tab), like on the error page.

A few things still come first:

- the **IP blocklist and allowlist** (Access tab): a blocked client still
  gets 403, not the maintenance page;
- **Force HTTPS**: a plain HTTP request is still redirected to HTTPS first.

Basic auth, rate limits and path routes come after maintenance: nobody
reaches them, except the addresses you let through. Those get the domain
exactly as without maintenance.

The allow list checks the same address as the IP filters: the visitor's
address from `CF-Connecting-IP` on a *Proxied* domain or a
[tunnel edge](cloudflare-tunnel), the connecting address otherwise.

## The page

Without an own page the domain shows NurProxy's standard maintenance page:
static HTML in light and dark, English and German, without scripts or
external resources.

An own page follows the rules of [error pages](error-pages): at most
**64 KiB**, valid UTF-8, self-contained (inline CSS, images as `data:` URLs),
sent as it is with no placeholders filled in. It counts toward the **1 MiB
per agent** of all pages an agent serves; domains with the same page share
it. The HTML never goes into a proxy config: the agent writes it as a file
named after its content, like an error page, and the proxy serves that file.

On nginx and Apache the maintenance page takes the place of the domain's
[error page](error-pages) while maintenance is on. An address you let through
therefore sees the maintenance page, not the error page, when the backend is
down.

## Which agents serve it

| Backend | Maintenance mode |
|---|---|
| **Built-in Caddy** | yes |
| **nginx** (existing mode) | yes, from this release |
| **Apache** (existing mode) | yes, from this release (uses `mod_rewrite`, like the error page) |
| Older agents | no |

An agent that cannot serve maintenance mode keeps forwarding visitors to the
backend. The maintenance section of the domain dialog names such agents,
and so does `nurproxy domain maintenance <id>`. A domain with a hand-written
(manual or raw) config does not get maintenance mode either; see
[Config](config#generated-and-manual).

## API

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/v1/domains/{id}/maintenance` | The state: `enabled`, `active`, `until`, `allow`, `page`, plus `default_html`, `max_bytes` and `unsupported_agents` |
| `PUT` | `/api/v1/domains/{id}/maintenance` | Changes it. Every field is optional: `{"enabled": true, "until": "2026-12-24T18:00:00Z", "allow": ["203.0.113.7"], "html": "<!doctype html>…"}`; `"until": null` removes the end time, `"html": null` goes back to the standard page |

The MCP tool `set_domain_maintenance` takes the same fields plus the domain
`id`. Every change is in the activity log as *Maintenance mode changed*, and
the switch-off at the end time as *Maintenance ended at its end time*.
