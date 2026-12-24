# Error pages

When a domain's backend is down or too slow, the proxy on the agent answers
the visitor itself, usually with a bare `502 Bad Gateway`. NurProxy can serve
a proper page instead: its own calm page, or your own HTML.

## When the page is shown

The page replaces only the errors the proxy produces itself while forwarding
a request:

- **502** — the backend could not be reached (connection refused, host down).
- **503** — no backend is available.
- **504** — the backend did not answer in time (see the upstream timeouts in
  [Domains](domains#access)).

An error the backend sends itself, including its own 502, 503 or 504, is a
normal answer and passes through unchanged. The page is sent with
`Cache-Control: no-store`, so a browser asks again once the backend is back.

Answers that are not about the backend keep their own status and never show the
page: a missing password (`401`), a request over the body limit (`413`) or a
blocked address (`403`).

It is not shown:

- for domains with a hand-written (manual or raw) config, see
  [Config](config#generated-and-manual). The domain dialog says so;
- when Cloudflare answers before the request reaches the agent. On a
  *Proxied* domain Cloudflare may show its own page for some errors, and on a
  [tunnel edge](cloudflare-tunnel) a tunnel that is down shows Cloudflare's
  error 1016 or 1033;
- on agents older than the error page feature, or on a backend that cannot
  serve it (see below). The settings card and the domain dialog list those
  agents by name.

## Global page and per-domain page

**Settings → Error page** sets the page for every domain:

- **Off** (the default): the proxy's own error response, as before.
- **NurProxy's page**: static HTML in light and dark, English and German,
  without scripts or external resources.
- **My own HTML**: your page, sent as it is. No placeholders are filled in.

A domain can have **its own page** (domain dialog → **Advanced** → *Own error
page*). It replaces the global page for that domain, also when the global page
is off. Removing it makes the domain show the global page again.

Write the page self-contained: inline CSS, images as `data:` URLs. It is served
while the backend is down, so it cannot load anything from it.

## Limits

- **64 KiB** per page, valid UTF-8, not empty. A larger page is refused when
  you save it.
- **1 MiB per agent** for all distinct pages it serves: the global page plus
  every domain's own page. Domains with the same HTML share one page and count
  it once. Pages made almost entirely of tags can reach a second limit earlier:
  a push carries at most 3.5 MiB of pages as sent, 1.75 MiB for nginx and Apache
  with the root helper, and each `<`, `>` and `&` takes six bytes there. Saving
  a domain page that would cross the limit on one of its agents is refused with
  `409`, naming the agent. A domain whose page no longer fits later, for example
  after a move to a fuller agent, shows the global page instead; the
  orchestrator logs which domains that are. The global page is always counted
  first, so it always fits.

A whole push, with routes, certificates and pages, is at most 4 MiB. An agent
whose configuration is larger keeps what it runs but gets no changes and no
renewed certificates. It then shows **Changes not applied** with the sizes on
its page, and the activity log has an entry. Use fewer or smaller pages, or move
domains to another agent.

## How each backend serves it

The HTML never goes into a proxy config. The agent writes each page once as a
file named after its content, `errorpage-<sha256>.html`, and the proxy config
only names that file. Pages no push needs any more are removed after the next
clean apply.

| Backend | How | Where the file is |
|---|---|---|
| **Built-in Caddy** | `handle_errors` for 502, 503 and 504 serves the file with `file_server` | `errorpages-caddy/` in the agent's data dir: `/var/lib/nurproxy-agent/state/errorpages-caddy/` on a package install, `/data/errorpages-caddy/` in Docker |
| **nginx** (existing mode) | `error_page 502 503 504` to an `internal` location, so a visitor cannot request the page URL directly | with the root helper: `/var/lib/nurproxy-agent/errorpages/` (root-owned); without it: `nurproxy-errorpages/` inside the config dir |
| **Apache** (existing mode) | `ErrorDocument 502/503/504` with an `Alias`; `ProxyErrorOverride` stays off. A direct request for the page URL gets 404 | same as nginx |
| Other backends | not supported, the proxy's own error stays | — |

On Apache the page needs `mod_headers` and `mod_rewrite` (`a2enmod headers
rewrite`). The fixed page URL on nginx and Apache is `/__nurproxy_error.html`.

Older agents ignore the `nurproxy-errorpages/` directory, so going back to an
older agent does not read a page as a vhost.

## Trying it

Point a domain at a port where nothing listens, or stop its backend, then
open the domain: you get the page with status 502. Setting or changing a page
pushes it to the agents right away; it does not wait for the next cycle.

## API

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/v1/settings/error-page` | The global page: `enabled`, `mode` (`builtin` or `custom`), `html`, plus `default_html` and `max_bytes` |
| `PUT` | `/api/v1/settings/error-page` | Stores it, e.g. `{"enabled": true, "mode": "custom", "html": "<!doctype html>…"}` |
| `GET` | `/api/v1/domains/{id}/error-page` | The domain's own page: `set`, `html`, `digest`, `size`, `max_bytes`, `default_html` and `unsupported_agents` |
| `PUT` | `/api/v1/domains/{id}/error-page` | `{"html": "…"}` sets it, `{"html": null}` removes it |
| `DELETE` | `/api/v1/domains/{id}/error-page` | Removes it |

Domain responses (`GET /api/v1/domains`) carry only the size and digest of a
domain's own page (`error_page`), never the HTML. The activity log records
size and digest too.
