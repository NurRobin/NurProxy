# Domains

A domain in NurProxy is a **subdomain that proxies to one of your servers**.
Creating one does two things: it adds a DNS record in the right zone, and it
configures the agent's proxy (Caddy) to forward traffic to your backend.

## Creating a domain

- **Subdomain** — the host part, like `app` for `app.example.com`.
- **Zone** — the parent domain the record lives in.
- **Server** — the backend address the agent forwards to, shown as
  `name · agent (address)`.
- **Port** — the port your backend listens on.

The server select ends with **+ New server…**: it opens the server form and
comes back to this dialog with subdomain, zone and port filled in and the new
server picked.

Server, port and upstream scheme (http/https) stay editable in the domain's
**General** tab under **Target**. Picking a server on another agent moves the
domain: the DNS record and certificate follow, and the old agent removes the
route.

## Renaming a domain

**Rename…** under the name in the domain's dialog changes subdomain and zone.
The DNS record and the certificate move to the new name: NurProxy creates the
new record, issues a certificate for the new name, removes the old record (if
NurProxy created it) and the old route. The old name stops working. Imported
and zone wildcard certificates stay, since they are not NurProxy's to drop.
Unsaved edits on the dialog's tabs stay as they are.

API: `PUT /api/v1/domains/{id}` with `subdomain` and/or `zone_id`. A name that
another domain of the zone already has is refused with `409`.

## Proxy settings

The **General** tab holds what most domains need: target server, port, scheme,
WebSocket and Force HTTPS. Cloudflare proxy, the zone wildcard certificate, max
body size and the log options are in **Advanced**, above the raw config.

- **Force HTTPS** — redirect plain `http://` requests to `https://`. On by default
  once a Let's Encrypt email is set; without one it starts off, because no
  certificate can be issued yet.
- **WebSocket** — allow long-lived connections (chat, live updates) to pass through.
- **Cloudflare proxy** — *DNS only* (grey cloud, the default for new domains) or
  *Proxied* (orange cloud). Domains created before this setting existed show
  *Not set* and keep whatever the record has on Cloudflare.
  With *Proxied*, every visitor arrives from a Cloudflare address. The proxy
  then takes the visitor's address from the `CF-Connecting-IP` header, but
  only for connections from Cloudflare's published networks (built into
  NurProxy); a request from anywhere else keeps its own address and its header
  is ignored. IP access lists, the rate limit, the access log and the
  `X-Real-IP` / `X-Forwarded-For` your server gets all use the visitor's
  address. *DNS only* and *Not set* keep the connection's address.
  The agent needs: built-in Caddy 2.7 or newer, nginx with
  `ngx_http_realip_module` (all distribution packages have it), or Apache with
  `mod_remoteip` (`a2enmod remoteip`; without it the domain shows a warning
  and keeps the Cloudflare address). Apache's default log formats write `%h`,
  the connection's address; use `%a` for the visitor. An agent without
  support keeps the connection's address, as before.
- **Max body size** — the largest request the proxy accepts: a number with an
  optional unit, e.g. `10m`, `1g`; `0` means unlimited. Raise it for large
  uploads; leave blank for the default. A larger request gets `413`. On the
  built-in Caddy and on nginx `10m` is 10 × 1024 × 1024 bytes.

The **Headers** tab has two parts: **Request** headers are added to every
request sent to your server, **Response** headers (with **HSTS**) to every
answer sent to visitors. Your server gets the visitor's `Host`, over HTTP and
HTTPS alike; on the built-in Caddy a `Host` request header replaces it.

## Access

The **Access** tab protects a domain. Every option applies to the whole domain,
path routes included, and is saved with the dialog's **Save** button.
**Copy from domain…** fills the tab from another domain's access settings
(password, IP lists, limits); its password is taken over on the server, the
browser never sees it. Domains with a password or an *Allow only* list show a
**Protected** chip in the list, and the **Protected** filter shows only those.

- **Password protection** — visitors enter a user and password before the site
  loads (HTTP basic auth). The password is stored only as a bcrypt hash and is
  never shown again: the tab says *Password set · Change*. Leave it alone to keep
  the current password; turn the checkbox off to remove the protection.
- **IP access** — *Allow only*: one IP or CIDR range per line (`192.168.1.0/24`,
  `10.0.0.5`, `fd00::/8`); when the list is not empty, everyone else gets `403`.
  *Block*: these addresses get `403`, even when they are also allowed.
- **Limits** — *Rate limit*: requests per second per visitor IP (built-in Caddy
  needs the `rate_limit` module; without it the field is greyed out). Every
  domain counts for itself. The API also takes values below 1: `0.5` allows one
  request every two seconds.
  *Read / Write / Idle timeout*: seconds the proxy waits for the backend; empty
  keeps the proxy default.

Response headers sit on the **Headers** tab. **HSTS** sets
`Strict-Transport-Security: max-age=31536000` (one year, this host only).
Browsers then refuse plain HTTP for that time, so turn it on only once HTTPS
works reliably.

An option the agent's proxy cannot render is greyed out and marked *not
supported*; a value that is already set stays editable so it can be removed.

A field shows its error once you leave it, or when you press **Save**. An error
on another tab marks that tab red, the footer says *Fix 1 error in Access*, and
**Save** goes to the first error instead of saving.

### API fields

The same settings are `proxy_config` keys of `POST /api/v1/domains` and
`PUT /api/v1/domains/{id}`. A PUT merges key by key: a key left out keeps its
value, `null` clears it, and lists and header maps are replaced as a whole.

| Key | Type | Rules |
|---|---|---|
| `basic_auth` | `{"username", "password"}` or `null` | Username required, no `:`. `password` is the plaintext (at most 72 bytes); the API stores its bcrypt hash. Leave `password` out to keep the stored one (also when renaming the user). A value that already is a bcrypt hash (`$2a$…`) is stored as is. |
| `ip_allowlist`, `ip_blocklist` | list of strings | IPv4/IPv6 addresses or CIDR ranges, at most 512 each. Blanks are trimmed. |
| `custom_response_headers` | object | Names: letters, digits, `-`, `_`. Values: no control characters or backslash. |
| `rate_limit` | number | Requests per second, `0` (off) to `100000`. |
| `timeout_read`, `timeout_write`, `timeout_idle` | integer | Seconds, `0` (proxy default) to `86400`. |

`basic_auth_from` (top level of the PUT body, a domain id) copies that domain's
stored password into a `basic_auth` sent without `password`; a source without a
password is refused with `400` and `field: basic_auth.password`.

Responses never contain the hash: `basic_auth` comes back as
`{"username": "ops", "password_set": true}`. A refused value returns `400` with
the message and the field it is about:

```json
{"error": "IP allowlist: \"10.0.0.300\" is not an IP address or CIDR range like 192.168.1.0/24", "field": "ip_allowlist"}
```

## Error page

When the backend is down or too slow, the proxy answers with an error page
instead of a bare 502, 503 or 504, if one is set: the global page from
**Settings → Error page**, or the domain's own page (**Advanced** tab → *Own
error page*), which replaces the global one for this domain. An error the
backend sends itself passes through. Limits, the per-backend details and the
API are on [Error pages](error-pages).

## Maintenance mode

**General** tab → *Maintenance mode* takes the domain off the air on purpose:
visitors get a maintenance page with `503`, optionally with an end time
(`Retry-After`) and a list of addresses that still reach the backend. The
built-in Caddy serves it; nginx and Apache follow later. Details are on
[Maintenance mode](maintenance).

## Path routes

A domain normally sends every request to its server and port. The **Paths** tab
sends some request paths to other servers instead, for example
`/api/world` to `192.168.178.210:80` while everything else stays on
`192.168.178.210:2412`.

- **Prefix** `/api` matches `/api` and everything below it (`/api/users`),
  but not `/apix`. A prefix has no trailing slash, and `/` is not allowed (that
  is the domain's own server).
- **Exact** `/api/world` matches only that path. The query string does not
  matter.
- An exact route wins over any prefix, and the longest prefix wins. The order
  of the list does not change which route answers.
- **Strip path before forwarding** (prefix only) removes the prefix, so
  `/api/users` reaches the server as `/users` and `/api` as `/`.
- Each route has its own server, port, upstream scheme (http/https) and
  WebSocket switch. Request headers, timeouts, basic auth, IP lists, rate
  limit, body size and logging of the domain apply to every route. The
  domain's path rewrite and strip settings (deprecated, see below) only apply
  to its own server.
- The server must belong to the same agent as the domain's server, because
  that agent proxies every path of the domain.
- Paths may only use letters, digits, `-`, `.`, `_` and `/`. Regular
  expressions are not supported: nginx, Apache and Caddy would read the same
  regex differently.
- The built-in Caddy compares paths case-insensitively (`/API` matches
  `/api`), nginx and Apache do not.

### Deprecated: `path_strip` and `path_rewrite`

`proxy_config.path_strip` and `proxy_config.path_rewrite` are older, API-only
settings that change the path for the whole domain. They are deprecated: the
dashboard has no input for them, and new setups should use a path route with
**Strip path before forwarding** (`strip_prefix`) instead, which does the
same for one prefix and can be edited in the **Paths** tab.

Stored values keep working and are rendered as before, so no running route
changes. A domain that has one of them set says so in the **Advanced** tab
("Path is rewritten (set through the API)") with **Remove**. Through the API,
clear them with `PUT /api/v1/domains/{id}` and
`{"proxy_config": {"path_strip": null}}` (or `path_rewrite`).

nginx, Apache and the built-in Caddy all support path routes. A custom engine
only does when its template declares `path_routes`. Agents that do not report
the capability (including agents older than this feature) are refused when you
save routes. If a route can no longer be served, for example because its
server was removed or the agent switched to a backend without path routes,
the domain goes to **Error** with the reason instead of being served without
that path.

A server that a path route uses cannot be deleted until the route is removed.

### Importing an existing nginx vhost

When an agent adopts an existing nginx config, the config view's form shows
its `location = /path` and `location /path/` blocks as path routes. Anything it
cannot carry over, such as a regex location, a location that serves files or
one with its own headers, is listed under **Not carried over into the form**
and kept in the raw text. Nothing is dropped without a note.

## Wildcard domain

The subdomain `*` serves every name below the zone that has no domain of its
own. nginx and the built-in Caddy always prefer the exact name. Apache takes the
first matching virtual host in the order it loads the files, so NurProxy names
a wildcard's file to load after its other domains. A virtual host of your own
for a name below the wildcard must load earlier too: its file name has to sort
before `nurproxy-~`, as `000-shop.conf` does.

With the root helper, a manual Apache wildcard config from before 0.8.0 can
keep its old file, `nurproxy-_wildcard.<zone>.conf`, and that one still loads
before the other domains. Resetting the domain to its settings moves it to the
new name.

## Zone wildcard certificate

By default every domain gets its own certificate. **Use the zone wildcard
certificate** switches a domain to one shared `*.<zone>` certificate instead,
for example `*.example.com` for `app.example.com`. All domains of the zone with
the setting on share that one certificate: it is issued once, renewed once, and
installed on each agent under the domain's own name, so the proxy config looks
the same as with a per-host certificate.

- Only a single label directly below the zone can use it. `app.example.com`
  works; `app.sub.example.com` and the zone apex (`example.com`, subdomain `@`)
  are refused, because `*.example.com` does not cover them. The apex keeps its
  own certificate.
- It needs central TLS (the default). A domain with TLS off or `self-acme` is
  refused.
- The same private key ends up on every agent that serves a wildcard domain of
  the zone. If one of those agents is compromised, the key is exposed for all of
  them. Per-host certificates avoid that, so turn this on only when you need it
  (for example to stay under Let's Encrypt's per-domain limits).
- An imported certificate for the host (`PUT /api/v1/domains/{id}/certificate`)
  still wins while it is valid for more than 30 days. After that the wildcard
  takes over; central renewal does not replace an imported certificate of a
  wildcard domain with a per-host one.
- The Cloudflare proxy setting is independent: a proxied wildcard domain serves
  the wildcard certificate to Cloudflare as its origin certificate.
- When the last wildcard domain of a zone is deleted, moves to another zone, or
  turns the setting off, the shared certificate is deleted on the next
  reconcile cycle. A domain that turns it off gets its own certificate issued.
- A catch-all domain (subdomain `*`) has the name `*.<zone>` itself, so it uses
  the same certificate. The certificate stays as long as either the catch-all
  or a wildcard domain of the zone exists.
- A catch-all only serves names without a domain of their own. `app.example.com`
  keeps its own route and settings next to `*.example.com`, whichever was
  created first.

API: the field is `proxy_config.tls_wildcard` (boolean). `POST /api/v1/domains`
and `PUT /api/v1/domains/{id}` also accept a top-level `tls_wildcard` as a
shortcut. A refused combination returns `400` with a message that starts with
`tls_wildcard:`. The shared certificate is stored and audited under the host
`*.<zone>`.

## Advanced: manual Caddy config

A hand-written config replaces the generated one entirely. Edit it on the
Config page (**Config & history** in the dialog header → **Edit raw**). It is an
expert escape hatch: the editor checks the config before saving (valid JSON,
one route object, handlers with a name, `dial` as `"host:port"` and so on) and
says where the problem is. While the route is manual, the dialog says so above
its tabs and the domain list marks the domain **Manual**: changes in the other
tabs are stored but do not take effect. **Reset to settings** (it asks first)
regenerates the route from the settings; the manual version stays in the config
history.

`PUT /api/v1/domains/{id}/config` with `{"config": …}` (route JSON for Caddy, a
JSON string for nginx/Apache) does the same from scripts. It runs the Config
page's check, so `"dial": 3001` is refused with `400`, and the result becomes a
manual version of the domain's `dom-<id>` config, the one the Config page
lists. A domain whose agent has not applied it yet has no such entry; the
config is then kept on the domain until the first apply.
`POST /api/v1/domains/{id}/config/reset` returns to the generated config.

A Caddy route does not contain the certificate or the trusted proxies; Caddy
keeps both outside the routes. A manual route therefore still uses the domain's
TLS setting and certificate, and on a *Proxied* domain or a tunnel edge its
`client_ip` matchers see the visitor's address. `max_size` of a `request_body`
handler is a number of bytes, such as `10485760`; a text like `"10MB"` is
refused.

NurProxy changes one thing in a manual Caddy route: the `@id` of a host with a
wildcard, dash or underscore, if it is still the one older versions generated.
For `*.example.com` that was `domain-example-com`, which `example.com` uses
too, and Caddy refuses two routes with the same `@id`. The changed text is saved
as a new version once. An `@id` you chose yourself stays.

## Advanced: raw nginx config

On an nginx agent the Advanced tab holds the domain's nginx `server` block.
The agent's root helper only writes a raw nginx config that stays inside a
fixed policy, checked the way nginx itself reads the file:

- At most two `server` blocks: the proxied server with exactly one
  `location / { ... }`, and optionally a port-80 server that only does
  `return 301 https://$host$request_uri;`. No other blocks (`http`, `map`,
  `upstream`, `if`, nested or additional `location`s, `*_by_lua_block`, ...)
  and no directives outside the server blocks.
- The values NurProxy owns must match exactly: `server_name` (once) is the
  domain, `listen` is `80`, `[::]:80`, `443 ssl` or `[::]:443 ssl` (plus
  `http2` on old nginx), `ssl_certificate` / `ssl_certificate_key` are the
  agent's certificate paths, and `location /` has exactly one
  `proxy_pass http(s)://host:port;` without variables.

Directives allowed in the server block and in `location /`:

| Directive | Accepted values |
|-----------|-----------------|
| `client_max_body_size` | a size such as `50m`, `1g`, `0` |
| `client_body_buffer_size` | a size up to `16m`, such as `128k` |
| `add_header` | name, value (plain or double-quoted), optional `always` |
| `proxy_set_header` | name, value (plain or double-quoted) |
| `proxy_hide_header` | a header name |
| `proxy_http_version` | `1.0` or `1.1` |
| `proxy_connect_timeout`, `proxy_send_timeout`, `proxy_read_timeout` | a time of up to six digits, such as `60`, `30s`, `500ms`, `5m`, `1h` |
| `proxy_buffering`, `proxy_request_buffering`, `proxy_ssl_server_name` | `on` or `off` |
| `proxy_buffer_size`, `proxy_busy_buffers_size` | a size up to `16m`, such as `16k` (see below) |
| `proxy_buffers` | a count from 2 to 64 and a size up to `16m`, e.g. `8 16k` (see below) |
| `proxy_redirect` | `off` |
| `gzip`, `gzip_vary` | `on` or `off` |
| `gzip_comp_level` | `1` to `9` |
| `gzip_min_length` | a size up to `1024m`, such as `1k` |
| `gzip_types` | MIME types such as `text/css application/json`, or `*` |
| `gzip_proxied` | nginx's flags (`off`, `expired`, `no-cache`, `no-store`, `private`, `no_last_modified`, `no_etag`, `auth`, `any`) |
| `access_log` | `off` |

Each directive may appear only once per block, except `add_header`,
`proxy_set_header`, `proxy_hide_header`, `access_log`, `gzip_types` and
`gzip_proxied` (and `allow`, `deny`, `set_real_ip_from`, `error_log` in the
server block), which
nginx accepts repeatedly.

The three proxy buffer directives must be set together (in the server block,
in `location /`, or split between the two, which nginx merges), and they must
pass nginx's own checks: `proxy_busy_buffers_size` at least as large as
`proxy_buffer_size` and one `proxy_buffers` buffer, and at most the size of all
`proxy_buffers` minus one buffer. For example
`proxy_buffer_size 128k; proxy_buffers 4 256k; proxy_busy_buffers_size 256k;`.
nginx's defaults for them depend on the host's memory page size, so setting
only one of them could pass on one host and fail `nginx -t` on another.

Only in the server block: `allow` / `deny` (an address, CIDR or `all`),
`set_real_ip_from` (an address or CIDR) and `real_ip_header` (a header name),
`server_tokens on|off`, and `error_log /var/log/nginx/error.log <level>`
(level `info` … `emerg`, the same form the Logging setting renders). Only in
`location /`: `proxy_pass` and the two rewrite forms the path settings render,
`rewrite ^/prefix/?(.*)$ /$1 break;` (with every regex character in the prefix
escaped) and `rewrite ^.*$ /new/path break;`. The port-80 redirect server takes `listen`, `server_name`,
`return` and the two logging directives.

Everything else is refused: `include`, `root`, `alias`, `set`, Lua/Perl/njs,
any directive that names a file (an `access_log` path, `proxy_temp_path`,
`proxy_ssl_certificate`, ...), variables or quotes where a plain value is
expected, and basic auth (use the domain's Basic auth setting instead). A
refused config is only kept if exactly these bytes are already live on the
host; otherwise the domain goes to **Error** and its message names the line
and directive, for example:

```
this config was not applied, the host keeps its previous one: raw nginx config for app.example.com refused by the helper policy: line 12: nginx directive "include" is not allowed in the server block
```

If the host has no config file for the domain yet, the message says so and the
domain is not served. That also happens when you rename a domain whose manual
config still names the old host: the old name is removed, and the new one works
once you change the host name in the config or reset it to the settings.

The agent's other domains are applied as usual. An agent older than 0.8.0
applies nothing until the refused config is changed or reset.

## Failover

A domain can have backup servers on other agents. Their agents get the route
and certificate in advance, and the DNS record moves to a backup when the
active agent goes offline. See [Failover to a second agent](failover).

## Status

- **Pending** — being created or synced.
- **Active** — DNS and proxy are live.
- **Limited** — served, but not as configured, e.g. no certificate yet so only
  plain HTTP works.
- **Not served** — the agent that serves the domain is offline or its proxy is
  not running. Such domains never count as Active, on this page or on the
  Overview.
- **Error** — something failed; the domain's settings show the message.
- **Deleting** — being torn down. Deleting a domain removes it right away: its
  DNS record (if NurProxy created it), its config and certificate go, and its
  agents (backups included) get the route removed at once. Only if a step
  fails, for example the DNS provider is unreachable, does the domain stay in
  this state; the reconcile cycle then retries until it is gone.

The **HTTPS** column shows the certificate state (valid, expires soon, missing,
failed); the **Certificate** tab of a domain has the details and *Renew now*.
A **Manual** chip means the route is served from a hand-edited config (see
[Config](config)); the target column then shows where that config really
sends traffic. A **Drift** chip means someone changed the route on the host:
pushes for it are paused until the change is reviewed on the Config page.

## When something fails

The domain dialog shows the reason with the fix next to it:

- **Try again** runs the domain's work again right away instead of at the next
  reconcile cycle: route push to its agent(s), DNS pass and, for central TLS,
  certificate issuance.
- A DNS record that already exists offers **Take over DNS…**.
- A rejected DNS token (401/403) links to **Check DNS provider** in Settings
  (see below).
- A failed apply links to **View config** (the route's config and history).
- An offline agent shows when it was last seen and links to it.

API: `POST /api/v1/domains/{id}/retry` answers
`{"message", "pushed": [agent names], "offline": [agent names], "dns": bool,
"certificate": bool}`. Agents that are offline are listed in `offline` instead
of being pushed; they get the change when they reconnect. A domain that is
being deleted is refused with `409`. Every retry is written to the audit log
(`retry`).

### DNS provider refuses the token (401/403)

The DNS provider answered *unauthorized* or *forbidden*: the API token was
revoked, expired, or lacks a permission for this zone. A Cloudflare token needs
**Zone → Read** and **DNS → Edit** on the zone (see
[Cloudflare API token](cloudflare-token)). Create a new token, paste it under
**Settings → DNS providers**, then press **Try again** on the domain.

Links: `/domains?edit=<id>&tab=general|headers|routes|access|failover|certificate|advanced`
opens a domain's dialog on that tab, and the URL keeps both while it is open.
`/domains?protected=1` lists only protected domains.
