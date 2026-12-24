# Security notes

NurProxy is self-hosted infrastructure that edits your DNS and serves your
traffic. A few things worth knowing.

## First launch: the setup token

A fresh orchestrator has no password yet, so whoever opens the dashboard first
would set it. To stop someone else from doing that, setting the first password
always needs a one-time **setup token**:

- The orchestrator creates it at start, prints it once in its log and writes it
  to `<data-dir>/setup-token` (mode 0600). It stays the same across restarts
  until setup is done, then the file is deleted and the token stops working.
- The setup form in the dashboard always asks for it, also on `localhost`.
- On the orchestrator's host, `nurproxy auth setup` reads the token file by
  itself, so first-run setup there stays one command (see [CLI](cli)).

```bash
# Package / systemd install
sudo cat /var/lib/nurproxy/setup-token     # or: journalctl -u nurproxy | grep "setup token"

# Docker
docker logs nurproxy 2>&1 | grep "setup token"
```

**Why there is no exception for localhost.** A reverse proxy, tunnel or port
forward on the same host connects from `127.0.0.1` too, and many send no
forwarding header (nginx `proxy_pass` without `proxy_set_header`, HAProxy
without `option forwardfor`, `socat`, `ssh -R`). Behind one of those, anyone who
reached the public address first could set the admin password. The orchestrator
cannot tell such a proxy from a local browser, so the proof of being on the
host is the token file, which only someone with access to the data directory
can read.

`GET /api/v1/auth/status` reports `setup_token_required`; `POST /api/v1/auth/setup`
takes it as `setup_token` and answers 403 with `code` `setup_token_required` or
`setup_token_invalid` when it is missing or wrong, and `setup_token_unavailable`
when the orchestrator holds no token at all (it could not create one). Setup is
then refused rather than left open: restart the orchestrator so it writes a new
`<data-dir>/setup-token`, and run `nurproxy auth setup` on the host.

## The admin account

- There is **one admin password**, set on first launch. There is no email
  reset; store it somewhere safe.
- Change it anytime in **Settings → Password**. Changing it signs out every
  other device; the browser you changed it in stays signed in.
- Wrong passwords are rate-limited per client IP (5 failures lock that IP out
  for 15 minutes). For IPv6 the whole /64 network counts as one client.

### Forgot the password

Whoever can read and write the orchestrator's data directory can set a new
password. There is no web route for it, on purpose: it needs access to the host.

```bash
# Package / systemd install
sudo nurproxy auth reset-password --data-dir /var/lib/nurproxy

# Docker (container named nurproxy, data volume at /data)
docker exec -it nurproxy nurproxy auth reset-password --data-dir /data
```

It asks for the new password twice (input hidden) or takes `--password`. It
works while the orchestrator is running, signs out every session, and writes
`reset_password` to the activity log. It touches only the password and the
session counter, never runs database migrations, and refuses an install that
never finished setup (open the dashboard for that).

## Listen address

By default the orchestrator listens on every address of the host
(`*:NP_PORT`). To serve the dashboard, API and agent stream only on chosen
addresses, set `NP_LISTEN` (or the flag `-listen`) to a comma-separated
list. An entry without a port uses `NP_PORT`.

```bash
# /etc/nurproxy/nurproxy.env: only localhost and the NetBird/Tailscale address
NP_LISTEN=127.0.0.1,100.64.0.5
# or with its own port per address
NP_LISTEN=127.0.0.1:8080,10.253.197.248:8443
```

Use IP addresses; a hostname is resolved once at start and bound to the first
address it resolves to. Agents must reach one of the listed addresses (their
`NP_ORCHESTRATOR`).

If an address is not on the host yet when the orchestrator starts (the VPN
interface comes up later), it retries every 2 seconds for up to
`NP_LISTEN_WAIT` (default `2m`, a Go duration; `0` does not wait). It then
stops with an error naming the address, and systemd restarts it. It never
falls back to listening on every address, and it does not serve on only some
of the listed addresses. A port already in use stops the start at once. To
order the start after the VPN, add a drop-in such as
`After=netbird.service` / `Wants=netbird.service`.

## Sessions

- A sign-in lasts 7 days by default (setting `session_expiry_hours`, 1–8760).
- **Log out** ends the session of this browser only. The cookie is revoked on
  the server too, so a copied cookie stops working. Other devices, such as a
  wallboard, stay signed in.
- **Settings → Sessions → Sign out everywhere** ends every session on
  every device, this one included. Use it when a device is lost or you suspect
  someone else has a session. API: `POST /api/v1/auth/logout-all`.

## DNS provider tokens

- Tokens are encrypted at rest (AES-256-GCM) before storage.
- Use the **least privilege** that works: Zone → Read and DNS → Edit, scoped to
  only the zones you manage. See [Creating a Cloudflare API token](cloudflare-token).
- **Rotate** a token in **Settings → DNS providers → Edit**: paste the new
  token, NurProxy tests it with the provider and only then replaces the old
  one. From a shell: `nurproxy provider update <id> --config '{"api_token":"…"}'`.
- A provider that still has zones cannot be deleted on its own. When none of
  its zones has domains, **Delete provider and zones** removes both in one step
  (`DELETE /api/v1/providers/{id}?with_zones=true`). Records at the provider
  stay as they are.
- Revoke the token in your provider if you stop using NurProxy.

## API keys

- **Settings → API keys** holds named `Bearer` tokens for the REST API, the CLI
  (`NP_API_KEY` or `--key`), the MCP endpoint and `/metrics`. Give each tool its
  own key ("ci", "laptop", "mcp"); every key has full admin rights.
- A key is shown **once** at creation, with a copy button. Only its SHA-256 is
  stored, so it cannot be read back from the database or a backup.
- The list shows when each key was created and last used (updated at most once
  a minute). **Revoke** ends one key; the others keep working. To rotate without
  an outage, create the new key, switch the tool over, then revoke the old one.
- Creating and revoking keys is in the activity log with the key's name, and
  requests made with a key are logged as `api_key:<name>`.
- The key that existed before keys had names is called `default`.
- API: `GET /api/v1/api-keys`, `POST /api/v1/api-keys` with `{"name":"ci"}`
  (answer includes `api_key` once; 409 `name_taken` for a duplicate name),
  `DELETE /api/v1/api-keys/{id}`. `POST` with `{"name":"ci","replace":true}`
  gives an existing key a new secret in one step; the old secret stops
  working at once.
- CLI: `nurproxy apikey list | create [--name ci] | revoke [<name>]`, see
  [CLI](cli#apikey).
- **Deprecated:** the single-key endpoints `GET/POST/DELETE /api/v1/api-key`
  from 0.6 and older still work on the `default` key (POST rotates it), but
  answer with `Deprecation: true` and
  `Link: </api/v1/api-keys>; rel="successor-version"`, and the orchestrator
  logs the first call. They will be removed in a later release, at the
  earliest one release after the first that ships `/api/v1/api-keys`. Move
  scripts to `/api/v1/api-keys`.

## MCP endpoint

NurProxy can expose a [Model Context Protocol](https://modelcontextprotocol.io)
endpoint so AI tools can list and change domains, agents and servers. It is
**off by default**.

- Turn it on in **Settings → API keys → MCP endpoint for AI tools** (or
  `PUT /api/v1/settings/mcp_enabled` with `{"value": "true"}`). While it is off,
  `/mcp` answers 404.
- The endpoint is `https://<your-dashboard>/mcp` (JSON-RPC 2.0 over HTTP). Every
  request needs an API key as `Authorization: Bearer <key>`; without a
  generated key MCP stays unusable. Failed key attempts are rate-limited per
  IP (per /64 for IPv6).
- MCP actions are audited with source `mcp`.

Example client config:

```json
{
  "mcpServers": {
    "nurproxy": {
      "type": "http",
      "url": "https://proxy.example.com/mcp",
      "headers": { "Authorization": "Bearer <API key>" }
    }
  }
}
```

An MCP client acts with the full rights of an API key. Turn the endpoint
off when you don't use it.

## Agent trust

- Only **approve** agents you installed yourself. Approving an agent lets it
  receive proxy and DNS configuration from the orchestrator.
- Reject anything unexpected in the pending list.
- Registering needs no login, so until you approve it an agent can only ask for
  its status and report its address and version. Everything else it sends is
  refused, and nothing it does reaches the activity log or your notifications
  apart from its registration.

## Settings and secrets

- `GET /api/v1/settings` never returns the password hash, the API key, the
  session secret or the webhook signing secret. Write-only settings such as
  `webhook_secret` are listed with an empty value and `is_set`.
- `PUT /api/v1/settings/{key}` only accepts known keys and checks each value
  (numbers and their range, true/false, e-mail address, URL). Anything else
  gets `400` with `{"error": "…", "field": "<key>"}`.

## Agent self-update

- Self-update is off on a host until root runs `nurproxy-agent self-update-enable`,
  and every upgrade needs an operator action (or the per-agent auto-upgrade
  opt-in).
- The agent installs only releases whose `checksums.txt` is signed by this
  repository's release workflow for exactly that tag (cosign keyless, Fulcio CA
  pinned in the binary) and whose archive matches the checksum. The root applier
  verifies again and never downgrades. Details and limits:
  [Agent upgrades](agent-upgrades#trust-model).
- The root applier runs the agent binary, so it refuses unless that binary and
  every directory above it are owned by root and not group- or world-writable.
  It writes only to its own root-owned `<data-dir>.selfupdate/` directory and treats
  everything the agent leaves in `self-update/` as hostile input. See
  [Root/agent boundary](agent-upgrades#root-agent-boundary).

## Profiling endpoint

`NP_PPROF_ADDR` (off by default) serves Go's pprof on a loopback port without a
login. Loopback is not a user boundary: every local user and process on that
host, and every container that shares its network namespace, can read it. A
heap profile can contain whatever the process holds in memory, such as API
keys, session secrets or certificate keys. Turn it on only for the time you
profile, on a host where you trust every local account. See
[Profiling](notifications#profiling-pprof).

## Existing-mode agents (managing an installed nginx/Apache)

- An agent in **Existing** mode edits proxy config files and reloads the service.
  Grant it the **least privilege** that works — group-write on the config dir and
  a sudoers line scoped to exactly the test + reload commands, never blanket
  `sudo`. Full setup and a copy-paste sudoers snippet:
  [Existing-mode permissions](existing-proxy-permissions). A named agent
  instance set up with `setup --instance` gets neither, because its root helper
  does the privileged steps ([Agent instances](agent-instances)).
- With **central TLS**, certificate private keys are pushed to the agent and
  stored encrypted at rest. Prefer **per-host certs** (default) over a shared
  **wildcard**, which puts one private key on every agent that serves it. See the
  threat model in [Existing-mode permissions](existing-proxy-permissions).
- The agent only ever **dials out**; the orchestrator never connects to it. An
  agent does not need to be reachable from the internet.

### Root helper

On a host set up with `nurproxy-agent helper-bootstrap`, the privileged steps
(writing the managed vhosts and certificates, testing and reloading the proxy)
go through a small root helper, `nurproxy-agent-helper.service`. systemd owns
its socket (`nurproxy-agent-helper.socket`) and starts the helper on the
first request from the agent.

The helper exits again after 2 minutes without a request. It then holds no
memory; the next request starts it again, which adds a few tens of
milliseconds to that one call. A request that arrives while the helper is
exiting waits in the socket and starts the next instance, so nothing is lost.
`systemctl status nurproxy-agent-helper.service` therefore shows the service
as `inactive (dead)` most of the time; the socket unit is the one that has to
be `active (listening)`.

A named agent instance has its own helper, `nurproxy-agent-helper@NAME.service`
with the socket `nurproxy-agent-helper@NAME.socket`, set up with
`helper-bootstrap --instance NAME`. It may only write into that instance's own
directories and reload the shared proxy. See
[Agent instances](agent-instances#the-root-helper).

The idle period is set in `/etc/nurproxy-agent/root-helper.json`:

```json
"idle_exit_seconds": 600
```

`0` keeps the helper running until it is stopped, as before this change.
Allowed values are `0` and 10 to 86400; anything else stops the helper from
starting (the file is strict, like the rest of it). The field survives
`helper-refresh-build` and agent upgrades, in the default configuration and in
each named instance's `instances/NAME/root-helper.json`. The change applies at the next start
of the helper: `sudo systemctl stop nurproxy-agent-helper.service` (for an
instance `nurproxy-agent-helper@NAME.service`) and it picks up the new value
on the next request.

Remove the field before an agent goes back to 0.6.0 or older, whether you
install the older package by hand or roll back with self-update: versions
without it reject the file and the helper does not start. An agent package
before 0.8.0 needs one more step, see
[Going back to an older agent package](nightly-builds#going-back-to-an-older-agent-package).
