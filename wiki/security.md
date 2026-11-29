# Security notes

NurProxy is self-hosted infrastructure that edits your DNS and serves your
traffic. A few things worth knowing.

## The admin account

- There is **one admin password**, set on first launch. There is no email
  reset; store it somewhere safe.
- Change it anytime in **Settings → Password**. Changing it signs out every
  other device; the browser you changed it in stays signed in.
- Wrong passwords are rate-limited per client IP (10 failures lock that IP out
  for 15 minutes).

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

## Admin API key

- The API key in **Settings → Admin API key** is a `Bearer` token for the REST
  API, the CLI (`NP_API_KEY`) and the MCP endpoint. It's shown **once** at
  creation, with a copy button. Copy it then.
- **Regenerate** to roll it; **Revoke** to disable programmatic access entirely.

## MCP endpoint

NurProxy can expose a [Model Context Protocol](https://modelcontextprotocol.io)
endpoint so AI tools can list and change domains, agents and servers. It is
**off by default**.

- Turn it on in **Settings → Admin API key → MCP endpoint for AI tools** (or
  `PUT /api/v1/settings/mcp_enabled` with `{"value": "true"}`). While it is off,
  `/mcp` answers 404.
- The endpoint is `https://<your-dashboard>/mcp` (JSON-RPC 2.0 over HTTP). Every
  request needs the admin API key as `Authorization: Bearer <key>`; without a
  generated key MCP stays unusable. Failed key attempts are rate-limited per IP.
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

An MCP client acts with the full rights of the admin API key. Turn the endpoint
off when you don't use it.

## Agent trust

- Only **approve** agents you installed yourself. Approving an agent lets it
  receive proxy and DNS configuration from the orchestrator.
- Reject anything unexpected in the pending list.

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
  [Root/agent boundary](agent-upgrades#rootagent-boundary).

## Existing-mode agents (managing an installed nginx/Apache)

- An agent in **Existing** mode edits proxy config files and reloads the service.
  Grant it the **least privilege** that works — group-write on the config dir and
  a sudoers line scoped to exactly the test + reload commands, never blanket
  `sudo`. Full setup and a copy-paste sudoers snippet:
  [Existing-mode permissions](existing-proxy-permissions).
- With **central TLS**, certificate private keys are pushed to the agent and
  stored encrypted at rest. Prefer **per-host certs** (default) over a shared
  **wildcard**, which puts one private key on every agent that serves it. See the
  threat model in [Existing-mode permissions](existing-proxy-permissions).
- The agent only ever **dials out**; the orchestrator never connects to it. An
  agent does not need to be reachable from the internet.
