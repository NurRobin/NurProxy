# Getting started

NurProxy gives you one place to manage reverse proxies and DNS across your own
servers. You run a small **agent** on each edge server; this dashboard (the
**orchestrator**) tells those agents what to serve and keeps DNS in sync.

The first run walks you through it. Setting the admin password needs the
one-time **setup token** the orchestrator prints in its log and writes to
`<data-dir>/setup-token` (`docker logs nurproxy 2>&1 | grep "setup token"` for
Docker, `sudo cat /var/lib/nurproxy/setup-token` for a package install); see
[Security notes](security#first-launch-the-setup-token). After you set the admin password, the setup
assistant has three steps (each can be skipped and done later), and then you add
your first server and domain:

1. Connect a DNS provider
2. Set the TLS email
3. Connect and approve an agent
4. Add a server and your first domain

The links in the assistant open this guide in a side panel, so you keep your
place. If you reload the page, the assistant continues at the first step that
is not done yet; connecting the same token again does not add its zones twice.

## 1. Connect a DNS provider

NurProxy creates and updates DNS records for you, so it needs access to your DNS
provider. Pick the type and enter what it asks for:

| Provider | Guide |
|---|---|
| Cloudflare | [API token](cloudflare-token) |
| deSEC | [API token](desec-token) |
| Hetzner DNS | [API token](hetzner-token) |
| PowerDNS | [HTTP API](powerdns) |
| BIND, Knot DNS and other servers that accept signed updates | [RFC 2136 with a TSIG key](rfc2136) |

NurProxy then lists the domains (**zones**) these credentials can manage, and you
pick the ones it should control. An RFC 2136 server does not list its zones, so
you type their names in.

## 2. Set the TLS email

Let's Encrypt asks for a contact email before it issues certificates. **Without
it, NurProxy issues no HTTPS certificates** and your domains stay on plain HTTP.
The address only goes to Let's Encrypt. You can skip the step and add it later
under **Settings → TLS certificates** (`/settings#tls`).

## 3. Connect an agent

Install the agent on the server that will actually serve your traffic. The
assistant builds this command for you from the dashboard URL and the edge
server's hostname (FQDN):

```
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh | sh -s -- agent \
  --orchestrator https://your-dashboard-url \
  --fqdn edge1.example.com
```

This single command downloads the agent, installs it, and registers it as a
hardened service (systemd on most Linux, OpenRC on Alpine, launchd on macOS,
rc.d on FreeBSD — auto-detected). The service runs as the system user
`nurproxy`, which the installer creates when it is missing. On macOS it cannot
do that: create the user first, or name an existing one with `--user`. The agent then registers itself with the
orchestrator and shows up for **approval** (we also call this "adoption").

By default the agent serves through its own Caddy process, which is not part
of the install: put Caddy 2.7 or newer on the server and keep the
distribution's `caddy.service` from starting (see
[Caddy for the built-in proxy](existing-proxies#caddy-for-the-built-in-proxy)).
To drive an nginx or Apache that is already there instead, see
[Managing existing proxies](existing-proxies).

When you approve it, pick the DNS zones it may use. The assistant preselects the
zone its FQDN lies in (`edge1.example.com` → `example.com`), or the only zone
you have. An agent without a zone gets no DNS record, and its domains would not
resolve; the assistant warns before you approve it that way.

> The `--orchestrator` address must be reachable **from the edge server** — it is
> often different from the URL you use in your browser. If your agent never shows
> up, that's almost always why. See [Agent can't connect](agent-reachability).

Visitors reach the agent on ports 80 and 443. If you cannot open them (CGNAT,
DS-Lite, a firewall you do not control) and your zones are on Cloudflare, make
the agent a [tunnel edge](cloudflare-tunnel).

## 4. Add a server and your first domain

The last screen of the assistant offers **Create first domain**:

- A **server** is the backend the agent forwards to, such as `192.168.1.10`: an
  IP address or hostname, without a port. See [Servers](servers).
- A **domain** is the public name (`app.example.com`) plus the port on that
  server. NurProxy creates the DNS record, gets the certificate and configures
  the proxy.

Without a server yet, the button opens **Add server** first and continues into
the new domain with that server picked.

## Managing the service

The installer starts the service and enables it on boot. Follow logs with
`journalctl -u nurproxy-agent -f` (or `-u nurproxy` on the orchestrator host).
Remove a component with `sudo nurproxy-agent uninstall` (add `--purge` to also
delete its data; the data of [named instances](agent-instances) stays).

To install the **orchestrator** the same way, on the dashboard host:

```
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh | sh -s -- orchestrator --port 8080
```

Prefer native packages or Docker? See the [README](https://github.com/NurRobin/NurProxy#installation)
for `.deb`/`.rpm`, Homebrew, and Docker Compose instructions. To test the
development branch, see [Nightly builds](nightly-builds).

## After setup

- **Domains** — point a subdomain at a server and port. NurProxy creates the DNS
  record and configures the proxy.
- **Servers** — add, edit or remove the backends your agents forward to.
- **Agents** — review status, change DNS mode, upgrade.
- **Settings** — add more providers, notifications, the admin password, the API
  key. Open problems (no TLS email, Let's Encrypt unreachable) are listed at the
  top.
- **Back up** the orchestrator once it holds real data: [Backup & restore](backup).

Press **Ctrl+K** (⌘K on macOS) anywhere to jump to a domain, agent or server by
name or IP address.

New terms? Every unfamiliar word in the UI has a small **?** you can hover, and
the [Glossary](glossary) explains them all in one place.
