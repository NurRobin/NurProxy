<div align="center">

<img src="web/public/favicon.svg" width="88" alt="" />

# NurProxy

**A subdomain with HTTPS in seconds, on your own servers.**

**English** · [Deutsch](README.de.md)

[![Release](https://img.shields.io/github/v/release/NurRobin/NurProxy?style=flat-square&color=bd5a2c&label=release)](https://github.com/NurRobin/NurProxy/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-2b2622?style=flat-square)](LICENSE) [![Platforms](https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20macOS%20%C2%B7%20FreeBSD%20%C2%B7%20Docker-2b2622?style=flat-square)](#install) [![DNS](https://img.shields.io/badge/dns-Cloudflare%20%C2%B7%20deSEC%20%C2%B7%20Hetzner%20%C2%B7%20PowerDNS%20%C2%B7%20RFC%202136-2b2622?style=flat-square)](#dns-providers)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.webp" />
  <img src="docs/media/hero-light.webp" width="880" alt="A form named New domain is filled in with the subdomain immich, the server docker-01 and port 2283. After a click on Create, three steps tick off one after another: DNS record, Let's Encrypt certificate, proxy route. Then https://immich.example.com is shown as active." />
</picture>

[Install](#install) · [Getting started](wiki/getting-started.md) · [Docs](#docs) · [CLI](wiki/cli.md) · [Security](wiki/security.md) · [Changelog](CHANGELOG.md)

</div>

## Why

- One form per subdomain instead of DNS panel, SSH and proxy config
- Let's Encrypt certificates without opening port 80
- Runs on your servers: homelab, VPS, or both at once
- Works with the nginx or Apache you already have
- No account, no cloud service, MIT

## How it works

1. **Install** the orchestrator once. It is the dashboard and it holds the credentials for your DNS provider.
2. **Add an agent** on every server that should take traffic, and approve it in the dashboard.
3. **Create a domain:** subdomain, server, port.
4. **Done:** the DNS record exists, the certificate is issued and the proxy serves the site.

Your DNS token never leaves the orchestrator. Agents get routes and certificates, nothing else.

## Features

**Domains.** Subdomain, server and port are enough. WebSocket, forced HTTPS, basic auth, IP lists, rate limits and headers are switches in the same dialog, and the proxy's own config format is there when you need it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/domains-dark.webp" />
  <img src="docs/media/domains-light.webp" width="880" alt="The Create domain dialog with subdomain immich, zone example.com, server docker-01 on the agent homelab and port 2283, in front of the domain list." />
</picture>

**Agents.** One agent per server. It runs its own Caddy process (Caddy 2.7 or newer, installed on the host; the Docker image includes it) or drives the nginx or Apache that is already installed, and agents installed with the install script can be upgraded from the dashboard.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.webp" />
  <img src="docs/media/agents-light.webp" width="880" alt="The Agents page with three agents: homelab, office and vps-fra. The homelab agent is online and lists its four servers and six active domains." />
</picture>

<table>
<tr>
<td width="50%" valign="top"><b>Certificates.</b> Issued centrally over DNS-01, renewed before they expire, pushed to the agent. You can also import or download them.</td>
<td width="50%" valign="top"><b>Activity.</b> Who changed what and what went wrong, readable and filterable. Alerts go to ntfy, Discord, Slack or a webhook.</td>
</tr>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/certificates-dark.webp" />
  <img src="docs/media/certificates-light.webp" alt="The Certificates page: ten certificates with state, expiry date and issuer." />
</picture>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/activity-dark.webp" />
  <img src="docs/media/activity-light.webp" alt="The Activity page: a list of events such as approved agents and created domains, with filters for problems, objects and time." />
</picture>
</td>
</tr>
</table>

**On the phone.** The dashboard works at phone width, so you can check on things from the couch.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/mobile-dark.webp" />
  <img src="docs/media/mobile-light.webp" width="880" alt="Three phone screens: the overview with three agents online, the domain list and the certificate list." />
</picture>

Also in the box: tunnel edges for servers without open ports (through Cloudflare Tunnel), dynamic DNS for servers behind a changing IP, failover to a second agent, maintenance mode and error pages of your own, server discovery from Proxmox VE, drift detection with a version history for every config, backend reachability checks, a check whether an agent's ports are open from outside, backup and restore in one command, a [CLI](wiki/cli.md) for most of what the dashboard does, and an opt-in MCP endpoint. The dashboard speaks English and German.

The screenshots come from the built-in dry-run sandbox (`make dev-sandbox`) with made-up names. That is why the certificate issuer reads "NurProxy dry-run"; a real install shows Let's Encrypt there.

## Already running nginx or Apache?

Keep it. The agent detects the installed proxy and offers to manage it: it writes its own `nurproxy-*.conf` files, tests and reloads the service, and leaves your hand-written vhosts alone. There is no second proxy in front and no port conflict. If someone edits a generated file on the host, the dashboard shows the diff and lets you accept or revert it. Guide: [Managing existing proxies](wiki/existing-proxies.md).

## DNS providers

| Provider | What it needs |
|---|---|
| Cloudflare | [API token](wiki/cloudflare-token.md) |
| deSEC | [API token](wiki/desec-token.md) |
| Hetzner DNS | [API token](wiki/hetzner-token.md) of the project that holds the zones |
| PowerDNS | [HTTP API and its key](wiki/powerdns.md) |
| BIND, Knot DNS and other servers that accept signed updates | [RFC 2136 with a TSIG key](wiki/rfc2136.md) |

## Limits

- **Other DNS providers are not supported.** The provider interface is a plugin point, so one can be added.
- **A public site needs open ports or a Cloudflare Tunnel.** Without a tunnel, visitors have to reach the agent on ports 80 and 443. Behind CGNAT, DS-Lite or a closed firewall the agent can be a [tunnel edge](wiki/cloudflare-tunnel.md) instead. That is the only tunnel type. It works for zones on Cloudflare in the account of the tunnel, Cloudflare sees the traffic unencrypted, and failover and wildcard domains do not work with it.
- **On the bare zone name** (`example.com` itself), only Cloudflare gets a CNAME. The other providers get A/AAAA records with the agent's addresses.
- **No Windows.** Use WSL2, a Linux VM or Docker. Agents on macOS and FreeBSD are experimental.

## Install

**Orchestrator**, on the host you log into:

```sh
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
  | sh -s -- orchestrator --port 8080
```

Open `http://your-server:8080`. The setup asks for the one-time setup token from the orchestrator's log or `/var/lib/nurproxy/setup-token` ([why](wiki/security.md#first-launch-the-setup-token)), then for the credentials of your [DNS provider](#dns-providers).

**Agent**, on each server that should serve traffic:

```sh
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
  | sh -s -- agent --orchestrator http://orchestrator-ip:8080 --fqdn edge1.example.com
```

The agent shows up in the dashboard for approval. The orchestrator URL has to be reachable from the agent's machine, not from your browser. The full walk-through is in [Getting started](wiki/getting-started.md).

<details>
<summary><b>Docker</b></summary>

```sh
# Orchestrator
docker run -d -p 8080:8080 -v nurproxy-data:/data ghcr.io/nurrobin/nurproxy

# Agent (host networking so Caddy can bind :80/:443)
docker run -d --network host \
  -v nurproxy-agent-data:/data \
  -e NP_ORCHESTRATOR=http://orchestrator-ip:8080 \
  -e NP_FQDN=edge1.example.com \
  ghcr.io/nurrobin/nurproxy-agent
```

Or [`deploy/docker-compose.yml`](deploy/docker-compose.yml): `docker compose -f deploy/docker-compose.yml up -d`.

</details>

<details>
<summary><b>Packages: deb, rpm, Homebrew, AUR, plain binary</b></summary>

```sh
sudo dpkg -i nurproxy_*_linux_amd64.deb      # Debian, Ubuntu (or nurproxy-agent_*.deb)
sudo rpm -i nurproxy-*.x86_64.rpm            # RHEL, Fedora
brew install NurRobin/tap/nurproxy           # macOS (or nurproxy-agent)
yay -S nurproxy-bin                          # Arch (or nurproxy-agent-bin)
```

Packages and tarballs are on the [releases page](https://github.com/NurRobin/NurProxy/releases/latest). The orchestrator package starts by itself. The agent package installs its service disabled; `sudo nurproxy-agent setup` asks for the orchestrator URL and the agent's FQDN and starts it. For updates through `apt` or `dnf`, add the signed repository from [nurrobin.github.io/NurProxy](https://nurrobin.github.io/NurProxy).

Without a package manager: unpack the tarball and run `./nurproxy --port 8080` or `./nurproxy-agent --orchestrator <URL> --fqdn <host.zone>`.

Remove a component with `sudo nurproxy uninstall` or `sudo nurproxy-agent uninstall` (`--purge` also deletes its data, but never that of named agent instances).

Nightly builds from `dev` for testing: the apt suite `nightly`, or `install.sh --channel nightly`. See [Nightly builds](wiki/nightly-builds.md).

</details>

| OS | amd64 | arm64 | armv7 | Notes |
|---|:---:|:---:|:---:|---|
| Linux | yes | yes | yes | systemd or OpenRC, `.deb` and `.rpm` |
| macOS | yes | yes | | launchd; agent experimental |
| FreeBSD | yes | yes | | rc.d, also OPNsense, pfSense, TrueNAS; agent experimental |

Both programs are single binaries without runtime dependencies. On my own setup (three agents, 46 domains) the orchestrator sits at about 35 MB of memory and an agent at 20 to 25 MB.

## Docs

| Topic | Page |
|---|---|
| First run, step by step | [Getting started](wiki/getting-started.md) |
| Domains and route settings | [Domains](wiki/domains.md) |
| Agents, upgrades, reachability | [Agents](wiki/agents.md) · [Upgrades](wiki/agent-upgrades.md) · [Reachability](wiki/agent-reachability.md) |
| nginx and Apache | [Existing proxies](wiki/existing-proxies.md) · [Permissions](wiki/existing-proxy-permissions.md) · [Agent instances](wiki/agent-instances.md) |
| Certificates: issue, import, adopt, download | [Certificates](wiki/certificates.md) |
| Connecting a DNS provider | [Cloudflare](wiki/cloudflare-token.md) · [deSEC](wiki/desec-token.md) · [Hetzner](wiki/hetzner-token.md) · [PowerDNS](wiki/powerdns.md) · [RFC 2136](wiki/rfc2136.md) |
| DNS modes and dynamic DNS | [DNS modes](wiki/dns-modes.md) |
| Servers without open ports | [Cloudflare Tunnel](wiki/cloudflare-tunnel.md) |
| Error pages and maintenance mode | [Error pages](wiki/error-pages.md) · [Maintenance](wiki/maintenance.md) |
| Servers and Proxmox discovery | [Servers](wiki/servers.md) · [Discovery](wiki/server-discovery.md) |
| Failover | [Failover](wiki/failover.md) |
| Alerts | [Notifications](wiki/notifications.md) |
| Command line and headless use | [CLI](wiki/cli.md) |
| Settings and environment | [Configuration](wiki/config.md) |
| Backup and restore | [Backup](wiki/backup.md) |
| What can reach what | [Security](wiki/security.md) |
| When something is stuck | [Troubleshooting](wiki/troubleshooting.md) · [Glossary](wiki/glossary.md) |

## Try it without touching anything

`make dev-sandbox` starts the orchestrator and agents in dry-run mode on your machine: the whole control plane runs, DNS and Let's Encrypt calls are simulated, nothing binds port 80 or 443 and nothing needs root. `AGENTS=3 make dev-sandbox` gives you a small fleet. Needs Go 1.26 and Node. Details in [CONTRIBUTING.md](CONTRIBUTING.md#sandbox--dry-run-mode).

## Contributing

Bug reports, DNS providers and proxy backends are welcome. Providers, proxy backends and notification formats are plugin points, so a new one does not touch the core. Setup and conventions: [CONTRIBUTING.md](CONTRIBUTING.md). Releases: [RELEASING.md](RELEASING.md).

## License

MIT ([LICENSE](LICENSE)). The stack: Go, SQLite without CGo, React and Tailwind for the dashboard, [lego](https://github.com/go-acme/lego) for ACME, Caddy as the built-in proxy.
