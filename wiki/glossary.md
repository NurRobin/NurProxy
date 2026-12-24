# Glossary

Short definitions for the terms you'll see around NurProxy.

**Orchestrator** — this dashboard and its API. It stores your desired
configuration and tells agents what to do.

**Agent** — the NurProxy daemon on an edge server. It runs its own Caddy or
manages the host's nginx or Apache, and applies the config the orchestrator
sends. See [Agents](agents).

**Agent instance** — a second agent on a host that already runs one, with its
own name, user, orchestrator and root helper, sharing the host's nginx or
Apache (`nurproxy-agent@<name>`). See [Agent instances](agent-instances).

**Edge server** — the machine that actually receives and serves public traffic,
where an agent runs.

**Server (upstream)** — a backend address an agent proxies to, like
`192.168.1.10`. Domains point at a server + port.

**Zone** — a domain you control at your DNS provider, like `example.com`.
NurProxy creates subdomain records inside zones you grant it.

**FQDN** — Fully Qualified Domain Name: the complete address of a host, like
`edge1.example.com`. When you connect an agent, NurProxy creates an **A record**
at its FQDN pointing to the server's IP, and every domain (subdomain) you add for
that agent becomes a **CNAME** pointing back to the FQDN. Set a custom FQDN only
if you want a different anchor hostname than the server's own.

**Domain (in NurProxy)** — a subdomain proxied to a server, e.g. `app.example.com`.
See [Domains](domains).

**Provider**: a DNS service NurProxy talks to via API: Cloudflare,
deSEC, Hetzner, PowerDNS or any server that accepts [RFC 2136](rfc2136) updates.

**Approval / Adoption** — confirming a pending agent so NurProxy trusts and
manages it.

**DNS mode** — Static (fixed IP) or DDNS (agent updates its record as its IP
changes). See [DNS modes](dns-modes).

**Sync (reconciler)** — the background loop that keeps live DNS records and proxy
configs matching your desired settings. Its interval is set in **Settings → Sync**
(German UI: "Abgleich").

**MCP endpoint** — optional `/mcp` endpoint that lets AI tools manage NurProxy
with the admin API key. Off by default. See [Security](security#mcp-endpoint).

**Dashboard link** — the address alerts link back to (setting `dashboard_url`).
See [Notifications](notifications).

**Force HTTPS** — automatically redirect `http://` to `https://`.

**Orchestrator URL** — the address an agent uses to reach the orchestrator. Must be
reachable *from the agent's server*. See [Agent can't connect](agent-reachability).
