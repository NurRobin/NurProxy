# Agents

An **agent** is the NurProxy daemon running on one of your edge servers. It runs
its own Caddy or manages the host's nginx or Apache, and applies the proxy and
DNS configuration you set in this dashboard.

## Lifecycle

1. **Register** — after install, the agent contacts the orchestrator and appears
   as **Pending**. **Agents → Add agent** (or step 3 of the setup wizard, which
   shows the same panel) builds the install command and waits for it.
2. **Approve (adopt)** — you confirm the agent, give it a name (the first label
   of its hostname, e.g. `edge1`, is prefilled), pick its DNS zones (the zone that
   contains the hostname is preselected), and choose a [DNS mode](dns-modes). Approving means NurProxy now trusts this
   server and manages it. (Older wording called this "adoption".)
3. **Active** — the agent heartbeats regularly. If it stops, it goes **Offline**.

Reject a pending agent you don't recognize — only approve servers you installed.

## DNS anchor (FQDN)

Each agent has an **FQDN** — its anchor hostname. NurProxy creates an **A record**
at that name pointing to the server's IP. Every domain you add for the agent is
then a **CNAME** back to the FQDN, so if the server's address changes you only
update one record.

The FQDN **must be a hostname inside one of the agent's assigned zones** (e.g.
`edge1.example.com` when the zone is `example.com`). If it isn't — for example if
the agent registered with a bare hostname like `edge1.local` — NurProxy can't
create the A record, every CNAME pointing at it dangles, and the agent shows a
**DNS problem** explaining this. Set the anchor at **approval** time, or later via
**Edit** on the agent, to a name within an assigned zone. Changing it moves every
domain's CNAME to the new name; the dialog refuses a name another agent already
uses.

## Connection model

The agent **dials out** to the orchestrator and holds a connection open; the
orchestrator pushes configuration down it. This means the orchestrator never needs
to reach the agent — only the agent needs outbound access to the orchestrator, so
agents work behind NAT and firewalls. Liveness is judged by the agent's heartbeats,
not by reaching it inbound.

## Orchestrator behind a reverse proxy or VPN

The install command (**Agents → Add agent**) and the recovery helper's
bootstrap command contain the address the agent connects to
(`--orchestrator`). By default that is the address your browser has the
dashboard open at. That is wrong when agents reach the orchestrator another
way than you do, for example:

- you open the dashboard through a reverse proxy or SSO gateway, while agents
  connect to the orchestrator's own port (`http://10.0.0.2:8080`);
- you open it over a VPN or SSH tunnel (`http://localhost:8080`), while agents
  use a public name;
- agents sit in another network that only reaches a different name or address.

Set **Settings → Address for agents** to the address the agents should use:
`http://` or `https://`, a host name or IP and an optional port, no path. Every
install and bootstrap command is then prefilled with it; you can still change
it in the panel for a single agent. Leave the field empty to go back to the
dashboard's address. The setting does not move agents that are already
installed: their address is in their own config (`orchestrator` in
`agent.yaml`, or the `--orchestrator` flag).

Through the API: `PUT /api/v1/settings/agent_url` with `{"value": "https://proxy.example.com:8443"}`.

## Starting without the orchestrator

After every clean apply the agent stores the applied state in
`<data-dir>/state/last-applied.bin`. When the agent restarts and the
orchestrator is not reachable (VPN not up yet, orchestrator host down), it
starts its proxy with that state at once and connects in the background.
Domains keep answering with the certificates already on the host.

- The file holds routes, certificates without private keys, and the revision.
  It is encrypted and authenticated with a key derived from `cert.key`. This
  keeps other users and damaged files out; it does not protect against
  someone with the agent user's rights, who can read `cert.key` too.
- Deleting the file makes the next start wait for the orchestrator again, as
  before. A file written for another orchestrator URL or agent ID is ignored.
- Without the orchestrator the agent serves for as long as it takes. It logs
  a warning every 24 hours. Changes made in the dashboard meanwhile reach the
  agent when it reconnects; the agent page then says how long it served alone
  (activity log: "Served without orchestrator").
- An agent that was deleted or rejected meanwhile learns it from the
  orchestrator's first answer, deletes the file and stops serving the routes.
- In existing mode the agent changes nothing in the nginx or Apache config
  before it reaches the orchestrator; the host proxy keeps serving its files.

## Tunnel edge (Cloudflare Tunnel)

An agent behind CGNAT or without open ports can serve as a tunnel edge: it
runs `cloudflared`, which connects out to Cloudflare (port 7844), and
Cloudflare sends the visitors through that connection. Nothing has to be
opened on the host.

- The agent needs `cloudflared`. The agent Docker image ships it. On other
  installs, install it from Cloudflare
  (<https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/>);
  the agent looks it up on `PATH`, or takes the path from
  `-cloudflared-binary`, `NP_CLOUDFLARED_BINARY` or `cloudflared_binary:` in
  `agent.yaml`. It checks once at start: restart the agent after installing
  it. Only an agent that found cloudflared can become a tunnel edge.
- The orchestrator sends the tunnel to the agent over its stream. The agent
  starts `cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:<port> run`
  as its own user. The connector token goes to cloudflared only in the
  environment variable `TUNNEL_TOKEN`, never on the command line, and is
  masked in cloudflared's log lines, which appear in the agent log with the
  prefix `cloudflared:`. Other `TUNNEL_*` variables of the agent's
  environment are not passed on.
- A connector that cannot start or exits is started again after 5 s, then
  with a growing pause up to 2 minutes. Every 15 s the agent asks
  cloudflared how many connections to Cloudflare are up: 4 is
  **connected**, fewer **degraded**, none **down** (a fresh start counts as
  **starting** for 30 s). The heartbeat carries this state, the connection
  count, the cloudflared version and the last error.
- The agent keeps the tunnel in `<data-dir>/state/tunnel.bin`, encrypted
  like the stored state, so after a restart cloudflared comes back without
  the orchestrator. The same limit applies: someone with the agent user's
  rights can read the token. When the orchestrator withdraws the tunnel, or
  answers that the agent is no longer adopted, the agent stops cloudflared
  and deletes the file.
- `NP_AGENT_FEATURES_DISABLE=tunnel_cloudflared` keeps an agent from
  announcing or running a tunnel.

In dry-run the connector is simulated: no process, no network. With
`NP_DRY_RUN_TUNNEL_FAIL=3` its first three starts fail before it connects,
with `NP_DRY_RUN_TUNNEL_FAIL=down` it starts but never connects.

## Reachability from outside

Whether visitors can reach an edge on 80 and 443 is checked from outside, per
address family. Another agent does it when one sits in a different network
(another public IPv4 address, another IPv6 /64); otherwise the orchestrator
does. The result names where it was checked from. A peer's view also counts
when the orchestrator runs in the edge's own network or behind a reverse
proxy, where its own check says little.

An agent checks other agents only when the orchestrator asks, only the address
the orchestrator names and only if it is public, only on 80 and 443, with one
short request per port and no redirects, at most two checks at once and six per
minute. To keep an agent out of this, set `no_reach_prober: true` in
`agent.yaml` (or `NP_NO_REACH_PROBER=true`) and restart it.

### Check through an external service

**Check from outside via check-host.net** in the same section asks a public
check service to open a TCP connection to the agent's public address on 80
and 443. It only runs when you press the button and confirm; nothing runs it
on a schedule. The service sees the edge's public IP and the two ports, and
nothing else: no names, no domains. The orchestrator sends the request, not
your browser, and only for an address that is public (no private or CGNAT
address).

- check-host.net checks **IPv4 only**. The IPv6 address is not sent; its rows
  say "does not check IPv6".
- It is a plain TCP check: "open" means something accepted the connection,
  not that NurProxy answered. A success from outside still counts in full, so
  it outweighs a hairpin result from the orchestrator.
- An unreachable verdict needs at least two of the service's nodes to fail
  with none connecting; otherwise the row stays unknown.
- One check per agent per minute and ten per ten minutes overall. The result
  stays until the next external check; it is dropped when the agent's
  address changes, and the regular checks leave it alone.
- `NP_REACH_EXTERNAL=false` on the orchestrator removes the button and the
  endpoint (`POST /api/v1/agents/{id}/reachability/external`). A dry-run
  orchestrator simulates the result and never calls the service.

## Health and errors

An agent reports its own health on every heartbeat. If something is wrong but the
agent itself is alive — most commonly its embedded Caddy can't bind ports 80/443
because another service (nginx, Apache) already holds them — the agent **stays
connected** and its detail page shows **Proxy not running** in red: its domains
are listed as **Not served**, the error is said in plain words, and for a port
conflict it offers the command that names the program holding the port
(`sudo ss -ltnp 'sport = :443'`).

A stopped built-in proxy does not stay down: the agent starts it again by
itself, first after 10 seconds, then with a growing pause up to one minute, and
puts the routes back once it runs. The callout shows **Retrying · attempt 3 ·
next in 20 s**. **Restart proxy now** skips the wait (and restarts a running
proxy); the SSH commands stay available under *Fix by hand*. An agent that has
not reported its [instance](agent-instances) gets a command that lists the agent
services on the host instead of a restart command. The agent also retries
when the Caddy process exits later, or when Caddy is installed after the agent
was started without it.

`POST /api/v1/agents/{id}/proxy/restart` sends that request down the agent's
stream and answers `202`. It answers `409` with a `reason` when it cannot:
`not_builtin` (the agent manages an existing proxy; restart that service on
the host), `agent_disconnected` (no open stream) or `unsupported` (the agent is
older than the feature). `GET /api/v1/agents` reports `proxy_retry`
(`attempts`, `next_at`, `last_error`) while an agent is retrying, and
`features` with what the agent announced (`backend_probes`, `proxy_restart`).
Both come from the last heartbeat and are dropped two minutes after it. The
request is logged as `proxy_restart`.

To try it in dry-run, start an agent with `NP_DRY_RUN_PROXY_FAIL=3`: its
simulated proxy starts stopped and the first three start attempts fail.

Open **error** or **critical** findings under **Diagnosis & recovery**
also turn an agent red (**N issues**, linking to the recovery section).
`GET /api/v1/agents` reports them per agent as `open_issues`.

The list has filter chips for **Offline**, **Problems**, **Limited** (named
**Changes not applied** when that is the only reason) and **Outdated**; `/agents?status=offline|error|degraded|outdated` opens the list
filtered with the worst matching agent selected. `/agents?agent=<name, hostname
or id>` opens one agent and stays in the address bar while it is selected.

## Logs without SSH

A built-in agent writes its own log and its Caddy's output to rotating files
under its data dir (`<data-dir>/logs/nurproxy-agent.log` and
`<data-dir>/logs/caddy.log`, 5 MiB each, three old generations kept). Both are
added to the agent's tail allowlist and reported with its detection, so the
**Agent log** / **Proxy log** buttons on the agent page (and next to an agent
problem, a rolled-back upgrade or a failed repair) tail them live. An agent in
existing mode shows its host proxy's error log behind **Proxy log**. The tail
runs only while the viewer is open and travels over the agent's own outbound
connection. An offline agent cannot be tailed; use the `journalctl` command the
offline notice shows.

## Several agents on one host

One edge server can run more than one agent, for example when a private
orchestrator and a company orchestrator share the host's nginx or Apache. The
second agent is a named instance. You set it up with
`sudo nurproxy-agent setup --instance <name>`, and it runs as
`nurproxy-agent@<name>`. Each orchestrator sees only its own agent. See
[Agent instances](agent-instances).

## Version and upgrades

The agent reports its version on every heartbeat. When it is older than the
orchestrator it is marked **outdated**, and you can upgrade it from its detail
page or upgrade all outdated agents in one rollout. This needs a one-time
`sudo nurproxy-agent self-update-enable` on the host and is refused for package,
Homebrew and container installs, and for named instances, which the package
manager upgrades. See [Agent upgrades](agent-upgrades).

## Servers (upstreams)

Each agent has one or more **servers**: backend addresses it proxies to, like
`192.168.1.10`. Domains point at a server + port. Add servers from the agent's
expanded row.

## Deleting an agent

**Edit → Delete agent** opens one dialog that names everything that goes with
it: the number of servers and the list of domains (their DNS records and
certificates are removed too). Type the agent's name to confirm. The dialog also
shows what to do on the host afterwards: the uninstall command for the default
agent, the commands that stop a named instance, or, when the agent has not
reported which of the two it is, how to list the agent services on the host. An
agent has not reported it when it runs an older version or has not connected
since the orchestrator started.

Remove the service from the host:

- **Named instance** (`nurproxy-agent@<name>`): follow [Removing an
  instance](agent-instances#removing-an-instance). Do not run `uninstall`. It
  removes the default agent.
- **Default agent:**

```bash
sudo nurproxy-agent uninstall --purge
```

`--purge` deletes the default agent's own data in `/var/lib/nurproxy-agent`.
The data of named instances, and anything else in that directory, stays. The
command lists what it keeps.

## Troubleshooting

- Agent never appears → [Agent can't connect](agent-reachability).
- Service of an agent installed without a package fails right after setup
  (`226/NAMESPACE` or `permission denied` in `journalctl -u nurproxy-agent`) →
  versions before 0.8.0 wrote a unit that needs a directory only the packages
  create. Update the binary and run the same `sudo nurproxy-agent setup` or
  `install` command again; it repairs the unit and the directory.
- Agent went **Offline** → its heartbeats stopped arriving. Check the server is up
  and can still reach the orchestrator (outbound).
- Agent shows **Proxy not running** → read the message on its detail page and open
  **Proxy log**. A port conflict means ports 80/443 are taken on the edge server;
  the page shows the `ss` command that names the program. Free the ports (or
  switch the agent to [existing mode](existing-proxies)) and the agent recovers on
  its own.
- **DNS problem** about the FQDN → the anchor isn't inside an assigned zone; fix it
  via **Edit** (see [DNS anchor](#dns-anchor-fqdn)).
