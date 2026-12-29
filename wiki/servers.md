# Servers

A **server** is a backend an agent forwards traffic to — a host such as `192.168.1.10` or `app.internal`. The port is not part of the server: each domain sets the port it proxies to, so one server can back several services. Domains then point at a server and a port, and the agent proxies the subdomain to it.

A server belongs to **one agent**: it is something that agent can reach. When two agents reach the same backend (for [failover](failover)), add it on both; they are two servers with the same address.

## Adding a server

Open **Servers** and click **Add server** (or **Add** on an agent's card). Pick the agent if you have more than one, and enter a name, the address (an IP address or hostname, without a port), and optional notes. The name is just a label for you; the address is what the agent connects to. **Detected networks** under the address field opens the networks the agent sees (private IPv4 LANs first); clicking one fills in the network part so you only type the host.

The form refuses an address with a port (`10.0.0.5:8080`) or a URL (`http://10.0.0.5/app`): enter only the host and put the port on the domain. If you paste a URL or `host:port`, the form keeps only the host and remembers the port for the domain step. It warns (without blocking) when another server on the same agent already has that address. A name must be unique per agent (case does not count): `POST /api/v1/agents/{id}/servers` and a rename through `PUT /api/v1/servers/{id}` answer 409 with `reason: "name_taken"` and the `server_id` that has the name.

After adding, the confirmation offers **Create domain**, which opens the new-domain dialog with this server already picked. Closing the dialog with Esc after typing something asks before it throws the input away.

When you came from the new-domain dialog (**+ New server…** in its server list), saving brings you back there with the new server picked. Cancelling brings you back too, with the subdomain, zone and port you had entered, just without a server.

## Editing a server

Click **Edit** on the server's row to change its name, address or notes. The agent cannot be changed; add the backend on the other agent instead. When the address changes, the dialog says how many domains follow it, and the agent gets the new routes right away: the domains, their certificates and DNS records stay as they are. This is the way to handle a VM that got a new IP. A name you leave as it is is never checked, so a duplicate name from an earlier import cannot block the edit; only a *new* name has to be free on the agent.

## Is the backend reachable

Every agent opens a TCP connection to each of its servers on every port in use (the port of a domain, a path route or a failover standby) about every 30 seconds, from the host the proxy runs on. Each row shows the result:

| Badge | Meaning |
|---|---|
| **Reachable** | Every port in use accepted the connection. |
| **:8080 unreachable · since 12:04** | The agent cannot connect to that port. Hover for the reason (*connection refused*, *timed out*, *no route to host*, *name does not resolve*). The row turns red, the Overview shows **1 backend unreachable** and the Servers entry in the navigation gets a badge. |
| **Unknown** | Nobody knows: the agent is older than this check (upgrade it), is offline or stopped reporting more than two minutes ago, or has not checked the server yet. Unknown is never shown as reachable. |
| *(no badge)* | Nothing sends traffic to the server, so there is no port to check. |

**Unreachable N** above the list keeps only the affected servers; `/servers?status=unreachable` opens the page that way. The check says whether a connection can be opened, not whether the application behind it answers correctly.

`GET /api/v1/agents/{id}/servers` returns the result per server as `probes`: a list of `{ "port", "ok", "since", "checked_at", "error" }`. The field is absent while the state is unknown and an empty list when nothing uses the server. The results travel in the agent's heartbeat (`backend_probes`); the heartbeat answer names what to check (`probe_targets`). An agent without the check sends no results and ignores the targets.

### Backend outages in the activity log

A backend that stays unreachable becomes an event on its server: `backend_down` after 60 seconds without a successful connection, `backend_recovered` once it has answered for 60 seconds again. Shorter interruptions (a container restart, a deploy) and a backend that flaps every few seconds write nothing. The entries read `10.0.0.5:9000 unreachable from edge1: dial tcp 10.0.0.5:9000: connect: connection refused` and `10.0.0.5:9000 reachable again from edge1 (down for 4m30s)`; `backend_down` counts as an error. Two servers with the same address each get their own entry.

They show up under **Activity** filtered to the server (the red backend badge and **History** in the edit dialog link there) and in the history of every domain served from that server and port (`GET /api/v1/audit-log?entity_type=domain&entity_id=<id>` includes them). Both are sent as [notifications](notifications) by default.

When a port is no longer in use (the domain was deleted or moved to another port) or the agent goes offline, an open outage is dropped without a "reachable again": nobody is checking it any more. After an orchestrator restart an outage that is still going on is not reported a second time.

In [dry-run](getting-started) the backends are made-up addresses, so the agent reports them as reachable instead of painting the sandbox red. Loopback addresses are really checked (start and stop a listener on `127.0.0.1` to see a server turn red and back), and `NP_DRY_RUN_PROBE_DOWN=10.0.0.5:9000,10.0.0.9` makes the agent report those targets as down.

## Which domains use a server

Each row shows **N domains**; the count links to the domain list filtered to that server. When some of them have a problem, the row turns red and says so, for example **5 domains · 1 error** (also *not served* when the agent or its proxy is down, and *limited*); that part links to the domain list filtered to the server and that status. A server with the same address on other agents shows **also on edge2**. From ten servers on, a search field filters by name, address or notes; while it filters, each agent's card says **1 of 15 servers**. Domains that only send a path route to the server, or keep it as a failover backup, are shown as **+N path route** / **+N as backup**; click it for the list, each entry opens that domain on its Path routes or Failover tab.

## Removing a server

**Remove** opens one dialog that says what goes with the server:

- **Not used:** the server is removed.
- **Used by domains:** the dialog lists those domains and offers to **move them to another server** first (nothing is picked at first, so you choose the target yourself; servers on the same agent are listed first, one with the same address is offered with one click, and moving to another agent changes the DNS record). The list shows each domain with the port it proxies to. Each domain keeps its port and settings and stays online; then the server is removed. If a domain cannot move, the server stays and the dialog says which one and why. The second choice, **Remove server and N domains**, deletes the domains with the server (DNS record, certificate and proxy config are torn down cleanly).
- **Used only as a backup:** the server is taken off those backup lists and removed.
- **Target of a path route on another domain:** the server cannot be removed yet. The dialog names those domains (each one opens its Path routes tab); change or remove the routes there first.

While a cascade delete runs, the row shows **Removing…**, also after a reload: `GET /api/v1/agents/{id}/servers` marks such a server with `"removing": true` until the reconciler has finished.

The API answers the same three cases on `DELETE /api/v1/servers/{id}`: a plain delete of an unused server returns 200; otherwise it returns 409 with a `reason`:

| `reason` | Meaning | `?cascade=true` |
|---|---|---|
| `in_use` | Domains use the server as their upstream (`refs`, `domains`) or as a failover backup (`backup_refs`, `backup_domains`) | deletes those domains, drops the backup entries, then removes the server (202) |
| `path_routes` | Path routes on other domains point at it (`refs`) | refused with the same 409 |

`refs` and `backup_refs` are lists of `{ "id": <domain id>, "name": "<fqdn>" }`. `PUT /api/v1/servers/{id}` with `name`, `address` and/or `notes` edits a server.

## Suggestions from an existing nginx config

When an agent manages a host nginx (Existing mode), NurProxy reads that nginx config and lists the backends it already proxies to, under **"Suggested from this agent's nginx config"**. Each suggestion shows the address and the vhost `server_name`s that reference it.

This is read-only. Nothing is created automatically — you click **Add** on a suggestion, which prefills the form with the host and a name taken from the vhost (`grafana.example.com` → `grafana`), and you confirm. **Create domain** in the confirmation then carries the port and that name as subdomain into the new domain.

Suggestions are kept per host and port. When a server with that host already exists, the suggestion turns into **Create domain** for the port on that server; it disappears once a domain uses that server and port.

The scan resolves both direct `proxy_pass http://host:port` targets and named `upstream { ... }` blocks. Targets that use variables (`proxy_pass $backend`) are skipped, because there is no fixed address to suggest.

## Importing from Proxmox VE

If your backends run as Proxmox VMs or containers, add the cluster under **Settings → Server discovery**, then use **Discover from Proxmox VE** at the top of **Servers**: pick the agent and the source, run the discovery and tick the machines to import (nothing is ticked at first). Each address is checked like in the add form before you import: a row with a port or URL turns red and Import stays off until it is fixed. Names are checked the same way: a name that a server on the agent already has, or that is used twice in the selection, marks its row red. The API enforces it too: `POST /api/v1/agents/{id}/servers/import` answers 409 with `reason: "name_taken"` and `conflicts` (one `{ "external_id", "name", "in_selection" }` per row), and imports nothing. A machine can be imported once per agent, so a failover agent gets its own server for the same VM. After the import, **Create domain** continues with the new server. See [Server discovery](server-discovery).

An imported server also shows what Proxmox last said about its machine: **VM stopped** (or **Container stopped**) next to the source badge when domains use the server, and, when the machine runs under another address than the server has, **in Proxmox: 192.168.10.30 · Apply**. `GET /api/v1/agents/{id}/servers` carries this as `discovery`: `{ "status", "addresses", "suggested_address", "seen_at" }`, see [Server discovery](server-discovery#what-an-imported-server-shows).

When a discovery source's last run failed, or its periodic run is long overdue, the Servers page says so above the list with **Run now** and a link to the source; the Overview counts it as **1 discovery source failing**.

See also: [Domains](domains), [Failover](failover), [Server discovery](server-discovery), [Managing existing proxies](existing-proxies).
