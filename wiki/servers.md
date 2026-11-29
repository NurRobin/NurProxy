# Servers

A **server** is a backend an agent forwards traffic to — a host such as `192.168.1.10` or `app.internal`. The port is not part of the server: each domain sets the port it proxies to, so one server can back several services. Domains then point at a server and a port, and the agent proxies the subdomain to it.

A server belongs to **one agent**: it is something that agent can reach. When two agents reach the same backend (for [failover](failover)), add it on both; they are two servers with the same address.

## Adding a server

Open **Servers** and click **Add server** (or **Add** on an agent's card). Pick the agent if you have more than one, and enter a name, the address (an IP address or hostname, without a port), and optional notes. The name is just a label for you; the address is what the agent connects to. The chips under the address field are the networks the agent sees; clicking one fills in the network part so you only type the host.

The form refuses an address with a port (`10.0.0.5:8080`) or a URL (`http://10.0.0.5/app`): enter only the host and put the port on the domain.

After adding, the confirmation offers **Create domain**, which opens the new-domain dialog with this server already picked.

## Editing a server

Click **Edit** on the server's row to change its name, address or notes. The agent cannot be changed; add the backend on the other agent instead. When the address changes, the dialog says how many domains follow it, and the agent gets the new routes right away: the domains, their certificates and DNS records stay as they are. This is the way to handle a VM that got a new IP.

## Which domains use a server

Each row shows **Used by N domains**; the count links to the domain list filtered to that server. Domains that only send a path route to the server, or keep it as a failover backup, are shown as **+N as route or backup** (hover for their names).

## Removing a server

**Remove** opens one dialog that says what goes with the server:

- **Not used:** the server is removed.
- **Used by domains or as a backup:** the dialog lists those domains. Confirming deletes the domains with the server (DNS record, certificate and proxy config are torn down cleanly) and takes the server off any backup lists. The row shows **Removing…** until the teardown is finished.
- **Target of a path route on another domain:** the server cannot be removed yet. The dialog names those domains (each one links to its settings); change or remove the routes there first.

The API answers the same three cases on `DELETE /api/v1/servers/{id}`: a plain delete of an unused server returns 200; otherwise it returns 409 with a `reason`:

| `reason` | Meaning | `?cascade=true` |
|---|---|---|
| `in_use` | Domains use the server as their upstream (`refs`, `domains`) or as a failover backup (`backup_refs`, `backup_domains`) | deletes those domains, drops the backup entries, then removes the server (202) |
| `path_routes` | Path routes on other domains point at it (`refs`) | refused with the same 409 |

`refs` and `backup_refs` are lists of `{ "id": <domain id>, "name": "<fqdn>" }`. `PUT /api/v1/servers/{id}` with `name`, `address` and/or `notes` edits a server.

## Suggestions from an existing nginx config

When an agent manages a host nginx (Existing mode), NurProxy reads that nginx config and lists the backends it already proxies to, under **"Suggested from this agent's nginx config"**. Each suggestion shows the address and the vhost `server_name`s that reference it.

This is read-only. Nothing is created automatically — you click **Add** on a suggestion, which prefills the form with the host and a name taken from the vhost, and you confirm. **Create domain** in the confirmation then carries the port from the nginx config into the new domain. A suggestion disappears once a server with that host exists.

The scan resolves both direct `proxy_pass http://host:port` targets and named `upstream { ... }` blocks. Targets that use variables (`proxy_pass $backend`) are skipped, because there is no fixed address to suggest.

## Importing from Proxmox VE

If your backends run as Proxmox VMs or containers, add the cluster under **Settings → Server discovery**, then use **Discover from Proxmox VE** at the top of **Servers**: pick the agent and the source, run the discovery and tick the machines to import (nothing is ticked at first). See [Server discovery](server-discovery).

See also: [Domains](domains), [Failover](failover), [Server discovery](server-discovery), [Managing existing proxies](existing-proxies).
