# Cloudflare Tunnel (tunnel edges)

An agent behind CGNAT, DS-Lite or a firewall you can't open has no public
address visitors could reach. As a **tunnel edge** it doesn't need one: the
agent runs `cloudflared`, which keeps an outbound connection to Cloudflare, and
visitors reach its domains through that tunnel. No port is opened on the agent.

## How it works

1. You add a **tunnel access** in **Settings → Tunnel accesses**: a Cloudflare
   account ID and an API token of its own.
2. In the agent's settings you set **Anchor mode** to **Tunnel** and pick the
   access.
3. NurProxy creates a tunnel in that Cloudflare account, sends its connector
   token to the agent, and the agent starts `cloudflared`.
4. Each domain of the agent gets a **proxied CNAME** on
   `<tunnel-id>.cfargotunnel.com`, written by the zone's DNS provider. The
   tunnel forwards the name to the agent's local proxy.
5. The agent no longer has anchor records (A/AAAA); NurProxy removes the ones
   it created.

The agent's detail page shows the tunnel's state, the number of connections,
the connector version and, when it fails, why. A tunnel that stays down for a
minute is written to the activity log as **tunnel down** and sent as a
notification; **tunnel recovered** follows when it is back.

While the tunnel is down, visitors reach none of the agent's domains. The
Overview, the badge at **Agents**, the browser tab and the wallboard count it as
**tunnel down**, and the domains show **Not served** with that reason.

## The token

The tunnel access needs its own token, not the DNS provider's: it can create
and delete tunnels. Create it under **My Profile → API Tokens → Create Token →
Custom token** with:

- **Account → Cloudflare Tunnel → Edit**
- **Zone → Zone → Read**
- **Account resources:** the account whose ID you enter
- **Zone resources:** the zones whose domains run through the tunnel (or all
  zones of the account)

The DNS records themselves are still written by the zone's DNS provider in
NurProxy, so that token keeps **Zone → DNS → Edit** as described in
[Cloudflare API token](cloudflare-token).

**Test** in the dialog checks the token against Cloudflare and names a
missing permission. The token is stored encrypted and never shown again.

## Same account, Cloudflare zones only

Cloudflare routes `cfargotunnel.com` only for records in a zone of the
**same Cloudflare account** as the tunnel. So every domain on a tunnel edge
must be in a Cloudflare zone of the tunnel access's account. NurProxy checks
this before an agent becomes a tunnel edge and before a domain is created on
one, and refuses with the reason:

- *Zone in another Cloudflare account* — use a tunnel access for the account
  that holds the zone, or serve the domain from an agent with open ports.
- *Not a Cloudflare zone* — the zone is at another DNS provider; it has to
  move to Cloudflare first.
- *Must be proxied* — a domain set to DNS only (grey cloud) cannot run through
  a tunnel. Leave the Cloudflare proxy setting unset or on.

## Subdomain levels

Cloudflare's free Universal SSL certificate covers the zone and **one** level
below it: `app.example.com` works, `app.team.example.com` does not. For deeper
names visitors get a certificate error unless the zone has an **Advanced
Certificate** for them. NurProxy warns about such names but does not refuse
them.

## Installing cloudflared

The agent only offers the tunnel when it finds `cloudflared`. If it doesn't,
the dashboard says **cloudflared missing** on the agent.

- **Docker:** the agent image already contains it.
- **Debian/Ubuntu, RHEL/Fedora:** install the `cloudflared` package from
  Cloudflare's repository (pkg.cloudflare.com), or download the binary from
  Cloudflare's GitHub releases into `/usr/local/bin`.
- Somewhere else: point the agent at it with `-cloudflared-binary`
  (`NP_CLOUDFLARED_BINARY`, `cloudflared_binary` in the config file).

Restart the agent afterwards. It picks up the tunnel by itself. You do not run
`cloudflared` as a service yourself; the agent starts, watches and restarts it
and passes the token only through the environment.

The agent needs **outbound** access to Cloudflare on **port 7844** (UDP, or TCP
as a fallback). Nothing inbound.

## What changes for visitors

- **TLS ends at Cloudflare.** Cloudflare sees the traffic unencrypted before it
  forwards it through the tunnel. On the agent, `cloudflared` hands the request
  to the local proxy over HTTPS, so the domain still gets its certificate from
  NurProxy and Force HTTPS works as before.
- **Error page:** when the tunnel itself is down, Cloudflare shows its own
  error page (1016 or 1033). NurProxy's custom error page only appears while
  the tunnel is up and a backend fails.
- **Visitor address:** the agent takes it from `CF-Connecting-IP`, trusted only
  from the local connector, so IP lists, rate limits and logs see the visitor.
  That needs Caddy 2.7 or newer, nginx with the realip module, or Apache with
  `mod_remoteip`. Without it the dashboard warns that the backend sees
  Cloudflare's address.

## Limits

- **Ports:** the tunnel forwards to the agent's proxy on `https://localhost:443`
  (or `http://localhost:80` for a domain with TLS off). An agent whose proxy
  listens on other ports cannot be a tunnel edge.
- **Force HTTPS** needs TLS on the domain; with TLS off the redirect would loop.
- **No wildcard domains** and **no failover** with tunnel edges yet. Remove a
  domain's backup servers before its agent becomes a tunnel edge.
- **One tunnel per agent.** To move an agent to another tunnel access, switch
  it to Static or DDNS first (its tunnel is deleted), then back to Tunnel with
  the new access.
- **Changing accounts:** don't change the account ID of a tunnel access while
  it carries tunnels. Switch its agents to Static or DDNS, change or replace
  the access, then switch them back. A tunnel access can only be deleted once
  no agent uses it.

## Switching back

Set the anchor mode to **Static** or **DDNS**. NurProxy writes the anchor
records again, points the domains back at the anchor and then deletes the
tunnel at Cloudflare, so its connector token stops working. From then on the
agent needs open ports 80 and 443 again.

As long as a domain's record still points at the tunnel, for example because the
DNS token was rejected, the tunnel and its connector stay, so the domain keeps
working. The reason is in the activity log (`tunnel_error`), and NurProxy tries
again on every sync. IP allow and block lists and rate limits keep seeing the
visitors' real addresses during that time, whether they come through the tunnel
or directly.
