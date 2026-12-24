# DNS modes: Static vs DDNS

When you approve an agent, you choose how its DNS records get their IP address.

## Static

NurProxy points records at a fixed IP — the agent's current public IP at approval
time. Use this when the edge server has a **stable address**: a cloud VM, a
dedicated server, or anything with a static IP.

## DDNS (Dynamic DNS)

The agent reports its current public IP to the orchestrator on an interval, and
NurProxy updates the records whenever it changes. Use this when the address
**moves** — a home connection on a residential ISP, for example.

- **Interval** controls how often the agent checks in (30–600 seconds). Shorter
  means faster recovery after an IP change, at the cost of slightly more traffic.

## Which should I pick?

- Server in a data center or cloud → **Static**.
- Self-hosting at home / dynamic IP → **DDNS**.
- No open ports possible (CGNAT, DS-Lite, a firewall you don't control) →
  **Tunnel**, see [Cloudflare Tunnel](cloudflare-tunnel).

You can change the mode later from the **Agents** page.

## Address families (A, AAAA)

Each agent's anchor name gets an A record for its public IPv4 and an AAAA
record for its public IPv6. **Address families** on the agent pick which of
them NurProxy publishes:

- **IPv4 and IPv6** (default): every address the agent reports. A host without
  public IPv4 gets an anchor with only AAAA.
- **IPv4 only**: only the A record.
- **IPv6 only**: only the AAAA record. Pick this for IPv6-only hosts and for
  **DS-Lite** connections (common on German cable and fibre lines). There the
  IPv4 the agent sees is the provider's shared gateway, which never forwards
  visitors to your host; an A record on it only makes IPv4 visitors wait for a
  timeout.

With only AAAA, **visitors without IPv6 cannot reach the agent's domains**.
The dashboard says so on the agent and on each of its domains. To serve them
too, put the domains on an agent with public IPv4 or on a
[tunnel edge](cloudflare-tunnel).

When you deselect a family, NurProxy deletes the record it created for it.
A record it adopted (one that existed before) stays and is only noted in the
activity log. In DDNS mode, an agent that finds three times in a row, over about
a minute, that it has no address of a family any more has that record removed the
same way; a failed lookup never removes anything. An agent older than 0.8.0 looks
for IPv6 less often, so there it takes about an hour.
