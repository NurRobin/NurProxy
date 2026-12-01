# r/homelab

**Titel:** I got tired of DNS panel + SSH + nginx config + certbot for every new service, so I built one dashboard for it

**Text:**

[OFFEN: Robin, ein Satz zu deinem Setup, den nur du schreiben kannst.] Whenever I spin up something new, it needs a subdomain, a certificate and a proxy entry on the right machine. Four places to touch for one service.

NurProxy turns that into one form: subdomain, which server, which port. It creates the Cloudflare record, gets a Let's Encrypt certificate over DNS-01 and configures the reverse proxy on the machine I picked. A small agent runs on each of those machines, the dashboard runs wherever you like.

Homelab-specific bits:

- Dynamic DNS is built in. Each agent keeps its own A record current and all subdomains CNAME to it, so an IP change at home touches one record.
- It can read the VMs and containers from Proxmox VE and offer them as servers, so I don't type IPs.
- If a machine already runs nginx or Apache, the agent manages that one. Otherwise it uses its own Caddy.
- Agents check whether their backends answer and tell me (ntfy, Discord, Slack or a webhook) when one stays down.
- It is light: about 35 MB of RAM for the dashboard part and 20 to 25 MB per agent on my machines. Runs on arm64 and armv7 too.

Limits you should know before trying: Cloudflare is the only DNS provider so far, and there is no tunnel yet, so the agent has to be reachable from outside on 80/443 for public sites. If you are behind CGNAT, that part has to wait for 0.8.

[OFFEN: Robin, bei Bedarf der Satz zur KI-Hilfe aus dem r/selfhosted-Entwurf.]

MIT, Go, no account anywhere: https://github.com/NurRobin/NurProxy

Screenshots are in the README. They come from the built-in sandbox with made-up names.
