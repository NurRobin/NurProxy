# r/selfhosted

**Titel:** NurProxy 0.7: one dashboard that creates the DNS record, the Let's Encrypt cert and the reverse proxy config across several servers

**Text:**

I run services on a few servers. Every new service meant the same routine. Log into Cloudflare, create the record, SSH into the right server, write the nginx vhost, get a certificate, hope I didn't typo anything. That got old, so I built NurProxy.

It has two parts. The orchestrator is the dashboard and holds the Cloudflare token. An agent runs on every server that takes traffic. To put a service online I fill in subdomain, server and port. The orchestrator creates the DNS record, gets the certificate over DNS-01 and pushes route and cert to the agent, which configures the proxy.

Things I cared about:

- The DNS token stays on the orchestrator. Agents only get routes and certificates.
- Certificates come over DNS-01, so nothing needs port 80 for a challenge.
- The agent brings its own Caddy, or it manages the nginx or Apache that is already on the host. It writes its own conf files and leaves existing vhosts alone. My own three servers all run it on top of their existing nginx, 46 domains in total.
- If someone edits a generated file on the host, the dashboard shows the diff and I can accept or revert it.
- There is a dry-run sandbox (`make dev-sandbox`) that runs the whole thing locally with simulated DNS and ACME, if you want to click around before giving it a token.

0.7 adds a certificates page, a readable activity log, basic auth / IP lists / rate limits per domain, backend health checks, and notifications to ntfy, Discord and Slack.

What it does not do, so nobody wastes an evening:

- Cloudflare is the only DNS provider right now.
- No tunnel. The agent has to be reachable on 80/443 for a public site, so CGNAT setups are out until 0.8.
- No Windows.

Go, single binaries, SQLite, MIT. Orchestrator sits at about 35 MB of RAM here, an agent at 20 to 25 MB.

[OFFEN: Robin, ein Satz zur KI-Hilfe beim Bauen, falls die Regeln des Subs ihn verlangen. Vorschlag: "Yes, I used AI coding tools on this, the repo makes no secret of it. I review and run everything myself, it is what serves my own domains."]

Repo: https://github.com/NurRobin/NurProxy

If you try it and something is confusing or broken, I'd like to hear it. DNS providers are a plugin point, so if you need another one, tell me which.
