# Hacker News (Show HN)

**Titel:** Show HN: NurProxy, one form for DNS record, Let's Encrypt cert and reverse proxy

**URL:** https://github.com/NurRobin/NurProxy

**Erster Kommentar:**

I run services on a few servers. Putting a new one online meant a DNS record at Cloudflare, a vhost on the right machine and a certificate, by hand, every time. NurProxy does those three things from one form.

How it is built: an orchestrator (Go, SQLite, dashboard embedded in the binary) holds the DNS credentials and issues certificates centrally over DNS-01 with lego. An agent on each edge server opens a connection to the orchestrator, receives routes and certificates over that stream and configures the local proxy. The agent ships with Caddy, or it manages an nginx or Apache that is already installed by writing its own conf files and running the proxy's test and reload commands with narrowly scoped privileges. DNS credentials never reach an agent.

A few decisions that might be interesting here:

- Subdomains are CNAMEs to the agent's own A record. A changed home IP is one record update.
- Generated configs are versioned. The agent checksums what is on disk, and an edit made on the host shows up as a diff that I accept or revert, instead of being silently overwritten.
- There is a dry-run mode that runs the full control plane with simulated DNS and ACME and an in-memory proxy. The end-to-end tests use it, and so do the README screenshots.
- For hosts that already have certificates, the agent reports what certbot or acme.sh left on disk and I can adopt one instead of ordering a duplicate.

Limits: Cloudflare is the only DNS provider today (the interface is small, more can be added). There is no tunnel, so an agent has to be reachable on 80/443 for a public site; that is planned for 0.8. No Windows. It is also a one-person project that I use for my own 46 domains, so expect rough edges outside the paths I use myself.

[OFFEN: Robin, HN fragt bei so einem Repo nach KI. Vorschlag: "I used AI coding tools heavily and the repo shows it (CLAUDE.md is checked in). The design decisions and the reviewing are mine, and it runs my own domains."]

Happy to answer questions, especially about the agent protocol and the existing-proxy mode.
