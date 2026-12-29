# Changelog

All notable changes to NurProxy are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.0] - 2026-12-29

### Upgrade notes

- **Take a backup before upgrading** (`nurproxy backup`). The orchestrator
  runs migrations 42 to 57 on its first start (49 to 57 when it comes from
  0.7.0-rc.2). They cannot be undone: going back to an older release needs
  the backup from before the upgrade. An orchestrator 0.7.0-rc.2 refuses to
  start on the migrated database. A 0.6.0 does not have that check and
  starts, but finds no API key any more (they moved to a new table); do not
  run it on the migrated database.
  - 42: certificates get `cert_status`, the outcome of the last issuance or
    renewal.
  - 43: a machine found by server discovery can be imported once per agent
    instead of once overall.
  - 44: `keep_imported` marks an uploaded or adopted certificate that
    NurProxy must not replace with Let's Encrypt.
  - 45: named API keys. The existing key is moved into the new table under
    the name `default` and keeps working.
  - 46: the unused `notifiers` table is dropped.
  - 47: discovery sources get `last_result_at`.
  - 48: one-time activity log cleanup (see below).
  - 49: agents get `anchor_families` (default `both`).
  - 50: `domain_error_pages` holds a domain's own error page.
  - 51: new table `agent_reachability` (results of the reachability check).
  - 52: new tables `tunnel_providers` (tunnel accesses) and `agent_tunnels`
    (the tunnel of a tunnel edge).
  - 53: agents get `cert_dir` and `instance`, as reported in the heartbeat.
  - 54: domains get their maintenance state; new table
    `domain_maintenance_pages`.
  - 55: new table `domain_apex_records` (address records of apex domains).
  - 56: agents, domains and queued anchor deletions keep the content NurProxy
    last wrote to their DNS record (`dns_record_content`,
    `dns_record_content6`, `content`).
  - 57: new table `agent_anchor_seen` (a static agent's address as last read
    at the DNS provider).
- **Back up the recovery key too.** `nurproxy backup` before 0.8.0 leaves out
  `recovery-authority.key`, so the backup you take before upgrading does not
  contain it, and neither does any older archive. If an agent uses the root
  helper, copy that file from the orchestrator's data directory to a safe
  place as well, and take a new backup after the upgrade. Without the key the
  root helpers refuse every change from a restored orchestrator. If it is
  already lost, see "Backup without the recovery key" on the wiki page
  "Backup & restore".
- **Linked subdirectories of `/var/lib/nurproxy-agent` stop the deb and rpm
  upgrade.** If `state`, `helper`, `helper-staging`, `certs`, `auth`,
  `errorpages` or `instances` in there is a symlink or not a directory, the
  package's postinstall script fails with `NurProxy refuses <path>` before it
  stops the running agent. Replace a link with a real directory or a bind
  mount before upgrading. `/var/lib/nurproxy-agent` itself is not checked.
- **More than one agent on a host: one config directory each.** This concerns
  agents that manage an existing nginx or Apache. An agent without an
  instance name is refused on a directory below `/etc/nginx/nurproxy-NAME`,
  `/etc/apache2/nurproxy-NAME` or `/etc/httpd/nurproxy-NAME`, and so is the
  second of two agents that share a directory of your own choice. A refused
  agent no longer manages the proxy after the upgrade; its health status says
  why. Before upgrading, give each agent its own `NP_PROXY_CONFIG_DIR`. An
  agent that uses a `nurproxy-NAME` directory needs `NP_INSTANCE=NAME` and a
  data dir of its own, or another directory.
- **Built-in Caddy behind an outbound proxy:** Caddy no longer uses the proxy
  variables in the agent's environment (see Changed). If Caddy on such an
  edge obtains certificates itself and reaches the ACME server only through
  the proxy, switch those domains to central TLS before upgrading. Otherwise
  their certificates can no longer be issued or renewed.
- **First-run setup always needs the setup token**, in the dashboard, for
  `POST /api/v1/auth/setup` and for `nurproxy auth setup`, also on
  `localhost`. The orchestrator prints the token in its log and writes it to
  `<data-dir>/setup-token`; `nurproxy auth setup` on the host reads that file
  itself. Without the token the request is refused with 403
  `setup_token_required` (`setup_token_invalid` for a wrong one,
  `setup_token_unavailable` when the orchestrator could not create one).
  Installations that are already set up are not affected.
- **The activity log is pruned.** Five minutes after the first start, and
  then once a day, entries older than 90 days are deleted, except security
  events (setup, password changes and resets, API keys, sign-out of all
  sessions, changes of the retention) and the newest entry each object's name
  and each backend's state is read from. Each run that deletes something
  records how many entries it removed. To keep everything, set
  `audit_retention_days` to 0 before upgrading
  (`PUT /api/v1/settings/audit_retention_days` with `{"value":"0"}`, which
  0.6.0 already accepts), or right after the start under Settings → Activity
  log. Independent of that setting, migration 48 deletes once, whatever
  their age, every "managed apply" grant and success entry (not only routine
  ones), repeated "config could not be applied" entries down to the first and
  last per config and error text, and all but the newest 32 root helper apply
  records per agent. If more than half of a database larger than 16 MB is then
  free, the orchestrator rebuilds the file once at start (needs free disk
  space of about the database size; in a test with 400 000 entries it took
  well under a second and shrank 85 MB to 9 MB).
- **Upgrade the orchestrator before the agents.** It then pushes changed
  configuration only (see Changed). To start carefully, set
  `route_resync_interval` to 300 and raise it later; 0 restores the push on
  every cycle. The setting can already be stored on 0.6.0 through the API
  before upgrading.
- **Root helper:** `systemctl status nurproxy-agent-helper.service` shows the
  helper as inactive most of the time now; that is expected, the socket unit
  stays active. `"idle_exit_seconds": 0` in
  `/etc/nurproxy-agent/root-helper.json` keeps the old behaviour. Remove the
  field again before an agent goes back to 0.6.0, by hand or by a self-update
  rollback: the 0.6.0 helper rejects the file and does not start.
- **Going back to an agent package before 0.8.0** (deb, rpm) needs
  preparation. The older package moves `instances/` and `errorpages/` from
  `/var/lib/nurproxy-agent` into the default agent's `state/` directory, or
  stops with a "state migration collision" and leaves the agent stopped when
  they are already there from an earlier downgrade. With named instances, turn
  off their nginx or Apache includes first, or the proxy's config test fails
  for the whole host. Follow "Going back to an older agent package" on the wiki
  page "Nightly builds". The next upgrade to 0.8.0 or newer removes empty
  leftovers from `state/` and moves the rest to
  `/var/backups/nurproxy-agent/downgrade.XXXXXX`.
- **Some configs get one new version** when their agent is upgraded, without
  any action. On the built-in Caddy these are the domains with an HTTPS
  backend, a body size limit or a rate limit, and hosts with a wildcard, dash
  or underscore in their name. On nginx these are hosts of that kind with a
  rate limit. Domains set to *Proxied* get one on every proxy that can use the
  real visitor address (see Fixed). In a manual Caddy config only a route `@id`
  that an older version generated for a host with a wildcard, dash or
  underscore is replaced; an `@id` you chose yourself stays.
- **HTTPS backends behind the built-in Caddy get the visitor's `Host`** once
  the agent is upgraded. With Caddy 2.11 or newer they got the backend's own
  address until now. If a backend relies on that, set a `Host` request header
  on the domain; it wins.
- **Apache wildcard domains use a new file name**, for example
  `nurproxy-~997_wildcard.example.com.conf`, so that they load after the
  agent's other domains. If you have a virtual host of your own for a name
  below the wildcard, its file name must sort before `nurproxy-~`. With the
  root helper, a manual wildcard config from an older version can keep its old
  file, which still loads before the other domains; reset the domain to its
  settings to move it. An agent on which a wildcard domain or a `/0` range
  blocked every change applies the waiting changes after the upgrade.
- **Agents that are not approved yet** can only ask for their status, report
  address and version, and use what recovery and `nurproxy-agent apply` need.
  Any other agent request gets 403 until you approve the agent. Agents from
  0.6.0 on register and are approved as before.
- Webhooks with the default event selection now get more events: agent offline
  or online again, failover, failed agent upgrades, issued certificates, DNS
  and route push failures, config drift, proxy stopped or running again,
  backend not reachable or reachable again, edge not reachable from outside,
  tunnel down or up again, and configuration too large to send or sent again.
  A selection you chose yourself is not changed.
- Building from source needs Go 1.26.
- **Agent settings in the environment now take effect.** `NP_API_PORT`,
  `NP_DATA_DIR`, `NP_API_BIND` and the matching `agent.yaml` keys used to be
  overridden by the default of the command-line flag, even when the flag was
  not passed. An agent whose environment names a data dir other than the one
  it ran from, without `--data-dir` on the command line, now uses that dir;
  the packaged unit, `nurproxy-agent setup`, `install` and the Docker image
  all pass `--data-dir`, so they are not affected. If the identity is only
  in `/var/lib/nurproxy-agent`, the agent logs a warning at start.

### Added

- The orchestrator can listen on chosen addresses only: `NP_LISTEN` (or
  `-listen`) takes a comma-separated list such as
  `127.0.0.1,100.64.0.5` or `10.0.0.1:9000`; without it the orchestrator
  listens on every address as before. An address that is not on the host yet
  (a VPN interface coming up later) is retried for `NP_LISTEN_WAIT` (default
  2 minutes), then the start fails with an error naming it. There is no
  fallback to all addresses. See the wiki page "Security notes".
- Several agents on one host: a named agent instance runs next to the default
  agent and shares the host's nginx or Apache, for example for a second
  operator with an orchestrator of their own. On a host with the deb or rpm
  package, `sudo nurproxy-agent setup --instance NAME` sets one up: system
  user and group `nurproxy-NAME`, directories, the include line in the main
  nginx or Apache config (with a backup, undone when the config test fails),
  a free API port from 8781 (`--api-port`) and the service
  `nurproxy-agent@NAME`. A second run with the same input changes nothing.
  - Names: `NP_INSTANCE`, `--instance` or `instance` in `agent.yaml`;
    `helper` and `locks` are reserved. Without a name nothing changes.
  - Data: `/var/lib/nurproxy-agent/instances/NAME/state`. A named instance
    refuses to start with the default agent's data dir.
  - Config dir: its own one, `/etc/nginx/nurproxy-NAME/conf.d`,
    `/etc/apache2/nurproxy-NAME` or `/etc/httpd/nurproxy-NAME/conf.d`. It
    looks for upstreams and certificates only there, not in `conf.d`, the
    main config file, certbot or acme.sh, and refuses a switch to another
    directory.
  - Root helper: `setup` does not set it up. After the agent is approved, run
    `sudo nurproxy-agent helper-bootstrap --instance NAME --orchestrator <URL>
    --proxy-kind nginx|apache`; it sets up a separate one, bound to the
    instance's paths. It can apply configs, reload the proxy and repair the
    instance's own service sandbox and staging access. Package installation,
    firewall and proxy start or restart stay with the default agent's helper.
  - Packages ship the units `nurproxy-agent@.service`,
    `nurproxy-agent-helper@.socket` and `nurproxy-agent-helper@.service`. An
    upgrade restarts the instances that were running; if one fails, the
    others still start and the package script reports the error at the end.
    Removing the package stops and disables all of them.
  - An instance from `setup --instance` needs no permission commands: the
    dashboard shows the root helper command instead, or both ways when it
    cannot tell how the instance was set up. For an agent set up by hand, the
    commands in the dashboard and from `nurproxy-agent apply` use the
    instance's group, directory and `/etc/sudoers.d/nurproxy-agent-NAME`. The
    dashboard shows no commands
    when the agent's user, instance and directory do not match, or when it
    cannot tell the instance, for example an older agent that runs as a user
    other than `nurproxy`.
  - `nurproxy-agent apply <CODE> --instance NAME` applies a change to the
    instance. `nurproxy-agent uninstall --purge` never removes an instance's
    data. When you delete an agent, the dashboard shows the commands for that
    instance, or only how to list the agent services on the host when the
    agent has not reported whether it is an instance.
  - The wiki pages "Agent instances" and "Moving a hand-built agent" describe
    the setup and the move of a second agent set up by hand.
- Protection against two agents on the same nginx or Apache config directory:
  an agent locks the directory it manages in `/run/nurproxy-agent-locks`. The
  default directories belong to the default agent and `nurproxy-NAME`
  directories to that instance; any other agent is refused there. For any
  other directory the second agent is refused. The refusal is shown in the
  health status. An agent on its own directory always starts and only shows a
  warning when the lock is taken, so two agents without an instance name on
  the default directory are reported, not stopped. The packages create the
  lock directory and the group `nurproxy-locks` for it; an agent installed
  with `install.sh` has neither and only logs a warning that it cannot detect
  a second agent.
- Maintenance mode per domain (domain dialog → General): visitors get 503 with
  a maintenance page instead of the backend, for every path and method. An
  optional end time switches it off again and is sent as `Retry-After`;
  addresses or ranges in the allow list (up to 512) still reach the backend.
  The page is NurProxy's standard one or the domain's own HTML up to 64 KiB,
  which counts toward the limits for pages per agent. The IP block and allow
  lists and Force HTTPS still come first. It works on built-in Caddy, nginx
  and Apache (`mod_rewrite`) with agents from this release; older agents and
  raw configs keep forwarding visitors, and the dialog names those agents.
  Also `nurproxy domain maintenance <id>` (`--on`, `--off`, `--for`,
  `--until`, `--allow`, `--page-file`),
  `GET`/`PUT /api/v1/domains/{id}/maintenance` and the MCP tool
  `set_domain_maintenance`, whose changes reach the agents with the next
  reconcile cycle. See the wiki page "Maintenance mode".
- Apex domains (the bare zone name) on DNS providers without CNAME flattening:
  on RFC 2136, Hetzner, deSEC and PowerDNS they get A and AAAA records with
  the agent's addresses instead of a CNAME. The records follow a failover and
  the address of an agent in DDNS mode. With an agent in static mode they copy
  the agent's own address record at the provider, also across a failover and
  back. When the agent reports another address, they keep that one and the
  activity log says so (`dns_address_held`); switch the agent to DDNS if its
  address can change. If only the IPv4 or only the IPv6 address is unknown, the
  other one still moves on a failover and the domain's DNS error names the
  missing one. Records NurProxy did not write are never replaced without a
  DNS takeover. An apex domain on a tunnel edge is still refused, and an apex
  domain cannot have the same name as an agent (409). Domain responses and
  `nurproxy domain get` show the records (`apex_records`).
- Certificate export as a ZIP with `cert.pem`, `chain.pem` and
  `fullchain.pem`, and `privkey.pem` on request: buttons in the dashboard,
  `nurproxy cert export <host> --zip [--private-key] [--out FILE]` and
  `POST /api/v1/domains/{id}/certificate/export`. Each export is written to
  the activity log.
- Outbound proxy: `install.sh`, `nurproxy install`, `nurproxy-agent install`
  and `nurproxy-agent setup` take `--proxy <URL>` and write `HTTPS_PROXY`,
  `HTTP_PROXY` and `NO_PROXY=localhost,127.0.0.1,::1` to the service's
  environment, so the orchestrator connection, updates, DNS provider and ACME
  calls use the proxy. Add hosts on your own network that should be reached
  directly to `NO_PROXY` by hand. `--proxy -` reads the URL from stdin, and
  `install.sh` also takes it from `NP_PROXY`; both keep a password out of the
  process list. A URL with a user name or password is accepted with systemd
  only.
- Address for agents (Settings, `agent_url`): the address agents use to reach
  the orchestrator. The install and helper setup commands in the dashboard
  contain it instead of the address in the browser, which agents often cannot
  reach behind a reverse proxy or VPN.
- Dashboard live: `GET /api/v1/events` is a Server-Sent Events stream of
  change hints (`{"topic":"domain","id":"12"}`, topics `domain`, `agent`,
  `server`, `artifact`, `cert`, `recovery`, `attention`, `audit`). The
  orchestrator sends one when the state of a domain, agent, certificate or
  config artifact changes in the database, when an agent's stream opens or
  closes and for every activity log entry. A hint carries no data; the
  dashboard reloads through the usual endpoints. All tabs of a browser
  share one stream (one tab holds it and relays to the others), so open
  tabs do not use up the six connections per host of HTTP/1.1. Pages listen and reload
  within 200 ms; while the stream is up their poll slows to 60 s, and once
  it has been gone for 5 s they poll at their old pace again. A stream that
  falls behind gets `resync` and the page reloads everything. Same auth as
  every dashboard read (session cookie or API key, never an agent token), at
  most 4 streams per session or key (429 beyond), 256 in total. Logout,
  logout everywhere, a password change or revoking the key ends its streams
  at once; an expired session is noticed at the next keepalive (every 20 s).
  The stream sends `X-Accel-Buffering: no` and keepalive comments, so nginx
  and other reverse proxies pass it through unbuffered; a proxy read timeout
  must be longer than 20 s. No migration.
- Cloudflare Tunnel edges: an agent can receive its traffic through a
  Cloudflare Tunnel instead of a public address, so ports 80 and 443 do not
  have to be reachable from outside. See the wiki page "Cloudflare Tunnel".
  - Setup: add a tunnel access under Settings, then choose tunnel mode in the
    agent dialog. The access has its own token, kept apart from the DNS
    providers and stored encrypted, with the permissions Account · Cloudflare
    Tunnel · Edit and Zone · Zone · Read; a missing one is named
    (`tunnel_permission`). The agent page shows the connector state.
  - Agent: it needs `cloudflared`, found through `PATH`,
    `--cloudflared-binary`, `NP_CLOUDFLARED_BINARY` or `cloudflared_binary` in
    `agent.yaml`. The agent Docker image ships cloudflared 2026.11.2; on other
    installs it has to be installed separately. The agent starts cloudflared
    itself, restarts it after a failure (after 5 s, doubling up to 2 minutes)
    and also brings it back after a restart without the orchestrator. The
    connector token is stored encrypted, passed to cloudflared only in its
    environment and masked in its log output.
  - DNS: the domains' CNAMEs point at the tunnel (`<id>.cfargotunnel.com`) and
    are always proxied. The agent's own A/AAAA records are deleted after the
    rename grace period, once no domain record points at them; switching back
    takes them back if they are still there.
  - Leaving tunnel mode: the tunnel and its connector stay until no domain
    record points at the tunnel any more, for example while the DNS provider
    refuses the change, so the domains keep working. The reason is in the
    activity log (`tunnel_error`).
  - Traffic: the tunnel forwards to the local proxy on
    `https://localhost:443`, which serves the domain's own certificate, or on
    `http://localhost:80` for a domain with TLS off. A non-default Caddy port
    is not supported. The visitor address is taken from `CF-Connecting-IP`,
    trusted from loopback only; the dashboard warns when the agent cannot use
    the real visitor IP for a proxied domain.
  - Limits: a domain the tunnel cannot route is refused with 409 and a reason
    code, and the dashboard explains the fix: `tunnel_zone_not_in_account`
    (Cloudflare only routes zones of the tunnel's own account),
    `tunnel_zone_provider_unsupported`, `tunnel_proxied_required` (domain set
    to DNS only), `tunnel_force_https_without_tls`,
    `tunnel_wildcard_unsupported` and `tunnel_failover_unsupported` (no
    failover between tunnel edges and other edges). The MCP domain tools apply
    the same checks. A name more than one level below the zone is allowed with
    the warning `tunnel_multilevel_subdomain` (Cloudflare's Universal SSL does
    not cover it). Tunnel edges are skipped by the reachability check.
  - Events: `tunnel_down` and `tunnel_recovered` are written to the activity
    log after the state held for a minute and are notified by default. While a
    tunnel is down, the overview, the badge at Agents, the browser tab and the
    wallboard show it, and the agent's domains are marked "Not served".
  - API: `/api/v1/tunnel-providers` (list, create, get, update, delete,
    `/test`, `/types`) never returns the token. An access that still carries
    agent tunnels cannot be deleted (409 `tunnel_provider_in_use`) or moved to
    another account (409 `tunnel_provider_account_in_use`); a new token for
    the same account is fine. `PUT /api/v1/agents/{id}/tunnel` with
    `{"tunnel_provider_id": ...}` makes an adopted agent a tunnel edge, `GET`
    shows the tunnel and its state (also in `GET /api/v1/agents`), `DELETE`
    (`?dns_mode=static|ddns`) switches back; `PUT /api/v1/agents/{id}` cannot
    switch `dns_mode` to or from `tunnel` (409 `tunnel_mode_endpoint`).
    Deleting an agent deletes its tunnel at Cloudflare first; if that is
    refused, the agent is kept (502 `tunnel_delete_failed`), because its
    connector token would keep working.
  - Dry-run: `NP_TUNNEL_DRY_RUN` (on with `NP_DRY_RUN`) simulates every tunnel
    call, and `/api/v1/health` reports `tunnel_dry_run`.
    `NP_DRY_RUN_FAIL=tunnel_account` and `NP_DRY_RUN_TUNNEL_FAIL=<n>|down`
    (agent) simulate failures. The development sandbox seeds a tunnel edge
    (`TUNNEL=0` disables it).
- Offline start: an agent keeps the last desired state it applied cleanly
  in `<data-dir>/state/last-applied.bin` and, after a restart, serves it
  before it reaches the orchestrator. Until now the built-in Caddy only
  started after the orchestrator confirmed the adoption, so a reboot of the
  edge without the orchestrator took every domain down. The file holds no
  private keys (they stay in the cert store) and is encrypted and
  authenticated with AES-256-GCM under a key derived from the agent's
  `cert.key` (mode 0600, replaced atomically). A missing, damaged or foreign
  file (other key, agent ID or orchestrator URL, other format version) means
  the old start: wait for the orchestrator. On reconnect the agent names the
  stored revision, so an unchanged state is not pushed again. If the
  orchestrator answers that the agent is pending (it was deleted or rejected
  and registered anew), the agent deletes the file and clears the built-in
  Caddy's routes. An existing-mode agent changes nothing in the host proxy's
  config before the orchestrator is reached; nginx or Apache keep serving
  their files. The agent warns in its log every 24 hours without the
  orchestrator. The first heartbeat after an offline start carries
  `offline_start` (start time, seconds served alone); the orchestrator
  audits `agent_served_offline` and the agent page shows the notice for
  seven days (memory only, no migration). Agents announce `offline_start`;
  `NP_AGENT_FEATURES_DISABLE=offline_start` turns it off.
- Reachability check of each edge from outside: the orchestrator tries
  every agent's reported address on 80 and 443, IPv4 and IPv6 separately,
  after adoption, after an address change, on request and every 6 hours.
  Each family and port is `reachable`, `unreachable` or `unknown`, with a
  cause (carrier-grade NAT, DS-Lite, connection refused, timeout, another
  device answering) and the point it was checked from ("orchestrator").
  The built-in Caddy answers a one-time value under
  `/.well-known/nurproxy-probe/` for 75 seconds; an existing nginx or
  Apache is not touched, there the certificate of an active central-TLS
  domain proves who answered. When the agent's heartbeat comes from a
  private address the orchestrator sits in the same network, so a failure
  counts as unknown and a success only as probable. The check only dials
  the agent's own public address on 80/443 and follows no redirects; it
  never changes a domain's status. A confirmed failure writes
  `edge_unreachable` (in the default webhook events, at most every 6 hours
  per agent). New endpoints `GET /api/v1/agents/{id}/reachability` and
  `POST /api/v1/agents/{id}/reachability/check`; agents from this release
  announce `reach_probe`, older ones are checked by TCP and TLS only. The
  sandbox simulates outcomes with `NP_DRY_RUN_REACH=v4:down,v6:up`.
- Reachability check from another agent: when an agent with another public
  IPv4 address (or another IPv6 /64) is connected, it checks the edge instead
  of the orchestrator, per family, and the result names that agent as the
  point it was checked from. Its view also counts where the orchestrator sits
  in the edge's network or behind a reverse proxy. The orchestrator checks
  itself when no agent qualifies, when the agent does not report within 30
  seconds, and for every port the agent left unknown. A peer cannot fake a
  success: it only knows a digest of the one-time value and has to send the
  value back. On the agent the checks are bounded: only the address the
  orchestrator names and only if it is public, only 80/443, no redirects,
  256 bytes of answer, two runs at once and six per minute. Agents from this
  release announce `reach_prober`; `no_reach_prober: true` in `agent.yaml`
  (or `NP_NO_REACH_PROBER=true`) turns it off. New agent endpoint
  `POST /api/v1/agents/{id}/reach/report`.
- Reachability check through an external service, only on request: the
  agent page has a "Check from outside via check-host.net" button that asks
  for confirmation first ("the service sees the public IP and ports 80/443
  of this edge"). The orchestrator asks check-host.net for a TCP connection
  to the agent's public IPv4 address on 80 and 443 and stores the result as
  its own vantage point (`external:check-host`). check-host.net does not
  check IPv6; those rows say so and the address is not sent. A private or
  CGNAT address is never sent. Limits: one check per agent per minute, ten
  per ten minutes overall, 45 seconds per check, 64 KiB per answer. The
  regular checks keep this result; an address change drops it.
  `NP_REACH_EXTERNAL=false` switches it off; a dry-run orchestrator only
  simulates it. New endpoint `POST /api/v1/agents/{id}/reachability/external`;
  `GET .../reachability` adds `external` and `external_checking`.
- Dashboard: the agent page shows the outside check per family and port,
  from which point it ran and when, with the likely cause in plain words
  and the next step (CGNAT: IPv6 or a tunnel edge; DS-Lite: publish AAAA
  only, with a link to the address families; refused: port forwarding or
  the proxy not listening; timeout: firewall; another device answering:
  the router's own web interface; hairpin: only partly meaningful), and a
  "Check now" button. Domains on an agent the check did not reach get a
  small chip ("Not reachable over IPv4"); their status stays as it is.
  `GET .../reachability` reports `checking` only while a check runs or
  starts within 30 seconds, no longer during the two minutes until the
  confirmation check after a failure.
- IPv6-only and DS-Lite edges: an agent without public IPv4 now gets an
  anchor with only AAAA instead of none. Per agent, the address families
  (`both`, `v4`, `v6`) are selectable in the dashboard, API
  (`anchor_families`) and CLI (`--anchor-families`); `v6` keeps the A record
  off a DS-Lite gateway address. The dashboard warns on the agent and on each
  of its domains that visitors without IPv6 cannot reach them. A deselected
  family's own record is deleted; in DDNS mode an address the agent finds gone
  in three checks in a row, over about a minute (`ip_state`), is forgotten and
  its record removed. Older agents send no `ip_state` and keep the previous
  behavior.
- Custom error page instead of the proxy's bare 502, 503 or 504 when a
  domain's backend is down or too slow (Settings → Error page): NurProxy's
  own page (static, light and dark, no scripts or external resources) or
  your own HTML up to 64 KiB. It applies to every domain on built-in Caddy,
  nginx and Apache; a 5xx the backend sends itself passes through unchanged,
  and raw configs stay as they are. Restoring an older nginx or Apache config
  version leaves out its error page and maintenance parts, which a manual
  config cannot carry; the history keeps them. Agents store the page as a file
  and the proxy config only names its path, so placeholders in the HTML are
  never expanded. Each page is stored once (`errorpage-<sha256>.html`) and
  shared by all domains: the built-in Caddy keeps it in `errorpages-caddy/` in
  the agent's data dir, the root helper in a root-owned `errorpages/` directory
  beside `auth/`, and nginx or Apache without the helper in a
  `nurproxy-errorpages/` subdirectory of the config dir, which agents before
  this release ignore, so downgrading an agent does not read the page as a
  vhost. On nginx (`internal`) and Apache (404 rule) the page URL cannot be
  requested directly; on Apache the page needs `mod_headers` and
  `mod_rewrite`. Only agents from this release get the page; older ones are
  listed in the settings card. New endpoints
  `GET`/`PUT /api/v1/settings/error-page`.
- Own error page per domain (domain dialog → Advanced): it replaces the
  global page for that domain, also when the global page is off. Same
  limits (static HTML, 64 KiB, UTF-8); domains with the same page share one
  file. One agent holds at most 1 MiB of distinct pages, and at most 3.5 MiB
  as sent (1.75 MiB for nginx and Apache with the root helper). Each `<`, `>`
  and `&` takes six bytes there, so pages with a lot of markup can reach the
  second limit first. A page that would cross a limit is refused (409),
  and a domain whose page no longer fits (e.g. after a move) shows the global
  page. Domain responses carry only size and digest (`error_page`), the audit
  too. New endpoints `GET`/`PUT`/`DELETE /api/v1/domains/{id}/error-page`
  (`{"html": null}` removes the page).
- **DNS provider framework.** Each provider describes its settings, the
  permissions its credentials need and what it can do (`GET
  /api/v1/providers/types`). The dashboard builds the provider form, the
  permission hint and the zone step from that description; a provider that
  cannot list its zones gets a field to type zone names in. A domain on the
  zone apex gets address records on providers without CNAME flattening (only
  Cloudflare has it, see above). Zones entered by name are checked with a test
  write before they are saved. A zone of the same name at another account,
  server or provider is added as its own zone; when a zone stays with a
  provider that already has it, the dashboard and the CLI say which one. The
  wiki page "Command-line interface" describes how to move a zone to another
  provider. Editing a provider keeps secret fields that are left empty. Where a
  record's ID changes with its content (RFC 2136, Hetzner, deSEC, PowerDNS),
  NurProxy looks the new ID up after an update, so DDNS anchors and failover
  CNAMEs stay managed. There it only deletes a record that still holds what it
  wrote itself; when it cannot tell, the record stays and the activity log
  names it. Cloudflare works as before. In DNS
  dry-run a "Fake DNS (sandbox)" provider with these limits is available.
- **RFC 2136 DNS provider** for BIND, PowerDNS, Knot, Technitium and other
  servers that take TSIG-signed dynamic updates: A, AAAA, CNAME and TXT
  records, DNS-01 for certificates, zones entered by name. Reads with plain
  queries, no zone transfer needed. A domain or agent beside a wildcard record
  gets a record of its own. Below the zone apex, a DNS takeover lists and
  deletes every record type at the name, MX, CAA and SRV included. It changes
  nothing when the key may only write A, AAAA, CNAME and TXT and another type
  is in the way, or when the server holds a record there that it does not
  return to queries, such as PowerDNS `ALIAS`. The TSIG secret is stored
  encrypted and never returned or logged. Setup for BIND and PowerDNS in the
  wiki page "RFC 2136 DNS servers".
- **PowerDNS as DNS provider** through the HTTP API of the Authoritative
  Server, with API URL, API key and an optional server ID. Zones are listed;
  A, AAAA, CNAME and TXT are written, and certificates are issued over DNS-01.
  NurProxy changes only its own values in a record set. The API key covers
  every zone of the server. A redirect from the API address is an error, so
  the key is not sent elsewhere. Wiki page "PowerDNS (HTTP API)".
- **deSEC as DNS provider.** Connects with one API token, lists the account's
  domains and writes A, AAAA, CNAME and TXT records (including DNS-01) into
  deSEC's record sets. Records get at least the domain's minimum TTL (usually
  3600 s), also DDNS anchors and failover records, which the provider form
  explains. deSEC's rate limits are respected: writes on one domain are spaced,
  a short `429 Retry-After` is waited out, a longer one is shown as an error.
  Until then NurProxy stops writing to that domain, or stops asking the
  account when the limit was hit while reading. To stay within the 2000 requests
  per day, unchanged records are read less often: with 4 records each is
  checked about every 6 minutes, with 40 about every hour, so a change made at
  deSEC itself is noticed later. NurProxy's own changes and Retry on a domain
  take effect at once. While deSEC is down it is asked about once a minute;
  when only writes fail, waiting changes are tried again after at most 10
  minutes.
  Guide: wiki page "deSEC API token".
- **Hetzner DNS provider.** Zones in the Hetzner Console are managed through
  the Hetzner Cloud API (`api.hetzner.cloud`) with a Read & Write project
  token: zones are listed, A, AAAA, CNAME and TXT are written, and
  certificates are issued over DNS-01. The old `dns.hetzner.com` API was shut
  down by Hetzner and is not supported. TTLs below 60 s are raised to 60 s.
  Unchanged records use at most half of Hetzner's hourly request limit; from
  about 30 records on, each is checked less often than on every sync.
  Wiki page "Hetzner DNS API token".
- Connection state per agent: `GET /api/v1/agents` reports
  `connection{stream_connected, since, last_ack_at, reconnects_24h, family,
  via_proxy}` (additive). The agent detail shows it in one line with the
  rest behind "Details", and the dashboard warns when an agent's heartbeats
  arrive but its stream has been down for a minute. Reconnects are counted
  in memory, so after an orchestrator restart they count from the start.
  "Via proxy" is display only; rate limits still key on the peer address.
- An agent whose configuration is too large to send (over 4 MiB with routes,
  certificates and error pages) is reported. It keeps what it runs but gets no
  changes and no renewed certificates until the configuration is smaller. The
  dashboard shows "Changes not applied" with the sizes, `GET /api/v1/agents`
  returns `config_too_large`, and `config_push_failed` and
  `config_push_recovered` are written to the activity log and notified by
  default.
- `nurproxy provider zones <id> --available` lists the zones the provider's
  credentials can manage, with their IDs.
- Nightly builds from `dev`: when `dev` has new commits and green CI, a
  nightly workflow tags `vX.Y.0-nightly.<date>.<run>` (next minor) and the
  release workflow publishes it as a signed GitHub pre-release without
  container images. The apt repository gets a `nightly` suite (all releases
  plus the newest nightly), `install.sh` gets `--channel nightly`, and only the
  last 7 nightlies are kept. Stable channels are unchanged. See the wiki page
  "Nightly builds".
- Setup token for first-run setup (see Upgrade notes); `nurproxy auth setup`
  takes it from `--setup-token`, `NP_SETUP_TOKEN` or the token file.
- Access control per domain in the dashboard and API: basic auth with
  bcrypt-hashed passwords, IP allow and block lists, a per-client rate limit,
  and upstream timeouts.
- Certificates page: every certificate with expiry and state, renewal on
  demand, download of the chain (and of the private key) via
  `GET /api/v1/domains/{id}/certificate/download`, and "keep" for an
  uploaded certificate (`PUT /api/v1/domains/{id}/certificate/keep`).
  `nurproxy cert list`, `cert renew <host> [--replace]`, `cert download`,
  `cert keep` and `cert reissue-staging` do the same from the CLI.
- Activity page: the audit log in readable form, filterable by object and
  problems. `GET /api/v1/audit` takes `entity_type`, `result`, `since` and
  `until`, and `nurproxy audit` (`--problems`, `--entity`, `--since`) shows it
  on the command line.
- Backend reachability: agents check their servers' backends over TCP; the
  Servers page shows the result per row and filters by it. A backend that
  stays unreachable for 60 seconds is an event on its server
  (`backend_down`), and `backend_recovered` follows once it has answered for
  60 seconds. Short interruptions write nothing. Both appear in the history
  of the domains served from that backend and are sent as notifications by
  default, as is the built-in proxy stopping (`caddy_state`).
- The agent restarts a stopped built-in Caddy by itself;
  `POST /api/v1/agents/{id}/proxy/restart` (and a button) restarts it on
  request.
- `POST /api/v1/domains/{id}/retry` retries a domain in error right away.
- Agent and proxy logs can be read in the dashboard for the log paths the
  agent reported.
- Notifications in the formats ntfy, Discord and Slack besides generic JSON,
  with a test button (`POST /api/v1/notifications/webhook/test`).
  `GET /api/v1/notifications/webhook` returns `last_delivery` (time, the
  receiver's answer, lost events), `/api/v1/health` gets
  `checks.notifications`, and the activity log gets one entry when delivery
  starts failing and one when it works again.
- Named API keys: `GET/POST /api/v1/api-keys`,
  `DELETE /api/v1/api-keys/{id}`, `nurproxy apikey list`,
  `apikey create --name <name>` and `apikey revoke <name>`.
  `"replace": true` gives an existing key a new secret in one step.
- `nurproxy config list|show|history|rollback|accept|overwrite|reset` for the
  versioned proxy configs, and `nurproxy settings list|get|set` for the
  settings the dashboard can change (`-` reads a value from stdin).
- `nurproxy auth reset-password` sets a new admin password on the
  orchestrator host; `--password-stdin` reads it from stdin.
- A machine found by Proxmox discovery can be imported as a server on
  several agents. Imported servers carry `discovery` in
  `GET /api/v1/agents/{id}/servers` (run state and addresses from the last
  successful run); sources return that run's `warnings` and `last_result_at`.
- `GET /api/v1/dns/cleanups` lists the old DNS records queued for deletion
  with type, name, attempts and the provider's error.
- `GET /api/v1/system` returns the data directory and `setting_defaults`,
  the built-in defaults of the offline timeout, session lifetime and failover
  timings.
- `POST /api/v1/agents/{id}/detect` asks a connected agent to detect its
  proxy again now.
- Activity log retention: `audit_retention_days` (default 90, 7 to 3650, 0
  keeps everything); Settings → Activity log offers 30, 90, 180, 365 days or
  unlimited.
- `nurproxy db vacuum` gives the space of deleted rows back to the file
  system.
- `NP_PPROF_ADDR` starts a Go pprof endpoint on the orchestrator or the
  agent. Off by default, loopback addresses only; any other address stops the
  process at startup. Every local user of the host can read it.
- `/metrics` also reports the orchestrator's Go runtime and process values
  (`go_*`, `process_*`).
- `PPROF=1 make dev-sandbox` and `scripts/footprint/` for measuring CPU,
  memory and request mix of a sandbox or a real host.

### Changed

- Failover switches when it is due (the active agent's heartbeat has run out,
  a failback delay or a settle period has ended) instead of at the next
  reconcile cycle, which could add up to 60 s. A domain whose agents were all
  down recovers within seconds of the first heartbeat.
- The built-in Caddy no longer inherits `HTTP_PROXY`, `HTTPS_PROXY` and the
  other proxy variables from the agent's environment: requests to backends and
  Caddy's own ACME requests always connect directly, and the agent logs which
  variables it removed. If Caddy on an edge needs the proxy for ACME, use
  central TLS for those domains (see Upgrade notes). Public address detection
  and calls from the orchestrator to agents also ignore the variables.
- `install.sh` installs stable releases without `api.github.com`; only
  github.com and its download hosts must be reachable (`--channel nightly`
  still asks the API). A failed download names the cause (DNS, proxy,
  timeout, TLS, HTTP status), and `--version` accepts `0.8.0` as well as
  `v0.8.0`.
- The container images are based on Alpine 3.23 instead of 3.20, which is out
  of support. The Caddy in the agent image moves from 2.7.6 to 2.11.4.
- `nurproxy agent list` and `agent status` show the proxy mode and its state,
  for example `built-in (running)` or `nginx (ok)`. Agents that manage an
  existing proxy were always listed with `no`. Scripts that read the PROXY
  column need to be adapted.
- A new agent reaches "adopted" right after the operator approves it: it
  waits for the decision with a status long-poll (`GET
  /api/v1/agents/{id}/status?wait=25`, woken on adopt, reject and delete)
  instead of asking every 5 s. Against an older orchestrator it falls back to
  the 5 s poll. Registration no longer waits for the public address lookups:
  IPv4 and IPv6 run in parallel for at most 300 ms, and an address found later
  is reported by one heartbeat while the agent is pending (its status stays
  pending). An agent the orchestrator already knows skips registration and
  the lookups on start. The approve dialog shows "Determining IP" until the
  address is there.
- An agent that reconnects its stream sends the revision it applied cleanly
  (`Last-Event-ID`). When that is the current desired state, the orchestrator
  skips the connect push, so an orchestrator restart no longer pushes every
  agent. Older agents and older orchestrators keep the push as before.
- DDNS follows an address change within seconds: when the orchestrator sees
  a DDNS agent's heartbeat come from another public address, it asks the agent
  (stream event `ip_refresh`) to look its address up again; a DDNS agent the
  orchestrator cannot see from a public address (same LAN, VPN, reverse proxy)
  is told to look it up every 60 s instead of every 5 min
  (`ip_refresh_seconds`). A heartbeat that changes the address updates the
  anchor record at once instead of at the next cycle. Anchors of DDNS agents
  and CNAMEs of domains with failover backups get a TTL of 60 s; existing
  records are patched to it. Older agents and orchestrators ignore the new
  event and field. The dry-run agent can read its public addresses from a
  file (`NP_DRY_RUN_PUBLIC_IP_FILE`).
- Deleting a domain tears it down at once: its DNS record and its row are
  gone within seconds instead of after the next reconcile cycle (up to 60 s).
  The cycle still retries a teardown step that failed.
- New validations: `PUT /api/v1/settings/{key}` answers 400 for a setting it
  does not know; a server address with a port is refused with 400; a server
  name must be unique per agent (409); a domain port of 0 or above 65535 is
  refused with 400; restoring a config version that is already
  live answers 409 `already_current`; adding a zone without its ID is refused
  with 400 when the DNS provider does not list a zone of that name; a text such as `"10MB"` as `max_size` in a
  manual Caddy config, which Caddy does not accept, is refused.
- `nurproxy-agent uninstall --purge` deletes only what the default agent
  and its root helper store in the data directory, and lists what stays.
  Before, it deleted the whole directory.
- `sudo nurproxy-agent apply` finds the data directory of the installed service
  and continues as the user that owns it, not as root. `--data-dir` is only
  needed for a directory of your own choice. In a container that runs as root
  it stays root.
- `POST /api/v1/auth/logout` ends only the current session;
  `POST /api/v1/auth/logout-all` ends every session.
- MCP and `/metrics` accept any named API key, not only the single key.
- MCP domain tools no longer return basic auth hashes.
- SQLite runs with `synchronous=NORMAL` and the orchestrator checkpoints the
  write-ahead log every 10 seconds and right after security-relevant writes
  (passwords, keys, tokens, certificates, providers). After a power failure
  the last routine writes of those 10 seconds can be missing; the database
  stays consistent.
- The dashboard is served precompressed (brotli, gzip) with long-lived
  caching for hashed assets, split into chunks that load per page, and API
  responses of 1 kB and more are gzipped with an ETag. The Agents page polls
  zones and domains every 30 seconds instead of every 5.
- The orchestrator builds each agent's configuration from one snapshot,
  bundles changes for 200 ms (at most 1 s) into one push, keeps at most one
  push without ACK open, and writes an ACK or heartbeat in one transaction.
- The orchestrator no longer sends every agent its full configuration on
  every reconcile cycle. An agent reports which version it applied and
  whether certificate or config files went missing; it is sent its
  configuration when that differs, when something changed, while one of its
  domains is not active, and otherwise every `route_resync_interval` seconds
  (default 1800, API/CLI only; 0 restores the push on every cycle). A failure
  that repeats unchanged is retried after 1, 2, 4, 8 and then 15 minutes.
  Agents without the feature are pushed every cycle as before.
- Agents poll less while idle: recovery plans on a wake-up from the
  orchestrator or every 60 seconds instead of every 5, proxy detection cached
  and sent only when it changed, the public IP cached for 5 minutes.
- Agents write certificate files only when their content changed, read
  managed config files for drift only when they changed on disk, and log one
  summary line per push.
- Routine agent requests (heartbeat, status, plan poll, recovery report,
  route ACK, stream) are logged only when they fail or take longer than a
  second; `NP_LOG_REQUESTS=all` logs every request again.
- The root helper (`nurproxy-agent-helper.service`) exits after 2 minutes
  without a request and is started again by its systemd socket on the next
  one. `idle_exit_seconds` in `/etc/nurproxy-agent/root-helper.json` sets the
  period (10 to 86400, 0 keeps it running). The unit files are unchanged.
- A root helper apply that found the host already matching is no longer
  written to the activity log, nor is the grant for it; at most 32 apply
  records per agent are kept (was 256).
- The activity log has indexes for its time order and per-object lookups.
- The orchestrator rebuilds the database at start (VACUUM) when more than
  half of a file larger than 16 MB is free. That rebuild switches the file to
  incremental auto-vacuum, and only from then on does the daily cleanup give
  free space back to the file system. A database below 16 MB is never
  rebuilt automatically; `nurproxy db vacuum` does it on request.
- `caddy_state` is no longer written for agents that manage an existing
  nginx or Apache, and an unmanaged route is written to the activity log once,
  not on every cycle.
- Errors of webhook deliveries no longer contain the webhook URL.
- Reset, rollback and raw edit of a config clear "changed on the host" even
  when the content stays the same.

### Deprecated

- `GET/POST/DELETE /api/v1/api-key` (the single-key endpoints). They still
  work on the key named `default`, answer with `Deprecation: true` and a
  `Link` to `/api/v1/api-keys`, and will be removed in a later release. The
  CLI falls back to them against an orchestrator of 0.6 or older.
- `proxy_config.path_strip` and `path_rewrite`. Stored values keep working;
  use a path route with `strip_prefix` for new setups.

### Removed

- The `notifiers` table and its model type, which nothing read or wrote.

### Security

- The setup token is required for every first-run setup, including requests
  from `127.0.0.1`, which a reverse proxy on the same host can also produce.
  An orchestrator without a token refuses setup instead of leaving it open.
- The dashboard builds its sudoers and group-write commands for an existing
  proxy only from trusted paths: a detected binary only from `/usr/sbin`,
  `/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin` or `/usr/local/bin`; a config
  directory only in `/etc/nginx`, `/etc/apache2`, `/etc/httpd` or
  `/etc/caddy`; no sudoers line for arguments with glob characters; and the
  commands stop before `chgrp` when a directory is a symlink. The orchestrator
  drops implausible binary and config paths from an agent's detection.
- An agent can no longer create the config artifact of a domain it does not
  serve by naming it in an apply ACK.
- An agent that is not approved yet can no longer use the agent API beyond what
  it needs until then (see Upgrade notes), and what agents report is limited in
  size: error texts to 4096 characters, a registration to 1 MiB.
- The limits for sign-in attempts, agent registration and MCP keys count all
  IPv6 addresses of a /64 as one client. Before, changing the address within
  the network got around them.
- Root no longer follows links in the agent's data directory, which the agent's
  user can create. `nurproxy-agent install` replaces files there instead of
  writing through them, `apply` gives up root before it reads or writes there,
  and `apply` and `helper-bootstrap` drop root's groups completely. `install`
  and `setup` refuse to hand a directory that holds the root helper's files to
  the agent's user.
- `nurproxy-agent install` and `setup` always write `agent.env`, which can hold
  a proxy password, with mode 0640; so does the AUR package.
- Security events are exempt from activity log retention.
- The dashboard sends `Content-Security-Policy: frame-ancestors 'none'` and
  `X-Frame-Options: DENY`.
- `nurproxy auth reset-password --password` warns that the password ends up
  in the process list and shell history.
- Dependency updates for known vulnerabilities: `go-jose/v4` 4.1.9,
  `golang.org/x/crypto` 0.62.0, `golang.org/x/net` 0.65.0 (GO-2026-7051,
  reachable when a certificate is issued), `golang.org/x/text` 0.45.0,
  `golang.org/x/mod` 0.43.0; dashboard lockfile refreshed (vite,
  cross-spawn, brace-expansion, minimatch, zod, i18next and others).
- The orchestrator checks the public address an agent reports before it is
  used for DNS. Loopback, link-local, multicast and reserved addresses and
  values of the wrong family are ignored, and the stored address stays.
  Private and CGNAT addresses are still allowed.
- Key files (`encryption.key`, `acme-account.key`, `recovery-authority.key`,
  the agent's `cert.key`) are written completely before they appear under
  their name, so a crash can no longer leave an empty key file.

### Fixed

- Agents with the root helper: a domain with basic auth together with a custom
  error or maintenance page made the regular sync fail at random with
  "local managed proxy facts changed after planning". The domains of that agent
  then showed an error until a later sync succeeded, while traffic kept
  flowing.
- Agent package upgrades (`.deb`, `.rpm`) start the agent again after a
  failure and leave other data alone. When the upgrade script stopped early,
  what it had already stopped stayed down, and the next run skipped it. The
  default agent now stays stopped only while the move of its data to
  `/var/lib/nurproxy-agent/state` is unfinished; fix the reported error and
  run the upgrade again. The script also moves only the default agent's own
  files into `state/`. Before, it moved everything it found directly in
  `/var/lib/nurproxy-agent`, including the data directory of a second agent
  set up by hand. Such a directory now stays where it is and the upgrade
  names it. One that an older package already moved is not brought back; the
  wiki page "Moving a hand-built agent" describes how to do that.
- `nurproxy backup` and `restore` include `recovery-authority.key`, the key the
  root helpers on the agent hosts trust. After a restore without it, the
  orchestrator silently created a new one and every root helper refused its
  changes. When agents use a root helper, `restore` now warns about an archive
  without the key, and the orchestrator logs a warning if it has to create a
  new one.
- `install.sh` followed by `nurproxy-agent install`, and `nurproxy-agent setup`
  without a package, work on an empty Linux host. They create the system user
  `nurproxy` when it is missing, and the service no longer needs a directory
  that only the packages create. The AUR package creates user and directories
  too. If the service does not start on a host set up with an older version,
  update the binary and run the same `setup` or `install` command again; it
  repairs both.
- `nurproxy-agent apply` works with an agent from a package or in Docker. It
  looked in the wrong directory there, and could leave an `agent.yaml` that the
  agent cannot read; the error message now contains the command that fixes such
  a file.
- Built-in Caddy:
  - A body size limit no longer takes the domain offline. Caddy refused the
    route because the limit was written as text. `10m` is 10 × 1024 × 1024
    bytes, as on nginx.
  - HTTPS backends get the visitor's `Host` with Caddy 2.11 and newer too (see
    Upgrade notes).
  - A manual config keeps the domain's certificate and TLS setting.
  - A catch-all domain (`*`) no longer takes requests for domains that have a
    route of their own.
  - Every domain has its own rate limit counters, and a limit below one request
    per second no longer blocks every request.
- Hosts whose names differ only by a wildcard, dash or underscore, such as
  `*.example.com` and `example.com`, no longer get the same route ID on the
  built-in Caddy or the same rate limit zone on nginx, where one of them could
  not be applied.
- Wildcard domains work on Apache. Their config failed Apache's config test and
  so blocked every change on the agent. They load after the agent's other
  domains, because Apache serves the first match (see Upgrade notes).
- `/0` ranges and IPv4-mapped IPv6 addresses in IP lists no longer fail
  Apache's config test.
- A manual nginx or Apache config that the root helper refuses only holds back
  its own domain. Before, the agent applied nothing at all until the config was
  changed. The domain shows the reason and says when the host has no config
  file for it, in which case it is not served. Needs an agent from this
  release.
- The root helper's repair of the agent's service sandbox now succeeds. It
  undid its own change every time and then opened the helper's breaker, which
  refuses every further change. A breaker that such a repair opened before the
  upgrade stays open: move `/var/lib/nurproxy-agent/helper/breaker.json` away,
  then restart `nurproxy-agent-helper.service` and `nurproxy-agent.service`.
- A DNS provider that does not answer no longer holds up failover and new
  domains at other providers. Its account is left alone for up to a minute
  after a timeout.
- Adding a zone without its ID through the CLI or API looks the ID up at the
  provider by name. Before, the zone was stored without one and could not get
  any DNS record; add such a zone again to repair it.
- When two DNS providers have a zone of the same name, the DNS-01 challenge
  goes to the provider of the domain's own zone instead of the older one, and a
  zone wildcard certificate used only in the newer zone is no longer deleted.
- A domain that is being deleted can no longer be edited (409). An edit during
  the deletion brought it back.
- Saving a domain in the dashboard sends WebSocket and Force HTTPS only when
  you changed them, so a change made elsewhere since the dialog opened is kept.
- Links to a section in the dashboard help open that section, on the same
  page, on another one and when the help page is opened with an anchor.
- Restarting the built-in Caddy, by hand or automatically after a crash, waits
  until the old process has exited. Before, the new one could fail to bind its
  ports, or run while the agent reported it as stopped.
- An agent sends a heartbeat as soon as its built-in Caddy has stopped, before
  it restarts it, at most once a minute. Before, a quick restart usually hid
  the outage from the dashboard and the notifications.
- Route changes on the built-in Caddy no longer fail now and then with `EOF`
  right after Caddy reloaded its config.
- Recovery findings from a failed apply are closed after the next successful
  one, also with the root helper and after an agent restart. Before, they
  could stay open for good.
- After switching an agent to another proxy, the dashboard shows the new mode
  and permission check right away instead of the old result for up to 5
  minutes.
- Config files that belong to no domain can no longer be edited, overwritten
  or rolled back (409 `no_domain`); they used to hang in "applying" after
  that. Accepting the host's version still works. Bulk overwrite skips them and
  counts them in `skipped_no_domain`.
- Certificate paths of cert-only domains and the config preview show the
  directory the agent's proxy loads certificates from, instead of always
  `/var/lib/nurproxy-agent/certs`. Needs an agent from this release.
- Adding a DNS provider in the settings or the setup wizard no longer leaves a
  provider without zones behind, or a second one after a retry, when saving
  its zones fails.
- Built-in agents say what is wrong with their Caddy. The packages and the
  install script never contained Caddy, although the documentation said it
  was bundled; the documentation now says to install Caddy 2.7 or newer.
  The agent looks for Caddy at `NP_CADDY_BINARY` (new, also `--caddy-binary`
  and `caddy_binary`), then `/usr/lib/nurproxy-agent/caddy`, then `PATH`,
  logs the version it found and reports it to the orchestrator; the agent
  page shows it. A Caddy older than 2.7 is logged as a warning, and the
  dashboard's note about the visitor address no longer says to upgrade the
  agent but to install a newer Caddy. When a distribution's `caddy.service`
  holds ports 80/443, the error names it and the command to stop it.
  `nurproxy-agent setup` reports a missing or old Caddy and a running
  `caddy.service`.
- The agent honours `NP_API_PORT`, `NP_DATA_DIR`, `NP_API_BIND` and the
  other settings it reads from the environment and `agent.yaml` again: a
  command-line flag now only wins when it is passed, not with its default.
  Order: flag, then environment, then `agent.yaml`, then the default.
  `NP_CADDY_ADMIN_PORT` is new (it was only settable as flag or in
  `agent.yaml`), and a port variable that is not a number stops the start
  with an error instead of being ignored. If the agent API port is taken
  (for example by a second agent on the same host), the agent logs an error
  and reports it in its health status until it restarts.
- Cloudflare-proxied domains now see the real visitor. Until now IP allow and
  block lists, the rate limit, the access log and the `X-Real-IP` /
  `X-Forwarded-For` sent to the server used the connection's address, which
  behind the orange cloud is always a Cloudflare edge: blocking an attacker
  did nothing, and fail2ban or app login limits on the server banned
  Cloudflare. For a domain set to *Proxied* the proxy now takes the address
  from `CF-Connecting-IP`, but only from Cloudflare's published networks;
  anyone else's header is ignored. Domains set to *DNS only* or *Not set*
  render exactly as before. Needs a new agent with built-in Caddy 2.7+, nginx
  with the realip module or Apache with `mod_remoteip` (without the module
  Apache keeps the old behavior and the domain shows a warning); older agents
  keep the old behavior. The same mechanism trusts a local tunnel connector
  (loopback) for tunnel edges.
- Upgrading the agent package no longer prints "Finish setup with: sudo
  nurproxy-agent setup" for an agent that is already set up. It prints
  "nurproxy-agent upgraded to <version>, service restarted." instead; the
  setup hint stays for fresh installs and agents without an orchestrator URL.
  The orchestrator package likewise reports an upgrade instead of the
  first-start text. Both read the deb and rpm postinst arguments.
- `nurproxy permissions` now also restricts `recovery-authority.key`,
  `setup-token` and the SQLite rollback journal `nurproxy.db-journal` in the
  data directory instead of skipping them as "not managed".
- An agent whose first registration failed (orchestrator, network or VPN not
  up yet at boot) now registers again while it waits for adoption, first
  after 30 s, then with a growing pause up to 5 minutes. Before, it never
  showed up.
- The agent closes and reopens its stream after 50 s without any data, and
  reports its stream in every heartbeat. The orchestrator closes a stream the
  agent does not read and tells the agent about one it does not hold. A
  half-open connection no longer swallows pushes for minutes or for good.
- After a dropped stream the agent tries again after about 0.3, 1 and 2 s
  (±30 % jitter, then the old backoff up to 30 s), starts that series over
  after every stream that was up, and sends a heartbeat with freshly
  looked-up addresses right after reconnecting. In the sandbox, agents were
  back 0.2–0.4 s after a quick orchestrator restart; before, the wait kept
  growing across restarts and reached 16–30 s.
- The reconciler no longer calls the agent API directly for an agent without
  a stream. That fallback sent the agent token over plain HTTP to the agent's
  public IP and cost a 10 s timeout ("context deadline exceeded") per cycle
  after every orchestrator restart. It can be turned back on with
  `nurproxy settings set agent_inbound_fallback true` and then only reaches
  loopback, private and link-local addresses.
- A heartbeat or recovery report naming a recovery action the orchestrator
  does not know (an agent newer than the orchestrator) is no longer rejected
  with 400; the unknown action is dropped and logged once per agent and
  action.
- After a self-update the root helper's units are reset before the helper is
  restarted, so a helper that had stopped while idle starts again.
- `nurproxy apikey list` against a 0.6 orchestrator prints a table instead
  of raw JSON.
- The orchestrator no longer decrypts every certificate key every 30 seconds
  to check for adoptable certificates, and an agent that is already
  registered no longer logs its restart as a failed registration.
- The request log no longer writes a line for every successful managed apply
  plan and receipt.

## [0.6.0] - 2026-11-19

### Upgrade notes

- The orchestrator runs migrations 33–41 on its first start (from 0.5.1).
  Among them, servers and domains are rebuilt with `ON DELETE RESTRICT`
  foreign keys. Take a backup first (`nurproxy backup`).
- Agents before 0.6.0 cannot update themselves. Install 0.6.0 on each agent
  host by hand once; remote upgrades work from then on. The orchestrator
  refuses a remote upgrade for agents that never reported self-update support.
- 0.5.1 agents keep working with a 0.6.0 orchestrator, including as failover
  standby. Path routes and per-domain log settings are held back for them
  until they run 0.6.0.
- Deleting an agent, server or zone that is still in use now answers 409
  instead of 404.
- Proxmox discovery sources created through the API or CLI need an explicit
  `verify_tls` unless a `fingerprint` is pinned.

### Added

- **Failover across agents (#74).** A domain can have up to three backup
  servers on other agents that serve its zone. Each backup agent keeps the
  route and certificate warm, and the domain's CNAME points at the first
  healthy agent, so a failover is only a DNS change. Health is the agent
  heartbeat (down after `agent_offline_timeout + failover_grace`, 90 + 30 s by
  default); failback waits `failover_failback_delay` (300 s) and can be turned
  off. If every agent is down the record stays where it is. Audit entries
  `failover`/`failback`, metrics `nurproxy_domain_on_backup` and
  `nurproxy_domain_failover_switches_total`. A domain has either backup
  servers or path routes, not both, for now. See `wiki/failover.md`.
- **Agent self-update (#73).** Agents can be upgraded from the dashboard, the
  CLI (`nurproxy agent upgrade`), in a sequential "all outdated" rollout that
  stops at the first failure, or automatically for agents that opt in (off by
  default). The agent verifies the release's cosign keyless signature against
  the release workflow identity and the archive checksum. A root applier,
  installed once with `sudo nurproxy-agent self-update-enable`, swaps the
  binary and restarts the agent; if the new agent does not report healthy
  within 3 minutes it goes back to the old one. Package-managed (deb, rpm,
  AUR, Homebrew) and container installs refuse with a reason. See
  `wiki/agent-upgrades.md`.
- **Adopt certificates already on an agent's disk (#80).** Agents report
  certificates they find in certbot's and acme.sh's directories and in the
  host proxy's `ssl_certificate` / `SSLCertificateFile` directives
  (metadata only). The operator can adopt one for a domain
  (`nurproxy domain adopt-cert`, or the Adopt button), and only then the agent
  uploads it. A new central-TLS domain waits up to an hour before its first
  ACME order while its agent reports an adoptable certificate, so moving a host
  to NurProxy does not force a new Let's Encrypt order.
- **Shared zone wildcard certificates (#69).** A domain can opt into one
  `*.<zone>` certificate (`tls_wildcard`), issued once per zone and pushed to
  every agent that serves an opted-in domain. It is removed when no domain of
  the zone uses it any more.
- **Proxmox VE server discovery (#25).** A Proxmox source (read-only API
  token, stored encrypted) lists the cluster's VMs and containers with their
  addresses (guest agent, cloud-init, LXC interfaces). Selected machines can
  be imported as normal servers. A re-sync shows new machines and flags
  imported ones that are gone, but never deletes or overwrites them.
  Dashboard: Settings → Server discovery, and "Discover from Proxmox VE" per
  agent. CLI: `nurproxy discovery`. See `wiki/server-discovery.md`.
- **Cloudflare proxied state is kept (#126).** Record updates no longer flip
  an orange-cloud record to grey. A domain can also set `proxied` explicitly.
- **DNS takeover preview (#128).** `?dry_run=true`, `--dry-run` and a
  dashboard preview show which records a takeover would delete and create. A
  takeover that stops halfway says which records were already deleted.

- **Path routes: several upstreams per domain (#89).** A domain can send exact
  paths (`= /api/world`) and path prefixes (`/media`, matching `/media` and
  `/media/...` but not `/mediax`) to other servers on the same agent, with
  their own port, scheme, WebSocket switch and optional prefix strip. An exact
  route wins over any prefix and the longest prefix wins, on nginx, Apache and
  the built-in Caddy alike; regex is not supported. Managed in the API
  (`proxy_config.routes`), CLI (`nurproxy domain route list|add|remove`), MCP
  (`routes` on create_domain/update_domain) and the new Paths tab of the
  domain settings. A custom engine template opts in with `path_routes`. The
  nginx config view imports existing `location = /p` and `location /p/` blocks
  as path routes and lists every location it cannot carry over. A server used
  by a path route cannot be deleted. Domains without path routes render
  exactly as before.
- **Live sandbox profile (#96).** `PROFILE=live make dev-sandbox` and
  `make test-sandbox-live` run the agents with a real Caddy on unprivileged
  loopback ports in front of a fake upstream, while DNS and ACME stay
  simulated, so real HTTP and TLS go through the rendered config. The sandbox
  tests also run the rendered config through `caddy validate` and `nginx -t`
  when those binaries (or docker) are available; CI does both. New agent
  options `-caddy-http-port`, `-caddy-https-port` and `-caddy-listen-host`
  (default: 80/443 on all interfaces, as before).

- **Per-domain access log and error log level (#150).** A domain can turn its
  access log off (`access_log: off`) and set a minimum error log level
  (`error_log_level`: info … emerg), so visitor IPs of that domain stay out of
  the host-wide logs. nginx renders `access_log off;` and
  `error_log /var/log/nginx/error.log <level>;`, Apache `CustomLog /dev/null`
  and `LogLevel`. The built-in Caddy writes no access log anyway and has no
  per-domain error level. nginx only offers the error level when the host's
  error log is `/var/log/nginx/error.log`. The orchestrator refuses a setting
  the domain's agent doesn't offer. Available in the API, CLI
  (`--access-log`, `--error-log-level`), MCP and the domain settings in the
  dashboard. Domains without the settings render exactly as before.

### Security

- **The root helper checks the error log itself before writing `error_log`
  (#171).** It writes `error_log /var/log/nginx/error.log <level>;` only when
  that file is a regular file (not a symlink) in a root-owned directory that
  neither group nor others can write, or when `nginx -V` reports it as
  `--error-log-path`. Otherwise the domain gets an error that says why.
- **Apache header values with `${` are refused (#169).** httpd replaces
  `${NAME}` in config lines with an environment variable or `Define` value,
  quoted or not. apachegen refuses such header values, and the API refuses
  them for domains served by an Apache agent (new `header_config_vars`
  capability; agents that predate it are recognized by their proxy kind).
  nginx keeps accepting `${var}`, which it reads as a request variable.
- **Raw Apache configs pass a policy check in the root helper.** Like raw
  nginx configs since 0.5.1, a raw Apache config is written only when every
  directive is on an allowlist of the forms apachegen renders: two
  `<VirtualHost *:80|*:443>` sections at most, the domain's own `ServerName`,
  the helper's certificate and htpasswd paths, `ProxyPass` and `RewriteRule
  [P]` to http(s)/ws(s) upstreams, literal `Header`/`RequestHeader` values,
  `<Location />` with `Require` and the generated `AuthName "Restricted: <host>"`
  (httpd evaluates AuthName as an expression), `CustomLog /dev/null` and
  `LogLevel`. Line continuations are refused, also at the end of comments.
  `LoadModule`, `Include`, piped or file logs, `Define`/`SetEnv`,
  `<Directory>`, `RewriteMap`, `ScriptAlias`, handler flags and everything
  else are refused. A config outside the policy is still kept when exactly
  these bytes are already the live file. Every vhost the helper renders for
  Apache now passes the same check.
- Helper policy refusals (raw config directives, the error log check, render
  errors) now reach the domain's error message with the reason, the domain
  and the offending directive and line, instead of a generic "privileged
  managed proxy reconciliation failed".

### Fixed

- **DNS failures stay visible on the domain.** A failed record create or read
  used to be overwritten by the next route apply, so a domain could look
  active without a DNS record. The reason is now kept in `dns_error` until DNS
  converges. A new domain gets its record right away instead of on the next
  cycle. A record read only shows as an error after three failed passes in a
  row, so a short provider outage does not flag every domain.
- **DNS takeover and the reconciler no longer race.** Both take a per-domain
  DNS lock, so a takeover can no longer end up with an adopted record or a
  second CNAME.
- **Parent deletes are guarded by the database (#104).** Agents, servers and
  zones still in use cannot be deleted by accident (409); `?cascade=true`
  removes the dependents through the reconciler.

- **Raw nginx configs may carry common tuning directives, and a refusal says
  why (#149).** The root helper's raw-config policy now admits `gzip*`,
  `proxy_buffering`, `proxy_request_buffering`, proxy buffer sizes and
  timeouts, `proxy_hide_header`, `proxy_redirect off`, `proxy_ssl_server_name`,
  `client_body_buffer_size` and `server_tokens`, and allows the existing header,
  body-size and `access_log off` directives inside `location /` too. A raw
  config no longer has to match the dashboard's structured form exactly. When
  the helper refuses a raw config, the domain's error now names the directive
  and its line (for example `line 12: nginx directive "include" is not allowed
  in the server block`) instead of only "privileged managed proxy
  reconciliation failed". File paths in logs stay limited to `access_log off`
  and the stock error log. The policy also refuses what `nginx -t` would
  reject: repeated single-value directives and proxy buffer settings that
  break nginx's size rules (the three buffer directives go together). Raw
  `rewrite` stays limited to the two forms the path settings render.
- **A failed `nginx -t` names the domain that broke it.** The helper applies
  all domains of an agent together, so one broken vhost fails all of them.
  When the validator output names a managed vhost file, that domain's error
  now shows the output, and the other domains say which domain blocked them.
- **Built-in Caddy loads certificates of domains added later.** Every TLS
  apply after the first failed against a running Caddy (`409 key already
  exists` on `automatic_https`), so a central-TLS domain added to a built-in
  agent that already served one never got its certificate loaded until the
  agent restarted. The apply now replaces the existing values. Found by the
  live sandbox.
- **Built-in Caddy unloads certificates when no central domain is left.**
  With no provided cert the TLS apply sent `load_files: null`, which Caddy
  refuses, so the removed domain's certificate stayed loaded and the agent
  reported an error. It now sends an empty list.

- **Renaming a domain or moving it to another zone cleans up the old name
  (#151).** The DNS record of the old name is queued and deleted through the
  provider and zone it was created in, once the record for the new name exists;
  records NurProxy only adopted are left alone, and failed deletes are retried.
  A record that a domain still uses, a name a domain still serves, or a record
  whose name or target changed since is never deleted. So moving a domain to a
  zone at another DNS provider under the same name (a provider migration)
  leaves the record at the old provider in place; the audit log shows it as
  `dns_left_in_use`, and it can be deleted there by hand. The new name gets its
  record right after the update instead of on the next reconcile cycle.
  Between Cloudflare zones the new record keeps the old one's proxy (orange
  cloud) state unless the domain has its own `proxied` setting.
  The old host's certificate is removed when no other domain uses it (wildcard
  and imported certificates are kept), and the new central-TLS host is issued
  right away.
  A rename on the same nginx/apache agent now removes the old vhost file in the
  same apply that writes the new one. The MCP `update_domain` tool accepts
  `subdomain` and `zone_id`. `/api/v1/health` reports queued deletions as
  `domain_dns_cleanup`. Migration 35 runs on start.

## [0.5.1] - 2026-10-27

### Fixed

- **Saving a domain in the dashboard no longer drops proxy settings it doesn't
  show (#163).** The General and Headers tabs sent only their own fields, and
  the API replaced the whole stored proxy config with them. Basic auth, IP
  allow/block lists, TLS policy, raw config, response headers, timeouts, rate
  limit, path rules and upstream scheme set through the API or CLI were
  silently cleared, so a protected site could become public. The dashboard now
  sends only the settings you changed, and `PUT /api/v1/domains/{id}`
  merges `proxy_config` key by key: keys left out keep their stored value,
  `null` clears a field (for example `"basic_auth": null`), and any other value
  replaces that field as a whole.
- **Apache domains with an IP allowlist or blocklist pass `httpd -t` again
  (#166).** The rules were rendered as a `<RequireAll>` directly inside
  `<VirtualHost>`, which Apache rejects, so the agent could not apply the
  domain. They now go in a `<Location />` block. When a domain has both IP
  rules and basic auth, a request has to pass both, the same as on nginx.
- **IPv6 upstreams are rendered with brackets** (`http://[fd00::5]:8080`) in
  nginx and Apache configs, and upstream names may end in a dot (`ai.lan.`).

### Security

- **Raw nginx configs are checked the way nginx reads them.** The helper's
  raw config check now splits a config into directives with nginx's own
  tokenizer rules: quotes and `#` only count at the start of a word, and
  backslashes escape the next character. Before, the check could read some
  configs differently from nginx. Every directive in the proxied server, its
  `location /` and the port-80 redirect server must now be on a fixed list
  for that block, and directive names must be plain words. A raw config that
  uses quoted directive names, single-quoted values, backslashes outside a
  `rewrite` pattern, `#` or braces inside a word, comments in the middle of a
  directive, a word or comment over 4000 bytes (nginx fails above 4096), or
  a redirect server with anything other
  than `listen 80`, one `server_name` for the domain and one `return 301
  https://$host$request_uri` is refused. Listeners must match what NurProxy
  renders: no options on port 80, and `ssl` (plus `http2` on older nginx) on
  port 443, because nginx applies listen options to every vhost on that
  port. As before, a refused config is kept only if the exact bytes are
  already installed. Configs rendered from the dashboard form still pass.
- **Rendered vhosts get the same check.** The helper now runs every nginx
  vhost it renders from a domain's settings through the same check (with
  basic auth and rate limits allowed in the form NurProxy renders them) and
  refuses to write one that fails.
- **Proxy settings are validated before they reach a config.** Header names
  may only contain letters, digits, `-` and `_`. Header values may not contain
  control characters or backslashes, may not start with a quote or with
  `expr=` (also after leading spaces or quotes), and are limited to 3900
  bytes. Hosts and upstream addresses must be DNS names or IP
  addresses, IP lists must hold IPs or CIDR ranges, body sizes must be whole
  sizes like `10m`, `1GB`, `0` or `unlimited`, path rules may not contain
  whitespace, quotes, braces, `#`, `;` or backslashes, and basic-auth user
  names may not contain `:`. The API checks the merged settings when a domain
  is saved, and the nginx and Apache renderers and the helper refuse such
  values. Header values that contain `'`, `#` or braces are now rendered in
  double quotes, so nginx reads them as one value; the nginx renderer also
  escapes backslashes inside quotes as a second safeguard. Apache header
  values and the basic-auth realm are always rendered as one double-quoted
  word with backslashes and quotes escaped, and header values have `%` and
  `\` doubled, so mod_headers sets them literally instead of expanding
  format sequences such as `%{NAME}e`.
- **A domain with invalid stored settings no longer blocks its agent.** The
  reconciler holds back only that domain, keeps its current config and
  certificate on the agent, and marks the domain as failed with the reason,
  until the settings are corrected.

## [0.5.0] - 2026-10-27

First stable release of the 0.5 line. It contains everything from
`0.5.0-rc.2` and `0.5.0-rc.3` below, unchanged since `rc.3`. `rc.3` ran on the
production orchestrator and three nginx agents (amd64 and arm64) before this
tag.

Upgrade notes:

- Install the orchestrator first, then the agents; both directions work during
  the rollout. Back up with `nurproxy backup` before upgrading the orchestrator
  (migration 32 runs on start).
- On agents that ran a `0.4.x` dev build with the root helper, the first start
  prunes the old helper journal in the background. On our hosts this took
  several minutes and freed 8 to 12 GB.
- A helper breaker that was opened by an earlier build stays open after the
  upgrade. Check `nginx -t`, then move `/var/lib/nurproxy-agent/helper/breaker.json`
  away and restart `nurproxy-agent-helper` and `nurproxy-agent`.

## [0.5.0-rc.3] - 2026-10-27

Fixes found while running `rc.2`-era builds in production. No new features.

### Fixed

- **Moving a domain to another agent cleans up the old agent (#148).** The old
  agent now gets a tombstone for the vhost, so the vhost and its certificate are
  removed together. Before, the certificate was pruned while the vhost stayed,
  `nginx -t` failed after commit, rollback could not be proven and the helper
  opened a permanent breaker. The helper also keeps any certificate that a
  remaining config file still references, reports NurProxy-named vhost files
  that no route covers, and includes the `nginx -t` / `apachectl configtest`
  output in failed receipts. An open helper breaker (`rollback_failed` or
  `outcome_indeterminate`) is now shown in the agent's Diagnosis & recovery
  panel. The REST API and the MCP `update_domain` tool share the same move
  logic.
- **Basic auth works on nginx and Apache agents (#147).** htpasswd files moved
  to `/var/lib/nurproxy-agent/auth/` (`0750 root:<worker group>`, files `0640`),
  so the proxy worker can read them. The worker group comes from the nginx
  `user` directive or Apache's `Group` / `APACHE_RUN_GROUP`; if it can't be
  determined, the apply fails with a message naming the host. Old
  `certs/auth-*.htpasswd` files are removed once nothing references them.
- **The helper journal no longer grows without bound (#146).** Finished
  operations are pruned with their grant and snapshot (newest 50 per action and
  everything younger than 14 days are kept). Managed applies that would change
  nothing no longer write to the journal, and the orchestrator no longer
  produces a new intent every tick because of random map order. On hosts with a
  large journal, the first pruning pass runs in the background after the
  upgrade.
- **Agent rename and deletion clean up the agent's A/AAAA records (#152).**
  Ownership is now stored per record (migration 32). Only records NurProxy
  created are deleted, through the provider and zone they were created in;
  records from before this release count as adopted and are left alone. After a
  rename, the old record is deleted only after a one-hour grace period, once the
  new record exists and no domain points at the old name.
- **CLI flags after a positional argument are no longer ignored (#145).**
  `nurproxy domain update 83 --force-https` now applies the flag. Unexpected or
  missing positional arguments are an error.

## [0.5.0-rc.2] - 2026-08-29

This release candidate introduces NurProxy's privilege-separated agent and its
safe recovery system. It also collects the DNS, TLS, observability, lifecycle,
and operator-safety work completed since 0.4.0. It is intended for release-branch
testing before the final 0.5.0 release. The `rc.1` tag failed during the
cross-platform build before GoReleaser published a release or any artifacts;
`rc.2` contains the portability fix and a pre-tag matrix gate.

### Highlights

- **Unprivileged agent with a typed root helper.** The network-facing agent now
  runs as the dedicated `nurproxy` user. A socket-activated, root-owned helper
  performs only fixed protocol actions; it has no shell or arbitrary argv/path
  endpoint. Execution grants, local plan re-discovery, durable journals,
  privileged snapshots, signed receipts, replay protection, and a persistent
  breaker bind every privileged change to the approved host state.
- **Ordinary proxy reconciliation uses the same constrained transaction path.**
  Create, edit, delete, certificate materialization, validation, and reload can
  be committed atomically without granting the agent write access to shared
  nginx or Apache directories. Exact provenance and policy checks protect
  operator-owned configuration and preserve legacy managed artifacts during the
  migration.
- **Structured diagnosis and recovery.** The agent classifies bounded proxy and
  host failures, automatically repairs only proven low-risk managed state, and
  exposes explicit plans and confirmations for supported hard recovery actions.
  The dashboard shows diagnostics, refusal reasons, rollback coverage, breaker
  state, and operation history instead of collapsing every disappearance into a
  claimed successful repair.
- **Safer DNS and route lifecycle.** Apex domains use the `@` sentinel, existing
  DNS records can be explicitly taken over, and opt-in parent cascade deletion
  tears domains down through the reconciler before removing a server, agent, or
  zone. Route tombstones ensure an offline agent must attest deletion before
  central certificate state is pruned.
- **Operations and observability.** Authenticated Prometheus metrics, webhook
  audit-event notifications, `nurproxy db version`, richer agent health, ACME
  rate-limit backoff, and distinct ACME-CA reachability errors make fleet state
  easier to inspect without exposing it publicly.

### Added

- Socket-activated `nurproxy-agent-helper.service` and `.socket` units, strict
  helper configuration, helper-instance enrollment, and build-ID handshakes.
- Typed helper actions for exact managed-file access, proxy validation/reload or
  start/restart, supported package installation, and bounded local firewall
  changes. Ambiguous targets and unsupported environments remain diagnosis-only.
- Durable recovery diagnostics, operation receipts, rollback snapshots,
  confirmation-bound execution grants, metrics, API endpoints, and dashboard
  controls.
- Safe automatic recovery for exact-provenance temporary files, orphaned managed
  artifacts, certificate bundles, runtime keys, and last-known-live generated
  configuration.
- Authenticated `/metrics` output for agent/domain state, certificate expiry,
  ACME backoff, recovery health, and scrape errors.
- Configurable webhook delivery for curated audit events.
- CLI/API/dashboard support for opt-in cascade deletion of servers, agents, and
  zones through the normal audited teardown path.
- Apex/root domains, DNS-record takeover, schema-version inspection, and a
  versioned certificate-export wire contract for forward-compatible agents.

### Changed

- Packaged agents run as `nurproxy:nurproxy`; mutable state moves beneath
  `/var/lib/nurproxy-agent/state`, helper staging is isolated, and privileged
  state stays root-owned beneath `/var/lib/nurproxy-agent/helper`.
- Agent packages install and enable the helper socket, migrate legacy state, and
  quarantine only unmodified NurProxy legacy privilege drop-ins. Modified or
  ambiguous operator files cause a fail-closed upgrade instead of being replaced.
- Orchestrator package upgrades run the no-follow `nurproxy permissions`
  migration before restart, enforce private data modes, and install an exact
  systemd data-directory sandbox drop-in.
- Live backups now use SQLite's online backup API instead of manipulating a live
  WAL database externally; restores remove stale WAL/SHM sidecars.
- ACME rate-limit retries use persistent exponential backoff with jitter, while
  CA reachability failures are reported separately.
- The release pipeline emits helper-aware agent archives/packages and keeps RCs
  out of `:latest`, Homebrew, AUR, and the stable APT/YUM repository.

### Fixed

- Release builds now compile recovery snapshot metadata portably on 32-bit ARM,
  use a no-follow directory walker on Darwin/FreeBSD, and explicitly refuse the
  Linux-only helper bootstrap on other platforms. Branch CI cross-builds the
  complete GoReleaser target matrix so these failures are caught before tagging.
- Cloudflare record updates preserve the existing `proxied` flag.
- Deleted TLS routes are pruned before backend validation, preventing stale
  vhosts from deadlocking reconciliation after their certificate is removed.
- Existing-mode agents resolve default proxy configuration paths correctly and
  normalize upstream addresses that already contain a port.
- Raw custom routes re-materialize their plaintext runtime key after certificate
  renewal, reset, or reconnect.
- Managed apply retries return the original receipt without repeating mutation;
  converged state, exact pre-marker routes, auth sidecars, and protected operator
  files remain untouched.
- First-time admin setup and session-secret creation converge atomically under
  concurrent requests, and hashed admin API keys work consistently for MCP and
  metrics authentication.
- Reconciler teardown preserves certificate state until route deletion is
  attested and avoids deleting or overwriting newer desired-state generations.

## Upgrade notes

- **Back up the orchestrator before upgrading.** Run `nurproxy backup` (safe
  while the service is live in this release line) or stop the service and copy
  the complete data directory. Database migrations advance automatically through
  schema 31 and are not intended to be rolled back by an older binary.
- **Upgrade the orchestrator first, then agents one at a time.** Confirm health
  and route continuity between hosts. New agents fail closed when helper and
  orchestrator authorization/build identities do not match.
- **Prefer the DEB/RPM or install-script upgrade path for agents.** It installs
  the helper units, moves legacy state into `/var/lib/nurproxy-agent/state`, and
  refreshes the root-owned helper identity before restarting the unprivileged
  main agent. A binary-only swap is not a complete 0.5.0 agent upgrade.
- **Custom orchestrator data directories require the permission migration.** For
  a manual binary upgrade, stop the service, replace the binary, run
  `nurproxy permissions --data-dir <dir>`, then start it. Do not work around a
  refusal with recursive `chmod`/`chown`; inspect the exact conflicting path.
- **Review custom proxy configuration before enabling hard recovery.** Native
  syntax validity alone does not establish ownership. Unsupported directives,
  ambiguous services, shared-directory access requests, MAC-policy denials,
  read-only filesystems, and immutable targets are deliberately refused.

## [0.3.0] - 2026-06-07

A hardening and developer-experience release: the control plane can now be
developed and validated end-to-end without touching live DNS, ACME, or
privileged ports, the security posture of the orchestrator is tightened, and
operators get IPv6 support, first-class backups, structured logging, and a
health endpoint that actually checks the database.

### Highlights

- **Security hardening** (#60): randomized session key, constant-time comparison
  for secrets, a tightened CORS policy, and brute-force protection on the login
  path. Several authentication and credential-handling paths were reviewed and
  fixed together. This release additionally tightens the runtime defaults:
  secure session cookies for non-localhost requests, global session revocation
  on logout and password change, a request-body size cap on the REST API,
  per-IP rate limiting on agent registration, and a hard separation between
  agent and admin credentials (see **Changed** below).
- **Dry-run / sandbox mode** (#94, #95): run the full control plane —
  orchestrator, agents, reconciler, DNS state machine, TLS issuance/renewal, the
  agent↔orchestrator stream, and route rendering — while every DNS and ACME call
  and the agent's proxy is simulated. No live Cloudflare zone, no Let's Encrypt,
  no `:80`/`:443`, no root, no rate-limit risk. `make dev-sandbox` brings the
  whole stack up in one command; `make test-sandbox` asserts convergence in CI.
- **IPv6 / AAAA records** (#61): agents with a public IPv6 address now publish an
  AAAA record alongside their A record, so dual-stack edges resolve over IPv6.
- **Backup & restore** (#63): `nurproxy backup` and `nurproxy restore` snapshot
  and recover the full orchestrator data directory (SQLite database, encrypted
  provider configs, and certificate store) from the CLI.
- **Structured logging** (#62): the orchestrator and agent emit structured
  `slog` output with the log level and format (text/JSON) controllable via
  environment variables.
- **Health DB check** (#65): `/api/v1/health` now performs a real database probe
  and returns `503` when the database is wedged, instead of reporting healthy
  regardless of backing-store state.

### Added

- Agent/orchestrator version-skew detection, surfaced in the dashboard (#67).
- Host-subnet detection that suggests reachable subnets in the Server dialog (#59).
- Inferred backend servers from existing nginx configuration (#56).
- Dashboard config view: search, filter, and agent→server grouping (#53).
- Inline command explanations and expanded wiki content.

### Changed

- TLS issuance retries transient failures with exponential backoff and parses an
  ACME rate-limit "retry after" instant into a typed `RateLimitError`.
- **Session cookies are marked `Secure` when the request arrives over HTTPS**
  (direct TLS or `X-Forwarded-Proto: https` from a TLS-terminating proxy), so the
  cookie is only sent back over HTTPS where that applies. A plain-HTTP deployment
  reached over its IP keeps working and is not locked out. The `secure_cookies`
  setting still forces the attribute on or off explicitly.
- **Logout and password change now force a global re-login.** Both perform
  server-side session revocation, so every existing session — across all
  browsers and devices — is invalidated, not just the current one.
- **REST API request bodies are now capped at ~4 MiB.** Oversized requests are
  rejected instead of being read into memory.
- **`/agents/register` is now rate-limited per source IP** to slow down
  registration abuse.
- **Agent bearer tokens can no longer reach admin/management endpoints**
  (H1 hardening): agent and admin credentials are now strictly separated. An
  agent token is accepted only on the agent protocol endpoints.
- `golang.org/x/net` bumped to v0.55.0.

### Fixed

- Audit log no longer re-logs `option_dropped` on every unchanged ACK.
- Deleting a server, agent, or zone that still has domains is now refused with
  `409` (the response lists the blocking domains). Previously the database's
  `ON DELETE CASCADE` hard-removed those domain rows before the reconciler could
  tear them down, orphaning their DNS records and certificates at the provider
  with no audit trail. Delete the domains first (each routes through the proper
  teardown), then the parent.
- **Built-in-Caddy agents no longer scrub the provided certificate of an active
  route.** The post-apply cert prune was fed only file-backend targets, so on a
  Caddy agent its keep set never matched any live route and it deleted every
  route's central-TLS cert on the apply after issuance — leaving `:443` unable to
  serve. The keep set now includes the applied Caddy route targets.
- **Built-in Caddy now actually serves HTTPS on central TLS** (#106). Three gaps
  on the real-Caddy path (which the dry/sandbox harness never exercises) stopped
  the default agent mode from terminating TLS: a TLS-strategy apply could create
  `srv0` with no `routes` array, so the route's `POST` was rejected as a
  `RouteList`; and with `automatic_https` disabled Caddy adds no TLS connection
  policy, so `srv0` served plaintext on `:443`. EnsureServer now seeds the routes
  array (and runs before the TLS strategy), and the strategy now sets a default
  `tls_connection_policies` so Caddy serves the provided cert by SNI. A built-in
  Caddy agent with central TLS now serves real HTTPS end to end.

## Upgrade notes

- **Back up before upgrading.** `nurproxy backup` ships *in* 0.3.0, so it is not
  available on the version you are upgrading from. Stop the orchestrator and copy
  its data directory (default `/var/lib/nurproxy`) before installing 0.3.0, so you
  can roll back if needed. From 0.3.0 onward, `nurproxy backup` does this for you.
- **Pre-0.3.0 DNS records are treated as adopted, not auto-deleted.** DNS records
  created by NurProxy before this release are now treated as *adopted* records.
  On teardown (deleting a domain or agent) they are left in place at your DNS
  provider rather than being automatically deleted, to avoid removing records the
  older code did not track ownership of. Remove such records manually if you no
  longer want them. Records created on 0.3.0 and later carry ownership metadata
  and are cleaned up on teardown as before.

### Security defaults that may require operator action

- **Secure session cookies now follow the request scheme.** The cookie is marked
  `Secure` only when the request reaches the orchestrator over HTTPS (direct TLS
  or `X-Forwarded-Proto: https`). Reaching the dashboard over plain HTTP, for
  example by IP, keeps working. If you terminate TLS at an upstream proxy, make
  sure it forwards `X-Forwarded-Proto`, or set the `secure_cookies` setting to
  `true` to force the attribute on.
- **All sessions are invalidated on logout and password change.** Both now
  perform server-side revocation, forcing a global re-login. After upgrading and
  on any logout or password change, every active session across all devices is
  signed out and users must authenticate again.
- **Agent tokens no longer work against admin/management APIs.** Agent bearer
  tokens are now rejected on admin/management endpoints. If any tooling or
  scripts used an agent token to call admin APIs, switch them to the admin API
  key.
- **REST API request bodies are capped at ~4 MiB and `/agents/register` is
  rate-limited per IP.** Clients sending larger payloads, or registering many
  agents from a single IP in a short window, may now be rejected.

[0.6.0]: https://github.com/NurRobin/NurProxy/releases/tag/v0.6.0
[0.6.0-rc.1]: https://github.com/NurRobin/NurProxy/releases/tag/v0.6.0-rc.1
[0.5.1]: https://github.com/NurRobin/NurProxy/releases/tag/v0.5.1
[0.5.0]: https://github.com/NurRobin/NurProxy/releases/tag/v0.5.0
[0.5.0-rc.3]: https://github.com/NurRobin/NurProxy/releases/tag/v0.5.0-rc.3
[0.5.0-rc.2]: https://github.com/NurRobin/NurProxy/releases/tag/v0.5.0-rc.2
[0.3.0]: https://github.com/NurRobin/NurProxy/releases/tag/v0.3.0
