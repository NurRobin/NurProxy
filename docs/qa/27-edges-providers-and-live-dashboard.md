# Tunnel edges, new DNS providers, error pages, reachability, offline start, live dashboard, listen addresses, agent instances
> **Scope:** the capabilities added after 0.6.0 that the other files of this book do not cover yet: Cloudflare Tunnel edges, the RFC 2136 / Hetzner / deSEC DNS providers, custom error pages (global and per domain), the outside reachability check, the agent's offline start, the dashboard's live event stream, `NP_LISTEN`, and named agent instances.
> **Code:** `internal/tunnel/`, `internal/agent/tunnel/`, `internal/orchestrator/api/{agents_tunnel,tunnels}.go`; `internal/provider/{rfc2136,hetzner,desec}/`; `internal/shared/errorpage/`, `internal/shared/proxymodel/errorpage.go`, `internal/orchestrator/api/{errorpage,domain_errorpage}.go`, `internal/orchestrator/reconciler/errorpage_budget.go`, `internal/agent/proxy/errorpage.go`; `internal/agent/reachprobe/`, `internal/orchestrator/api/agents_reach.go`; `cmd/nurproxy-agent/startup.go` (offline start); `internal/orchestrator/api/events.go`, `internal/orchestrator/eventhub/`; `cmd/nurproxy/listen.go`; `internal/agent/instance/`, `internal/agent/config/config.go`, `internal/agent/proxy/holder.go`.
> **Coverage legend:** D = coverable dry, R = needs a real run.

## Prerequisites
- `make build-all`; `curl`, `jq`.
- The seeded dry stack: `make dev-sandbox` (orchestrator on `:8099`, password `sandbox123`, zone `sandbox.test`, a dry tunnel edge `tunnel1.sandbox.test` unless `TUNNEL=0`). Its launcher prints a shortened key; take the full one from `.dev-sandbox/apikey`:
  ```bash
  export NP_API_URL=http://localhost:8099
  export KEY=$(cat .dev-sandbox/apikey)
  H="Authorization: Bearer $KEY"
  ```
- For the live checks (error page served by a real Caddy): `caddy` on `PATH` and `PROFILE=live make dev-sandbox`.
- Never use real IPs, real tokens or real zones in a dry run. Real runs go on a throwaway zone and agent.

## Features covered
- [ ] Tunnel accesses (`/api/v1/tunnel-providers`) and tunnel edges (`PUT/GET/DELETE /api/v1/agents/{id}/tunnel`), the connector on the agent, `tunnel_down` / `tunnel_recovered`.
- [ ] DNS providers RFC 2136, Hetzner, deSEC (`GET /api/v1/providers/types`, apex A/AAAA records, minimum TTLs).
- [ ] Custom error page, global (`/api/v1/settings/error-page`) and per domain (`/api/v1/domains/{id}/error-page`), 64 KiB / 1 MiB limits.
- [ ] Reachability check from outside (`/api/v1/agents/{id}/reachability`, `/check`, `/external`), peer checks, `edge_unreachable`.
- [ ] Offline start from `<data-dir>/state/last-applied.bin`, `agent_served_offline`.
- [ ] Dashboard live stream `GET /api/v1/events` (SSE), stream limits, fallback to polling.
- [ ] `NP_LISTEN` / `-listen`, `NP_LISTEN_WAIT`.
- [ ] Named agent instances `NP_INSTANCE`, `setup --instance`.

## Tests

### Tunnel edge
- **Must:** an adopted agent becomes a tunnel edge (`dns_mode` `tunnel`) with `PUT /api/v1/agents/{id}/tunnel` `{"tunnel_provider_id": N}`. The orchestrator creates the tunnel, sets the ingress from the agent's domains, points the domain CNAMEs at `<id>.cfargotunnel.com` (always proxied) and sends the connector token over the stream; the agent runs the connector and reports `tunnel.state` in its heartbeat. Refusals come as 409 with a reason code (`tunnel_zone_not_in_account`, `tunnel_proxied_required`, `tunnel_force_https_without_tls`, `tunnel_wildcard_unsupported`, `tunnel_failover_unsupported`, `tunnel_zone_provider_unsupported`). `dns_mode` cannot be switched to or from `tunnel` through `PUT /api/v1/agents/{id}` (409 `tunnel_mode_endpoint`). A tunnel access still in use cannot be deleted (409 `tunnel_provider_in_use`); no answer carries its token.
- **Access:** Settings → tunnel accesses; agent dialog → tunnel mode; agent page → connector state. REST as above.
- **Steps (dry):**
  ```bash
  curl -s -H "$H" $NP_API_URL/api/v1/tunnel-providers | jq '.[] | {id, name, type}'      # the seeded access, no token in it
  T=$(curl -s -H "$H" $NP_API_URL/api/v1/agents | jq -r '.[] | select(.fqdn=="tunnel1.sandbox.test") | .id')
  curl -s -H "$H" $NP_API_URL/api/v1/agents/$T/tunnel | jq                            # tunnel + state connected
  curl -s -o /dev/null -w '%{http_code}\n' -X DELETE -H "$H" $NP_API_URL/api/v1/tunnel-providers/<id>   # 409 tunnel_provider_in_use
  # connector failures: restart the tunnel agent with NP_DRY_RUN_TUNNEL_FAIL=down (never connects) or =3 (first 3 starts fail)
  ```
  Also: a second dry orchestrator with `NP_DRY_RUN_FAIL=tunnel_account` → assigning a tunnel is refused with `tunnel_zone_not_in_account`.
- **Pass:** state `connected` on the agent page; the tunnel domain's CNAME in the dry DNS store points at the tunnel target and is proxied; with `NP_DRY_RUN_TUNNEL_FAIL=down` the state goes to `down` and after a minute `tunnel_down` is in the activity log; `GET /agents` carries `tunnel.down: true` at once, the Overview, the Agents badge, the wallboard and the tab title count "tunnel down", and its domains show "Not served"; `DELETE .../tunnel?dns_mode=static` makes the agent an anchored edge again, and the tunnel is deleted only once no domain's CNAME points at it any more (until then `tunnel_error` names the domain and the connector keeps running).
- **Steps (real, R):** a Cloudflare token with Account · Cloudflare Tunnel · Edit and Zone · Zone · Read, `cloudflared` on the agent (or the agent Docker image), one throwaway domain on the edge; open it from outside; stop `cloudflared` and watch the state.
- **Coverage:** D (flow, `make test-sandbox`: `TestSandboxTunnelEdge`, `TestSandboxTunnelFlow`, `TestSandboxTunnelAgent*`), R (real tunnel and traffic).
- **Pitfalls:** the ingress always targets ports 443/80 on the agent's host; a non-default Caddy port is not known to the orchestrator. While the tunnel itself is down, Cloudflare shows its own error 1016/1033, not NurProxy's error page. Tunnel edges are skipped by the reachability check. See `wiki/cloudflare-tunnel.md`.

### DNS providers: RFC 2136, Hetzner, deSEC
- **Must:** each type appears in `GET /api/v1/providers/types` with its fields and permission text; the dashboard builds the provider form from it. All three write A, AAAA, CNAME and TXT (DNS-01) and give a domain on the zone apex A/AAAA records with its agent's addresses (no CNAME flattening), refused only on a tunnel edge; cert-only domains on the apex stay allowed. RFC 2136: TSIG-signed updates, zones typed in by name, secret never returned; a domain or agent anchor beside a wildcard record (or a catch-all domain) gets its own managed record, and a DNS takeover previews and deletes every record type at the name (MX, CAA, SRV, …); with a key that may only write A, AAAA, CNAME and TXT, or with a record there the server does not return to queries, it changes nothing. An agent anchor is still written next to such an unreadable record. Hetzner: Cloud API (`api.hetzner.cloud`), TTL at least 60 s. deSEC: records get at least the domain's minimum TTL (usually 3600 s), short `429 Retry-After` waited out, a long one shown as an error.
- **Access:** Settings → DNS providers; REST `/api/v1/providers`.
- **Steps (dry):** `curl -s -H "$H" $NP_API_URL/api/v1/providers/types | jq '.[].id'` lists `rfc2136`, `hetzner`, `desec`; create a provider of each type in the dashboard and check that secret fields stay empty when editing. The sandbox tests run the real provider code against fakes: `TestSandboxRFC2136` (TSIG-checking DNS server in process), `TestSandboxHetznerProvider` (`NP_DNS_API_BASE_HETZNER`), `TestSandboxDeSEC` (`NP_DNS_API_BASE_DESEC`). `go test -tags=integration ./internal/provider/rfc2136/` runs BIND, PowerDNS and Knot in containers.
- **Steps (real, R):** per provider, a throwaway zone: connect, create one domain on an agent, wait for a real certificate (DNS-01), check the CNAME at the zone's authoritative server (`dig @<ns> <name> CNAME`), delete the domain, check the record is gone.
- **Pass:** provider validates and lists zones (RFC 2136: the typed zones); domain reaches `active` with a real certificate; apex domain gets A/AAAA records that follow an address change; records removed on delete.
- **Coverage:** D (provider code against fakes), R (real servers and accounts).
- **Pitfalls:** a provider that does not answer is asked once per cycle and holds up only its own zones; after a 429 the account is left alone until Retry-After. deSEC allows 2000 requests a day, so unchanged records are read less often there (see 05, drift correction). A change or delete it keeps rejecting (403) is repeated less and less often there; one that waits for the end of an outage or of Retry-After is written by the next cycle. During an outage (5xx, unreachable) deSEC is asked about once a minute for the whole account; when only writes fail, the tries get rarer, up to 10 minutes apart, and Retry on the domain tries at once. deSEC's minimum TTL also applies to DDNS anchors and failover records, so address changes take up to that long. The old `dns.hetzner.com` API is shut down and not supported. Guides: `wiki/rfc2136.md`, `wiki/hetzner-token.md`, `wiki/desec-token.md`.

### Custom error pages
- **Must:** with the global page on, every generated route on built-in Caddy, nginx and Apache serves the page for 502, 503 and 504 the proxy produces itself, with `Cache-Control: no-store`; a 5xx the backend sends passes through. A domain's own page replaces the global one, also when the global one is off. One page is at most 64 KiB (UTF-8, not empty); one agent holds at most 1 MiB of distinct pages, and at most 3.5 MiB of them as JSON (1.75 MiB for nginx/Apache with a root helper, whose push carries them twice): a domain page that would cross it is refused with 409, a domain whose page no longer fits after a move shows the global page. A push over 4 MiB in total is not sent: `GET /agents` carries `config_too_large`, the agent shows "Changes not applied" and `config_push_failed` is in the activity log until a smaller one goes out (`config_push_recovered`). Manual/raw configs get no page. Agents store `errorpage-<sha256>.html` once per page and the config only names its path. Older agents are listed as `unsupported_agents`.
- **Access:** Settings → Error page; domain dialog → Advanced → Own error page. REST:
  `GET`/`PUT /api/v1/settings/error-page`, `GET`/`PUT`/`DELETE /api/v1/domains/{id}/error-page`.
- **Steps (dry):**
  ```bash
  curl -s -X PUT -H "$H" -H 'Content-Type: application/json' $NP_API_URL/api/v1/settings/error-page -d '{"enabled":true,"mode":"builtin"}' | jq '{enabled, mode, max_bytes}'
  ls .dev-sandbox/agent1/errorpages-caddy/                                    # errorpage-<sha256>.html
  D=$(curl -s -H "$H" $NP_API_URL/api/v1/domains | jq -r '.[0].id')
  curl -s -X PUT -H "$H" -H 'Content-Type: application/json' $NP_API_URL/api/v1/domains/$D/error-page -d '{"html":"<!doctype html><p>down</p>"}' | jq '{set, size, digest}'
  python3 -c 'import json; print(json.dumps({"html": "x"*70000}))' | curl -s -o /dev/null -w '%{http_code}\n' -X PUT -H "$H" -H 'Content-Type: application/json' $NP_API_URL/api/v1/domains/$D/error-page --data-binary @-   # 400, over 64 KiB
  curl -s -X PUT -H "$H" -H 'Content-Type: application/json' $NP_API_URL/api/v1/domains/$D/error-page -d '{"html":null}' | jq .set   # false
  ```
- **Steps (live, D with caddy):** `PROFILE=live make dev-sandbox`, turn the page on, point a domain's server at a port where nothing listens, then `curl -sk --resolve app1.sandbox.test:18443:127.0.0.1 -D- https://app1.sandbox.test:18443/` → 502 with the page body and `Cache-Control: no-store`. `TestSandboxErrorPageLive` asserts the same.
- **Steps (real, R):** on an existing-nginx and an existing-Apache agent, the same check; `curl https://<domain>/__nurproxy_error.html` directly must give 404, not the page. With the root helper the file is under `/var/lib/nurproxy-agent/errorpages/`, without it under `<config dir>/nurproxy-errorpages/`.
- **Pass:** page served with the original status; the backend's own 503 passes through; the per-domain page wins over the global one; the activity log shows size and digest, never HTML; removing the page brings the global page back.
- **Coverage:** D (API, budget, rendering, Caddy serving), R (nginx/Apache serving).
- **Pitfalls:** Apache needs `mod_headers` and `mod_rewrite`. On a Cloudflare-proxied domain Cloudflare may show its own page for some errors. See `wiki/error-pages.md`.

### Reachability check from outside
- **Must:** the orchestrator checks every agent's reported address on 80 and 443, IPv4 and IPv6 separately, after adoption, after an address change, on request and every 6 hours; each port is `reachable`, `unreachable` or `unknown` with a cause and the vantage point. Another agent with another public IPv4 (or IPv6 /64) checks instead of the orchestrator when available. The external check via check-host.net runs only on request, never sends a private or CGNAT address, never checks IPv6. A confirmed failure writes `edge_unreachable` (at most every 6 hours per agent). A domain's status never changes because of the check.
- **Access:** agent page → "Reachability from outside", "Check now", "Check from outside via check-host.net". REST: `GET /api/v1/agents/{id}/reachability`, `POST .../reachability/check`, `POST .../reachability/external`.
- **Steps (dry):** start a dry agent with `NP_DRY_RUN_REACH=v4:down,v6:up` (outcomes `up`, `down`, `refused`, `timeout`, `foreign`), then
  ```bash
  A=<agent id>
  curl -s -X POST -H "$H" $NP_API_URL/api/v1/agents/$A/reachability/check
  sleep 5; curl -s -H "$H" $NP_API_URL/api/v1/agents/$A/reachability | jq
  ```
- **Pass:** v4 `unreachable` with the simulated cause, v6 `reachable`; domains on that agent get the chip "Not reachable over IPv4" and keep their status; `edge_unreachable` in the activity log after the confirmation check; a dry orchestrator only simulates the external check.
- **Steps (real, R):** an edge behind CGNAT or with a closed 443: the cause and the next step shown match; open the port, "Check now" turns it green.
- **Coverage:** D (`TestSandboxReachability`, `TestSandboxReachabilityPeer`, `TestSandboxReachProbeRealCaddy`), R (real networks).
- **Pitfalls:** when the agent's heartbeat comes from a private address, the orchestrator sits in the same network: a failure is `unknown`, a success only probable. `NP_REACH_EXTERNAL=false` turns the external check off; `no_reach_prober: true` stops an agent from checking others. Tunnel edges are skipped.

### Offline start
- **Must:** an agent keeps the last cleanly applied desired state in `<data-dir>/state/last-applied.bin` (AES-256-GCM under a key from `cert.key`, no private keys inside) and after a restart serves it before the orchestrator is reached. A missing, damaged or foreign file means the old start (wait for the orchestrator). Existing mode changes nothing in the host proxy before the orchestrator is reached. The first heartbeat after an offline start carries `offline_start`; the orchestrator audits `agent_served_offline`, the agent page shows the notice for seven days (memory only). If the orchestrator answers that the agent is pending, the agent deletes the file and clears the built-in Caddy's routes.
- **Access:** agent restart with the orchestrator stopped.
- **Steps (live, D with caddy):** `PROFILE=live make dev-sandbox`; stop the orchestrator process; restart agent 1 with the same command line and data dir; `curl -sk --resolve app1.sandbox.test:18443:127.0.0.1 https://app1.sandbox.test:18443/` still answers; start the orchestrator again.
- **Pass:** the domain serves during the outage; after reconnect `agent_served_offline` is in the activity log and the agent page shows the notice; no full re-push when nothing changed. `NP_AGENT_FEATURES_DISABLE=offline_start` restores the old start (no serving until the orchestrator answers).
- **Steps (real, R):** reboot a built-in-Caddy edge while the orchestrator is down; its domains must come back without the orchestrator.
- **Coverage:** D (`TestSandboxOfflineStartBuiltin`, `TestSandboxOfflineStartExisting`, `TestSandboxOfflineStartLive`), R (reboot).
- **Pitfalls:** the agent warns in its log every 24 hours without the orchestrator; copying a data dir to another host (other `cert.key` or orchestrator URL) means the file is not used.

### Dashboard live stream (SSE)
- **Must:** `GET /api/v1/events` is a Server-Sent Events stream of change hints (`{"topic":"domain","id":"12"}`, topics `domain`, `agent`, `server`, `artifact`, `cert`, `recovery`, `attention`, `audit`), with keepalive comments every 20 s and `X-Accel-Buffering: no`. Same auth as dashboard reads (session cookie or API key, never an agent token). At most 4 streams per session or key (429 beyond), 256 in total. Logout, logout everywhere, a password change or revoking the key ends its streams at once. A stream that falls behind gets `resync`. Pages reload within 200 ms; while the stream is up they poll every 60 s, 5 s after it is gone at their old pace.
- **Access:** any dashboard page; REST as above.
- **Steps (dry):**
  ```bash
  curl -sN -H "$H" $NP_API_URL/api/v1/events &               # keep it open
  curl -s -X POST -H "$H" $NP_API_URL/api/v1/domains/$D/retry >/dev/null   # a domain/audit hint arrives
  for i in 1 2 3; do curl -s -o /dev/null -N -H "$H" $NP_API_URL/api/v1/events & done   # streams 2 to 4 of this key, kept open
  curl -s -o /dev/null -w '%{http_code}\n' -m 2 -N -H "$H" $NP_API_URL/api/v1/events     # the fifth: 429
  kill %1 %2 %3 %4
  ```
  In the browser: open the Domains page in two tabs, change a domain in one, the other updates without reload; the DevTools network tab shows one `events` request for all tabs.
- **Pass:** hints arrive, keepalives every 20 s, the fifth parallel stream gets 429, revoking the key closes its stream, an agent token gets 401.
- **Steps (real, R):** behind the reverse proxy in front of the orchestrator (nginx with default `proxy_read_timeout`), the stream stays open and hints arrive unbuffered.
- **Coverage:** D (`TestSandboxEventStream`), R (behind a real reverse proxy).
- **Pitfalls:** a reverse proxy read timeout must be longer than 20 s. Without the stream the dashboard still works, just with polling (see `wiki/troubleshooting.md`).

### `NP_LISTEN` (listen addresses)
- **Must:** `NP_LISTEN` (or `-listen`) takes a comma-separated list of addresses, each with an optional port (default `NP_PORT`); the orchestrator listens only there. An address not on the host yet is retried every 2 s for `NP_LISTEN_WAIT` (default `2m`, `0` = no wait), then the start fails naming it. No fallback to all addresses, no partial serving. A port in use stops the start at once. Without `NP_LISTEN` it listens on every address as before.
- **Steps (dry):**
  ```bash
  NP_DRY_RUN=true NP_LISTEN=127.0.0.1:18082 ./nurproxy -data-dir /tmp/np-listen &
  ss -ltn | grep 18082                                     # only 127.0.0.1:18082
  NP_DRY_RUN=true NP_LISTEN=192.0.2.10 NP_LISTEN_WAIT=5s ./nurproxy -port 18083 -data-dir /tmp/np-listen2; echo $?   # non-zero after ~5 s, names 192.0.2.10
  NP_DRY_RUN=true NP_LISTEN=127.0.0.1:18082 ./nurproxy -data-dir /tmp/np-listen3; echo $?   # port in use: fails at once
  ```
- **Pass:** as in the comments; agents configured with an address in the list connect.
- **Steps (real, R):** on a host with a VPN interface: `NP_LISTEN=127.0.0.1,<vpn address>`, reboot, the orchestrator comes up once the VPN does (or systemd restarts it).
- **Coverage:** D (unit tests `cmd/nurproxy/listen_test.go`), R (VPN timing).
- **Pitfalls:** `192.0.2.10` is a documentation address and never on a host, which is what the test needs. A hostname is resolved once at start. See `wiki/security.md` ("Listen address").

### Named agent instances
- **Must:** `NP_INSTANCE` (or `--instance`) names an agent among others on one host: 1 to 32 lowercase letters, digits and inner dashes; `default` or empty is the unnamed agent and nothing changes. A named instance looks for upstreams and certificates only in its own config dir (not `/etc/nginx/conf.d`, the main config, certbot or acme.sh). In existing mode it needs its own `NP_PROXY_CONFIG_DIR` (start refused otherwise, naming e.g. `/etc/nginx/nurproxy-<name>/conf.d`) and refuses a switch from the dashboard to another directory.
- **Steps (dry):**
  ```bash
  NP_DRY_RUN=true NP_INSTANCE=Bad_Name ./nurproxy-agent -orchestrator $NP_API_URL -fqdn i1.sandbox.test; echo $?    # invalid instance name
  NP_INSTANCE=second NP_PROXY_MODE=existing ./nurproxy-agent -orchestrator $NP_API_URL -fqdn i2.sandbox.test -data-dir /tmp/np-i2; echo $?   # needs its own proxy_config_dir
  ```
  The unit tests in `internal/agent/config` and `internal/agent/proxy` (holder) cover the refused directory switch.
- **Steps (real, R):** on a packaged nginx host with a default agent, `sudo nurproxy-agent setup --instance work --orchestrator <second orchestrator> --fqdn <name>`, approve, `sudo nurproxy-agent helper-bootstrap --instance work ...` and enroll the Hello (see `wiki/agent-instances.md`); each orchestrator sees only its own vhosts; a dashboard switch to the other agent's directory is refused with `reconfigure rejected: this agent instance only manages …`.
- **Pass:** as described; the unnamed agent on the same host behaves as before.
- **Coverage:** D (config validation), R (shared nginx).
- **Pitfalls:** a named instance cannot write its include directory until its root helper is enrolled. `nginx -t` checks the whole host, so a broken file of one operator blocks the other's changes.

## Acceptance checklist

**Dry (every RC):**
- [ ] `make test-sandbox` green (covers tunnel, DNS provider fakes, error page live, reachability, offline start, event stream).
- [ ] Tunnel access listed without token; tunnel edge `connected`; access in use → 409; `NP_DRY_RUN_TUNNEL_FAIL=down` → `tunnel_down` after a minute.
- [ ] `GET /api/v1/providers/types` lists `rfc2136`, `hetzner`, `desec`; apex domain gets A/AAAA records on each.
- [ ] Global and per-domain error page set, served with 502 through the live Caddy, removed again; 70 000-byte page → 400.
- [ ] `NP_DRY_RUN_REACH=v4:down,v6:up` → v4 unreachable, v6 reachable, domain status unchanged.
- [ ] Offline start in the live profile: the domain serves while the orchestrator is stopped; `agent_served_offline` after reconnect.
- [ ] Event stream: hints arrive; fifth stream 429; revoked key closes it.
- [ ] `NP_LISTEN` binds only the listed address; a missing address fails after `NP_LISTEN_WAIT`.
- [ ] `NP_INSTANCE`: invalid name refused; named existing-mode agent without `NP_PROXY_CONFIG_DIR` refused.

**Real run (before final):**
- [ ] One domain through a real Cloudflare Tunnel; connector stop → state `down`.
- [ ] One throwaway zone each on RFC 2136, Hetzner and deSEC: real certificate, record created and deleted.
- [ ] Error page on existing nginx and Apache; direct request for `/__nurproxy_error.html` → 404.
- [ ] Reachability result matches reality on one edge with an open and one with a closed 443.
- [ ] Reboot of a built-in-Caddy edge with the orchestrator down: domains come back.
- [ ] Event stream through the production reverse proxy.
- [ ] `NP_LISTEN` with a VPN address across a reboot.
- [ ] Two agent instances on one nginx host.
