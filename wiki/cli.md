# Command-line interface

The `nurproxy` binary doubles as a management CLI. It covers setup, providers,
zones, agents, servers, domains, certificates and settings, so you can run a
**headless** orchestrator (built with `make build-headless`, no embedded
dashboard) with it. For some things the dashboard does there is no command; see
[What has no command](#what-has-no-command).

The CLI is a thin client over the orchestrator's REST API. It does not touch the
database directly, so it works against a local *or* remote orchestrator, and
every change still lands in the audit log. The exceptions are the host-side
commands (`backup`, `restore`, `db version`, `db vacuum`, `auth reset-password`): they work
on the data directory and need no running server.

`nurproxy help` (or `--help`) lists every command; `nurproxy <command>` without
an action lists that command's actions, and each action takes `-h`.

## Connecting

The CLI needs to know where the orchestrator is and how to authenticate.

| Setting   | Env var            | Flag         | Default                 |
| --------- | ------------------ | ------------ | ----------------------- |
| Base URL  | `NP_API_URL`       | `--url`      | `http://localhost:8080` |
| API key   | `NP_API_KEY`       | `--key`      | —                       |
| Password  | `NP_API_PASSWORD`  | `--password` | —                       |

Authentication resolves in this order:

1. An **API key** (`NP_API_KEY` / `--key`) is sent as `Authorization: Bearer …`.
2. Otherwise a **password** (`NP_API_PASSWORD` / `--password`) is used to log in,
   and the CLI rides the returned session cookie for that command.

A flag wins over its env var. The usage text only says whether `NP_API_KEY` or
`NP_API_PASSWORD` is set, never the value.

Add `--json` to any command to print the raw API response instead of a table —
useful for piping into `jq`.

## Bootstrapping a fresh install

A brand-new headless orchestrator has no password and no API key yet. You can set
both up with nothing but the binary:

```bash
export NP_API_URL=http://localhost:8080

nurproxy auth setup --password 'choose-a-strong-one'    # sets the admin password
nurproxy apikey create --password 'choose-a-strong-one' # prints the API key ONCE

export NP_API_KEY=np_ak_...   # paste the key from the previous command
```

Setting the first password always needs the one-time
[setup token](security#first-launch-the-setup-token). `auth setup` looks for
it in this order:

1. `--setup-token <token>`
2. `NP_SETUP_TOKEN`
3. the file `setup-token` in the orchestrator's data directory, taken from
   `--data-dir`, then `NP_DATA_DIR`, then `./data`

On the orchestrator's host the third way needs nothing extra as long as the
command can read the data directory (run it as the service user or with `sudo`,
the file is mode 0600):

```bash
sudo nurproxy auth setup --password 'choose-a-strong-one' --data-dir /var/lib/nurproxy
```

From another machine, or against Docker, copy the token from the orchestrator
log and pass it:

```bash
docker logs nurproxy 2>&1 | grep "setup token"
nurproxy auth setup --password 'choose-a-strong-one' --setup-token ABCD-EFGH-IJKL-MNOP
```

Without a token the orchestrator answers `403 setup token required` and names
the file.

From here on, the exported `NP_API_KEY` authenticates every command.

## Command reference

### auth

```bash
nurproxy auth status [--key k | --password p]  # do these credentials work?
nurproxy auth setup --password <pw>            # one-time admin password bootstrap
              [--setup-token T | --data-dir DIR]   #   setup token: flag, NP_SETUP_TOKEN, or <data-dir>/setup-token
nurproxy auth reset-password [--data-dir DIR] [--password-stdin]
                                               # on the orchestrator host: forgotten password
```

`auth status` signs in with the given key or password and says whether that
worked (exit code 1 if not). Without credentials it only checks that the
orchestrator answers and whether setup is still open.

`auth reset-password` writes a new admin password straight into the database
in the data directory (default `$NP_DATA_DIR` or `./data`), signs out every
session and logs `reset_password` in the activity log. It asks twice with
hidden input; for scripts, `--password-stdin` reads the password from the first
line of stdin (`printf '%s\n' "$PW" | nurproxy auth reset-password --password-stdin`).
`--password new` still works but puts the password in the process list and
shell history, so it prints a warning. See
[Security → Forgot the password](security#forgot-the-password).

### apikey

```bash
nurproxy apikey list                        # name, preview, created, last used
nurproxy apikey create --name ci            # a named key, shown once
nurproxy apikey create                      # the key "default"; replaces its secret if it exists
nurproxy apikey revoke ci                   # revoke one key by name
nurproxy apikey revoke                      # revoke "default"
nurproxy apikey show                        # whether "default" exists, and its preview
```

With `list`, `--json` prints the answer of `/api/v1/api-keys` unchanged.
`apikey show --json` keeps the shape it always had, `{"exists": …,
"masked": "…"}` for the `default` key, plus `key_count` (how many named keys
exist) on orchestrators that have named keys. A name that is
taken is refused; revoke the key first or pick another name. Only `default`
is replaced in place, so scripts that call `apikey create` keep working.

Against an orchestrator of 0.6 or older, which has one unnamed key, the
commands use its `/api/v1/api-key` endpoints instead; `--name` and a name
for `revoke` are refused there with a message that says why.

### provider

```bash
nurproxy provider list
nurproxy provider add --type cloudflare --name "CF" --config '{"api_token":"..."}'
nurproxy provider add --type cloudflare --name "CF" --config-file ./cf.json   # or - for stdin
nurproxy provider zones <provider-id>       # its zones in NurProxy
nurproxy provider zones <provider-id> --available   # zones its credentials can manage, with their IDs
nurproxy provider update <provider-id> --name "Home CF"                       # rename
nurproxy provider update <provider-id> --config '{"api_token":"..."}'         # rotate the token (tested before it is saved)
nurproxy provider delete <provider-id>      # refused while the provider still has zones; remove them first
```

### zone

```bash
nurproxy zone list
nurproxy zone add --provider <provider-id> --name example.com [--external-id <id>]
nurproxy zone delete <zone-id>
```

`zone add` looks the zone's ID up at the provider by its name. `--external-id`
is only needed when the provider has several zones of that name (`provider zones
--available` lists the IDs). A zone the provider does not list is refused.

Zones that were added without an ID by an older version cannot get DNS records.
Run `zone add` with the same provider and name again: it fills the ID in and
keeps the zone and its domains.

When the same zone is already connected through another provider entry for the
same account or server, it stays there and the command says which provider that
is. A zone of the same name at a different account, server or DNS provider is
added as its own zone.

For Hetzner and deSEC, NurProxy recognizes the same account only by the same
token. To replace a token, change it on the existing provider (`provider update
<provider-id> --config ...`). A second provider entry with a new token for the
same account adds the zone a second time, and every zone list shows it twice.

#### Moving a zone to another DNS provider

Adding the zone at the new provider moves nothing by itself, and moving the
domains does not move the agent's own name (its [anchor](agents)), which their
CNAMEs point at. Move both before you switch the name servers:

```bash
nurproxy zone add --provider <new-provider-id> --name example.com
nurproxy domain update <domain-id> --zone <new-zone-id>          # each domain of the zone
nurproxy agent update <agent-id> --zones <new-zone-id>           # the new zone instead of the old one, plus the agent's other zones
nurproxy agent update <agent-id> --fqdn edge1b.example.com       # a new name in the zone
```

- Assign the new zone to every agent that serves the zone, including
  [backups](failover). `--zones` replaces the whole list. While both zones are
  assigned, the anchor stays in the one that was added to NurProxy first.
- After that, rename every agent whose name is in the zone.
- The new name is needed because a record that already exists usually stays at
  the old provider when only the zones change, always so in static DNS mode. The
  agent shows no error then. A [tunnel edge](cloudflare-tunnel) has no anchor
  and needs no new name.
- Check at the new provider that the agent's A/AAAA record, the domains' records
  and all records NurProxy does not manage (such as MX) are there. Then switch
  the name servers at your registrar.
- NurProxy deletes its old records at the old provider, so the domains can be
  unreachable until the switch has spread. Do the steps shortly before it.

### agent

```bash
nurproxy agent list
nurproxy agent status <agent-id|name|fqdn>  # status, last seen, version, last error
nurproxy agent adopt  <agent-id> [--name n] [--fqdn f] [--zones id,id] [--dns-mode m] [--ddns-interval s] [--anchor-families both|v4|v6]
nurproxy agent update <agent-id> [--name n] [--fqdn f] [--zones id,id] [--dns-mode m] [--ddns-interval s] [--anchor-families both|v4|v6]
nurproxy agent reject <agent-id>            # only while pending
nurproxy agent delete <agent-id>
nurproxy agent upgrade <agent-id> [--version X] [--allow-prerelease] [--wait]   # default: the orchestrator's version
nurproxy agent upgrade --all-outdated [--version X] [--allow-prerelease] [--wait]
nurproxy agent upgrades <agent-id>          # upgrade history
nurproxy agent auto-upgrade <agent-id> --enabled=true|false
```

`--anchor-families` picks the records of the agent's anchor name: `both`
(default, A and AAAA for every address the agent reports), `v4` (A only) or
`v6` (AAAA only). Use `v6` for IPv6-only and DS-Lite hosts, whose IPv4 is the
provider's shared gateway. Visitors without IPv6 then cannot reach the agent's
domains; a tunnel edge serves them.

Upgrades are covered in [Agent upgrades](agent-upgrades).

### server

Backend servers are scoped to an agent. Addresses are written from the agent's
point of view.

```bash
nurproxy server list   <agent-id>
nurproxy server add    <agent-id> --name app --address 10.0.0.5 [--notes "..."]
nurproxy server update <server-id> [--name n] [--address a] [--notes "..."]
nurproxy server delete <server-id> [--cascade]
```

A server that is still in use is not deleted. The CLI prints why and which
domains hold it, for example:

```text
error: server still has 1 domain(s); delete them first
  domain app1.example.com (id 1)
to delete those domains too: nurproxy server delete --cascade <server-id>
```

Path routes that point at the server block the delete too; `--cascade` does not
remove those, so take the routes off first (`nurproxy domain route remove`).

### discovery

Server discovery sources (Proxmox VE). Runs on the orchestrator; imported
machines become ordinary servers under the agent you name. See
[Server discovery](server-discovery) for the token setup.

```bash
nurproxy discovery types
nurproxy discovery list
nurproxy discovery add --name homelab --config '{"url":"https://pve1.lan:8006","token_id":"nurproxy@pve!discovery","token_secret":"...","fingerprint":"AB:CD:..."}' \
                       [--sync-interval 3600] [--skip-test]
nurproxy discovery update <source-id> [--name n] [--config '{"verify_tls":true}'] [--sync-interval s]
nurproxy discovery run <source-id>          # query the cluster now and print the machines
nurproxy discovery candidates <source-id>   # last stored result
nurproxy discovery import <source-id> --agent <agent-id> (--id <external-id> ... | --all) \
                       [--address <external-id>=<address> ...]
nurproxy discovery delete <source-id>       # imported servers are kept
```

### cert

```bash
nurproxy cert list                      # every certificate: state, expiry, source, issuer, domains, last error
nurproxy cert renew <host> [--replace]  # order a new certificate now
nurproxy cert download <host> [--private-key] [--out FILE|-]
nurproxy cert export <host> --zip [--private-key] [--out FILE|-]
nurproxy cert keep <host> [--off]       # keep an uploaded certificate (or hand it back to renewal)
nurproxy cert reissue-staging           # replace Let's Encrypt staging certificates with trusted ones
```

`STATE` is `valid`, `expiring` (under 14 days, or 30 for a kept upload),
`expired`, `failed`, `backoff` (with the next try), `pending` or `missing`.
`SOURCE` is `acme`, `acme staging`, `uploaded`, `adopted` or `dry-run`, with
`kept` for an upload that renewal leaves alone. Staging and self-signed
certificates are marked "untrusted" in `ISSUER`.

`cert renew` waits up to 20 seconds for the order. Before a certificate is due
it notes that early renewals count against Let's Encrypt's weekly limit. An
uploaded or adopted certificate is only replaced with `--replace`.

`cert download` writes `<host>-fullchain.pem` to the current directory, or
`<host>-privkey.pem` (mode 0600) with `--private-key`; it never overwrites a
file. `--out -` prints to stdout. Both downloads are logged. (`--key` is the
API key on every command, hence `--private-key`.)

`cert export --zip` writes `<host>-certificate.zip` (mode 0600) with
`cert.pem`, `chain.pem` and `fullchain.pem`; `--private-key` adds
`privkey.pem`. It never overwrites a file either, and every export is logged.

### config

Stored proxy configs, their history and host changes. See
[Config, history and drift](config).

```bash
nurproxy config list [--agent <id|name>] [--drifted]
nurproxy config show <config> [--version N | --host]
nurproxy config history <config>
nurproxy config rollback <config> <version>   # restore; the config turns manual
nurproxy config accept <config>               # keep the change made on the host
nurproxy config overwrite <config>            # replace it with the live version
nurproxy config reset <config>                # generate from the domain's settings again
```

`<config>` is a config ID (`dom-3`), a domain name or a domain ID. A domain
with configs on several agents needs the config ID.

### settings

```bash
nurproxy settings list
nurproxy settings get <key>
nurproxy settings set <key> <value>       # - reads the value from stdin
```

Only the keys the dashboard can change are accepted, with the same checks
(for example `reconciler_interval` between 5 and 86400 seconds). Secrets such
as `webhook_secret` are listed as set or not set, never shown; pass them via
stdin so they stay out of the shell history.

### audit

```bash
nurproxy audit [--problems] [--type agent,domain] [--entity <id|name|fqdn>] [--q text]
               [--since 24h|7d|<RFC 3339>] [--until …] [--source ui|api|mcp|agent|system]
               [--limit 50]
```

Lists the activity log, newest first, with the object's name. `--problems`
keeps failures and warnings only. `--entity` takes an ID, an agent name or
FQDN, a domain's full name, or a server, zone or provider name; when a name
fits objects of several types, add `--type`. Examples:

```bash
nurproxy audit --problems --since 24h      # what went wrong today
nurproxy audit --type domain --entity 3    # history of domain 3
nurproxy audit --entity edge2 --since 7d   # what happened to agent edge2 this week
nurproxy audit --q token --since 7d        # who touched a token this week
```

### domain

`domain list` shows the full domain name and the server's name.

```bash
nurproxy domain list [--agent <id>] [--server <id>] [--status <s>]
nurproxy domain get <domain-id>             # one domain: target, DNS record, status, reason
nurproxy domain add --subdomain api --zone <zone-id> --server <server-id> --port 8080 \
                    [--websocket] [--force-https] [--ssl-mode auto] \
                    [--access-log off] [--error-log-level crit] [--tls-wildcard] \
                    [--proxy-config-file ./proxy.json]
nurproxy domain update <domain-id> [--subdomain s] [--zone <zone-id>] [--port n] [--websocket] [--force-https] [--ssl-mode m] \
                    [--access-log off|default] [--error-log-level <level>|default] [--tls-wildcard[=false]]
nurproxy domain delete <domain-id>          # marks for deletion; reconciler cleans up
nurproxy domain backups <domain-id> [--set <server-id>,<server-id> | --clear]
nurproxy domain failover <domain-id>        # candidates, their health, the active agent
nurproxy domain maintenance <domain-id>     # show maintenance mode; the flags below change it
nurproxy domain dns-takeover <domain-id> [--dry-run] [--expect-delete <record-id>,<record-id>|none]
nurproxy domain set-cert <domain-id> --cert fullchain.pem --key-file privkey.pem [--keep]
nurproxy domain cert-candidates <domain-id> # certificates agents found on disk
nurproxy domain adopt-cert <domain-id> [--fingerprint FP [--from-agent <agent-id>]]
nurproxy domain issue-cert <domain-id>      # order now instead of waiting to adopt
```

`set-cert` uploads your own certificate (`--privkey` is an alias for
`--key-file`). Let's Encrypt replaces it 30 days before it expires unless you
add `--keep`; `--keep=false` hands a kept one back to renewal. See
[Certificates](certificates#your-own-certificate).

`domain add` and `domain update` print only the domain's ID. Notes from the
orchestrator, such as a name too deep for Cloudflare's certificate on a tunnel
edge or a hand-written config that ignores the change, are in the answer you get
with `--json` (`warnings`, `manual_override`).

`domain maintenance` changes what its flags name and leaves the rest:

```bash
nurproxy domain maintenance <domain-id> --on [--until <RFC 3339> | --for 2h] [--allow <ip>,<cidr>]
nurproxy domain maintenance <domain-id> --off
nurproxy domain maintenance <domain-id> --no-end                 # remove the end time
nurproxy domain maintenance <domain-id> --allow none             # empty the allow list
nurproxy domain maintenance <domain-id> --page-file page.html    # own page; --standard-page removes it
```

See [Maintenance mode](maintenance).

`domain dns-takeover` replaces the records that already exist at the domain's
name with NurProxy's own. It **deletes** those records, so list them first with
`--dry-run`. Pass the listed IDs with `--expect-delete` (`none` if it listed
none), and the takeover is refused when the records have changed since.

`domain backups` without flags shows the same view as `domain failover`. With
`--set` it replaces the backup servers (most preferred first, each on its own
agent that serves the zone); `--clear` removes them. See
[Failover to a second agent](failover).

`--access-log off` stops writing an access log for the domain, so client IPs of
its visitors don't end up in the host-wide log. `--error-log-level` (`info`,
`notice`, `warn`, `error`, `crit`, `alert`, `emerg`) raises the domain's error
log threshold; `crit` keeps routine upstream errors with client IPs out of the
log. `default` puts either setting back to the host default. Apache supports
both. nginx supports `--access-log` everywhere, but `--error-log-level` only
when the host's nginx error log is `/var/log/nginx/error.log` (the stock path
of distribution packages): the agent checks `nginx -V` and the error_log lines
of the main nginx.conf, and otherwise doesn't offer it, so source builds and
OpenResty keep their own log. The built-in Caddy writes no access log anyway
and has no per-domain error level. The orchestrator refuses a setting the
domain's agent doesn't offer.

Path routes send some request paths to other servers of the same agent (see
[Domains](domains#path-routes) for the matching rules):

```bash
nurproxy domain route list   <domain-id>
nurproxy domain route add    <domain-id> --path /api/world --server <server-id> --port 80 --match exact
nurproxy domain route add    <domain-id> --path /media --server <server-id> --port 9000 \
                             [--match prefix] [--scheme https] [--websocket] [--strip-prefix]
nurproxy domain route remove <domain-id> --path /media [--match prefix|exact]
```

`--match` defaults to `prefix`. `remove` needs `--match` only when a prefix and
an exact route share the path.
`--tls-wildcard` serves the domain from its zone's shared `*.<zone>`
certificate instead of a per-host one; `--tls-wildcard=false` on `update` turns
it off again. Only a single label directly below the zone with central TLS can
use it, and the private key is then shared by every agent serving a wildcard
domain of the zone. See [Domains](domains#zone-wildcard-certificate).

For advanced per-domain proxy options (custom headers, timeouts, basic auth, IP
allow/block lists, path rewriting), pass a `ProxyConfig` JSON document via
`--proxy-config-file`.

## What has no command

Use the dashboard or the REST API with an API key (`Authorization: Bearer …`)
for these:

| Task | REST |
|---|---|
| Tunnel accesses | `GET`, `POST /api/v1/tunnel-providers`, `PUT`, `DELETE /api/v1/tunnel-providers/{id}` |
| Make an agent a [tunnel edge](cloudflare-tunnel) | `PUT /api/v1/agents/{id}/tunnel` with `{"tunnel_provider_id": "…"}` |
| Switch it back | `DELETE /api/v1/agents/{id}/tunnel?dns_mode=static` (or `ddns`) |
| Global [error page](error-pages) | `GET`, `PUT /api/v1/settings/error-page` |
| A domain's own error page | `GET`, `PUT`, `DELETE /api/v1/domains/{id}/error-page` |
| [Reachability check](agents#reachability-from-outside) of an agent | `POST /api/v1/agents/{id}/reachability/check`, result with `GET /api/v1/agents/{id}/reachability` |
| Try a failed domain again | `POST /api/v1/domains/{id}/retry` |
| Restart an agent's built-in proxy | `POST /api/v1/agents/{id}/proxy/restart` |
| Edit a config by hand | `PUT /api/v1/artifacts/{id}/content` |

`agent update --dns-mode tunnel` is refused; assign the tunnel as above.
Switching an agent to an [existing proxy](existing-proxies), agent logs and
repairs start in the dashboard.

## End-to-end example

```bash
export NP_API_URL=http://localhost:8080
export NP_API_KEY=np_ak_...

# 1. DNS provider + a zone it manages
PID=$(nurproxy provider add --type cloudflare --name CF \
        --config '{"api_token":"..."}' --json | jq -r .id)
ZID=$(nurproxy zone add --provider "$PID" --name example.com --json | jq -r .id)

# 2. Adopt the edge agent and give it a backend
AID=$(nurproxy agent list --json | jq -r '.[0].id')
nurproxy agent adopt "$AID" --name edge1 --zones "$ZID"
SID=$(nurproxy server add "$AID" --name app --address 10.0.0.5 --json | jq -r .id)

# 3. Publish a domain
nurproxy domain add --subdomain api --zone "$ZID" --server "$SID" --port 8080
```
