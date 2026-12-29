# PowerDNS (HTTP API)

NurProxy writes DNS records into a **PowerDNS Authoritative Server** through
its built-in HTTP API. It lists the server's zones, so there is nothing to
type in by hand, and it needs no TSIG key. If you would rather use DNS UPDATE
with a TSIG key, see [RFC 2136 DNS servers](rfc2136) instead; both work with
PowerDNS.

## Steps

1. Turn the API on in `pdns.conf` (or `/etc/powerdns/pdns.d/api.conf`) and
   restart PowerDNS:

   ```
   api=yes
   api-key=<a long random string>
   webserver=yes
   webserver-address=0.0.0.0
   webserver-port=8081
   webserver-allow-from=127.0.0.1,::1,<orchestrator address>/32
   ```

   `webserver-address` must be an address the orchestrator can reach.
   `webserver-allow-from` must include the orchestrator's address, or PowerDNS
   drops the connection without an answer. If you store the key hashed
   (`pdnsutil hash-password`), NurProxy still needs the plain value.
2. Check it from the orchestrator host:
   `curl -H 'X-API-Key: <key>' http://ns1.internal:8081/api/v1/servers/localhost`
   should print a JSON object with `"daemon_type": "authoritative"`.
3. In NurProxy, add a DNS provider of type **PowerDNS**:
   - **API URL**: the web server address, e.g. `http://ns1.internal:8081`.
     A trailing `/api/v1` is fine. Private and loopback addresses are
     allowed; only `http://` and `https://` are accepted.
   - **API key**: the `api-key` value.
   - **Server ID**: leave empty. A single PowerDNS server calls itself
     `localhost`; change it only if a proxy in front of several servers says
     otherwise.
4. NurProxy lists the zones of the server. Pick the ones it should manage.

## Permissions, in plain terms

The PowerDNS API key has no scopes: whoever holds it can change **every zone
of the server**, create and delete zones, and read the configuration. Keep
the API port on a private network, allow only the orchestrator (and your own
admin hosts) in `webserver-allow-from`, and put TLS in front of it (a reverse
proxy) when the path crosses a network you do not trust.

The key is encrypted at rest (AES-256-GCM), never returned by the API and
never written to a log.

## What NurProxy writes

- **A / AAAA** for each agent's anchor name, **CNAME** for each domain, and
  short-lived **TXT** records under `_acme-challenge` for certificates (DNS-01).
- PowerDNS stores records as sets (one name and type, several values), and
  every API write replaces a whole set. NurProxy reads the set, adds or
  removes only its own value and writes the rest back unchanged, including
  values you added yourself and disabled ones. Comments on a set are kept.
- A new set gets the TTL NurProxy asks for, or 3600 seconds. A value added to
  an existing set keeps that set's TTL.
- Only primary zones (kind **Native**, **Master** or **Producer**) are
  listed. Secondary and consumer zones are filled by zone transfers and
  cannot be written.
- With `Native` zones and database replication, or `Master` zones and
  NOTIFY, every server of the zone must have the TXT record before the
  certificate authority checks it. NurProxy waits up to three minutes for
  that.

## Limits

- **No CNAME on the zone apex.** A CNAME cannot sit next to the zone's SOA
  and NS records, so a domain on the apex gets A/AAAA records with its agent's
  addresses instead, which follow address changes and failover. A domain on a
  tunnel edge is refused on the apex.
- **Zones are created outside NurProxy.** Create them with
  `pdnsutil create-zone` or your usual tooling.

## Troubleshooting

- **`the API key was rejected (401)`**: the key does not match `api-key`, or
  it is stored hashed and you entered the hash.
- **`cannot reach the API`**: wrong URL or port, `api`/`webserver` not
  enabled, or the orchestrator's address is not in `webserver-allow-from`.
  PowerDNS gives no answer at all to a host it does not allow.
- **`has no server "…"`**: the server ID is wrong; leave it empty for
  `localhost`.
- **`is a PowerDNS recursor`**: the URL points at the Recursor's web server.
  Use the Authoritative Server's.
- **`has no zone …`**: the zone does not exist on this server. A zone created
  a moment ago may also not be **answered** yet: PowerDNS 4.5 and later
  cache the list of zones and pick up a new one only after
  `zone-cache-refresh-interval` (300 seconds by default). Wait five minutes
  before the first certificate for a new zone.
- **`PowerDNS refused the change (422)`**: the message names the record.
  Usually a CNAME clashes with another record of the same name; remove the
  other record or pick another subdomain.
