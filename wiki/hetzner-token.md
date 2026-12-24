# Hetzner DNS API token

NurProxy writes DNS records for zones in the **Hetzner Console** through the
Hetzner Cloud API (`api.hetzner.cloud`). The old DNS Console on
`dns.hetzner.com` and its API were shut down in May 2026; tokens from there no
longer work. Zones that were still on the old console were moved to the
Hetzner Console automatically.

## Steps

1. Open **[console.hetzner.com](https://console.hetzner.com/projects)** and pick
   the **project that holds your DNS zones**. A token only reaches the zones of
   its own project.
2. Go to **Security → API tokens** and generate a new token.
3. Give it a name (e.g. `nurproxy`) and choose **Read & Write**. A *Read* token
   can list zones but every record change fails with `403 forbidden`.
4. Copy the token. Hetzner shows it only once.
5. In NurProxy, add a DNS provider of type **Hetzner DNS** and paste the token.
   NurProxy lists the zones of the project; pick the ones it should manage.

## Permissions, in plain terms

Hetzner has no finer permissions than Read and Read & Write. A Read & Write
token can change **every resource of its project**, not only DNS: servers,
volumes, firewalls. If that project also runs servers, consider moving the
zones to a project of their own, used only for DNS, and create the token
there.

The token is encrypted at rest (AES-256-GCM), never returned by the API and
never written to a log.

## What NurProxy writes

- **A / AAAA** for each agent's anchor name, **CNAME** for each domain, and
  short-lived **TXT** records under `_acme-challenge` for certificates (DNS-01).
- Hetzner stores records as sets (one name and type, several values). NurProxy
  adds and removes only its own value and leaves other values of the same
  set alone.
- The shortest TTL Hetzner accepts is **60 seconds**. Shorter TTLs are raised
  to 60.
- Only zones in **primary** mode are listed. Secondary zones are filled from
  another name server and cannot be written.

## Limits

- **No CNAME on the zone apex.** Hetzner does not allow a CNAME at the apex
  (`example.com` itself) and has no ALIAS record. A domain there gets A/AAAA
  records with its agent's addresses instead, which follow address changes
  and failover. A domain on a tunnel edge is refused on the apex.
- **Rate limit.** Hetzner allows 3600 API requests per hour and project,
  shared with everything else that uses tokens of that project. NurProxy uses at
  most half of it to look for records changed at Hetzner; from about 30 records
  on, each is checked less often than on every sync. Its own changes are written
  at once. When the limit is hit, NurProxy's error says when the full allowance
  is back; it pauses for up to a minute and tries again.

## Troubleshooting

- **`401 unauthorized`**: the token is wrong, was deleted, or comes from the
  old DNS Console. Create a new one as above.
- **`403 forbidden`** on writes: the token is *Read* only. Create a Read & Write
  token and update the provider.
- **No zones listed**: the token belongs to another project than the zones.
- **`incorrect_zone_mode`**: the zone is a secondary zone; manage its records on
  the primary name server.
