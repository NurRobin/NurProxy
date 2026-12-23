# Certificates

NurProxy orders a Let's Encrypt certificate for every domain with central TLS
(the default), renews it 30 days before it expires, and pushes it to the agent
that serves the domain. The **Certificates** page lists every certificate, most
urgent first. Each domain's dialog has a **Certificate** tab for the one that
serves it.

## States

| State | Meaning | What to do |
|---|---|---|
| Valid | Issued and more than 14 days left. | Nothing. Renewal starts 30 days before expiry. |
| Expires soon | Under 14 days left, so renewal has failed for two weeks. | Open the row and read the last error. |
| Expired | Browsers reject it. | Fix the error, then **Renew now**. |
| Renewal failed / Issuance failed | The last order failed. A valid certificate keeps being served. | Read the reason. NurProxy retries on the next scan (every 12 hours) or when you click **Renew now**. |
| Rate limited | Let's Encrypt refused more orders for this name. | Wait for the time shown. NurProxy retries by itself. |
| Being issued | A new domain's first order is on its way, or it waits for you to adopt a certificate found on the agent. | Usually done within a minute. |
| No certificate | The domain is served over plain HTTP. | See [No certificate yet](#no-certificate-yet). |
| Staging | Issued by the Let's Encrypt test environment. Browsers do not trust it. While NurProxy itself is set to staging this is expected and not counted. Once it is set to production, a staging certificate that is still served counts under Problems. | Switch to production in Settings; NurProxy offers to replace them all. For a single one: **Renew now**. |
| Not trusted | A self-signed certificate (usually an upload). Browsers warn. Counted under Problems. | Upload one from a trusted CA, or replace it with a Let's Encrypt certificate. |

**Source** says where a certificate came from: *ACME* (ordered by NurProxy),
*Uploaded* (you pasted it), *Adopted from disk* (an agent found it, for example
from certbot) or *Test mode* (dry-run, self-signed).

## No certificate yet

A new domain gets its certificate within about a minute. If it stays without
one:

- **No ACME email**: Let's Encrypt needs a contact address. Set it under
  Settings → TLS certificates.
- **DNS provider token**: the order needs a TXT record in the zone. The token
  needs permission to edit DNS there.
- **Adoption hold**: when an agent reports a certificate for the same name on
  its disk, NurProxy waits up to an hour so you can use it instead of ordering
  a duplicate. Use it, or click **Order a new one instead**.

## Rate limits

Let's Encrypt limits how many certificates one name set may get per week. Once
it answers "rate limited", NurProxy waits before it tries again: one hour at
first, doubling up to 24 hours, or until the time Let's Encrypt names. **Renew
now** is disabled for that host while it waits, because every attempt counts
against the limit.

## CA unreachable

The orchestrator itself talks to Let's Encrypt (not the agents). "Can't be
reached" means the orchestrator host has no outbound HTTPS to
`acme-v02.api.letsencrypt.org`: check its internet access, DNS resolver,
proxy and firewall.

## Challenge failed

Let's Encrypt checks a TXT record at `_acme-challenge.<name>`. It fails when the
record never shows up: the zone is served by a different DNS provider than the
one NurProxy writes to, or a CAA record forbids Let's Encrypt.

"Let's Encrypt found a different TXT value" is another cause: a record is
there, but with an old or foreign value (a leftover from certbot or another
tool, or a second system writing the same name). Delete that
`_acme-challenge` record at the DNS provider, then **Renew now**.

## Your own certificate

In a domain's **Certificate** tab, **Upload own certificate** takes the
certificate (PEM, with its chain) and the private key. The key is stored
encrypted. NurProxy serves the certificate until 30 days before it expires and
then replaces it with a Let's Encrypt one; the tab says from which day.
Check **Keep** in the upload form (or turn on **Keep this certificate** later)
to stop that: renewal then leaves it alone, and the certificate shows
*Expires soon* from 30 days before expiry, so you can upload the next one in
time. On the host: `nurproxy domain set-cert <id> --cert fullchain.pem
--key-file privkey.pem [--keep]` and `nurproxy cert keep <host> [--off]`. **Replace with Let's Encrypt certificate…**
does it right away, after a confirmation.

**Renew now** before the renewal window asks first: every order counts against
Let's Encrypt's limit of five identical certificates per week.

## Download

**Download** in the Certificate tab and in a row's menu on the Certificates page
saves `fullchain.pem` (the certificate with its chain), for example for a mail
server or NAS. The private key is a separate download behind a confirmation.
Both downloads are logged (`cert_downloaded`). On the host:
`nurproxy cert download <host> [--private-key]`.

**Download ZIP** saves everything in the certbot layout in one archive:
`cert.pem` (the certificate), `chain.pem` (the intermediates; empty for a
self-signed certificate) and `fullchain.pem`. **ZIP with private key** adds
`privkey.pem`, again behind a confirmation. Exports are logged as
`cert_exported`, with whether the key was in it. On the host:
`nurproxy cert export <host> --zip [--private-key]`.

Certificates an agent finds on its
host (certbot, acme.sh, existing nginx config) are listed under **Found on
agents**; **Use this certificate** copies it over. Expired or soon-to-expire
ones cannot be used.

## Wildcard certificates

A domain with **Use the zone wildcard certificate** is served by one shared
`*.zone` certificate. Its tab names the certificate and how many domains share
it. Renewing it renews it for all of them. Deleting one domain keeps the shared
certificate as long as another domain uses it.

## Certificate-only domains

A certificate-only domain gets a certificate but no proxy route. The agent
installs it at `/var/lib/nurproxy-agent/certs/<host>.crt` with the key next
to it as `<host>.key.plain` (with the agent's default data directory; the
Certificate tab names the agent). Point your own
web server at those files; NurProxy keeps them current.

## API

| Method | Path | Does |
|---|---|---|
| GET | `/api/v1/certificates` | Every certificate host: state, expiry, `renew_after` (absent for a kept upload), issuer, `staging`, `staging_leftover` (a staging certificate although `acme_directory` is not a staging CA), `self_signed`, `trusted` (neither staging nor self-signed), `keep_imported`, source, domains, last error, next attempt. Hosts of central-TLS domains without a certificate are listed as `missing` or `pending`. |
| GET | `/api/v1/domains/{id}/certificate` | The same entry for the certificate that serves one domain; `state: "none"` when NurProxy provides none. |
| POST | `/api/v1/certificates/renew` | Body `{"host": "..."}`. Orders now. Answers `done: true` when finished within 20 seconds, `202` with `done: false` while it still runs, `409` during a rate-limit hold. For an uploaded or adopted certificate it answers `409` with `code: "imported"` unless the body has `"replace_imported": true`, which also ends **Keep**. |
| POST | `/api/v1/certificates/reissue-staging` | Re-orders every staging certificate in the background. Answers `{"count": n}`. |
| PUT | `/api/v1/domains/{id}/certificate` | Upload: `{"cert_pem": "...", "key_pem": "...", "keep": true}`. `keep` is optional: `true` keeps it, `false` hands it to renewal, left out keeps the host's earlier choice. The answer has `expires_at`, `keep` and, when not kept, `renewal_after`. |
| PUT | `/api/v1/domains/{id}/certificate/keep` | `{"keep": true}` keeps the uploaded or adopted certificate (renewal skips it); `false` hands it back to renewal. `409` for a certificate NurProxy ordered. Logged as `cert_keep` / `cert_keep_released`. |
| GET | `/api/v1/domains/{id}/certificate/download?part=fullchain\|key` | The PEM serving the domain as a file download (`fullchain` is the default; a wildcard domain gets the shared certificate). `404` without a certificate. Logged as `cert_downloaded`. |
| POST | `/api/v1/domains/{id}/certificate/export` | Body `{"format": "zip", "include_key": false}`. A ZIP with `cert.pem`, `chain.pem`, `fullchain.pem` and, only with `include_key`, `privkey.pem` (a wildcard domain gets the shared certificate). `format: "pfx"` answers `400` (not supported yet). `404` without a certificate. Logged as `cert_exported`. |
| GET | `/api/v1/domains/{id}/certificate/candidates` | Certificates agents found on disk for the domain. |
| POST | `/api/v1/domains/{id}/certificate/adopt` | `{"fingerprint": "...", "agent_id": "..."}` uses one of them. |

Every failed order is kept per host until the next success, so the last error
survives restarts. The first certificate of a host is logged as
`cert_issued`, later ones as `renewed`. Points in time inside audit details
(`expires …`, `takes over from …`) are full UTC timestamps; the Activity page
shows them as days in the reader's time zone.
