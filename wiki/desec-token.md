# Connecting deSEC

NurProxy writes records into your [deSEC](https://desec.io) domains through the
deSEC API with one API token. The domains have to exist in deSEC already;
NurProxy never creates or deletes a domain.

## Steps

1. Log in at **[desec.io](https://desec.io/login)** and open
   **[Token Management](https://desec.io/tokens)**.
2. Create a new token. Leave **perm_create_domain**, **perm_delete_domain** and
   **perm_manage_tokens** off; NurProxy needs none of them.
3. Copy the token. deSEC shows the secret only once.
4. Optional, but recommended: restrict the token with scoping policies (below).
5. In NurProxy, add a DNS provider of type **deSEC**, paste the token and
   press **Test**. The domains of the account show up; pick the ones NurProxy
   should manage.

## Permissions, in plain terms

- Every deSEC token can **read** all domains and records of its account. That
  is how NurProxy lists your domains.
- Without a scoping policy a token can **write** every record of the account.
- To narrow it down, give the token a **default policy** with
  `perm_write: false`, then one policy per managed domain with
  `domain: <your domain>`, `subname: null`, `type: null` and
  `perm_write: true`. NurProxy writes A, AAAA and CNAME records for agents and
  domains, and `_acme-challenge` TXT records for certificates, so the policy has
  to cover the whole domain, not single names.
- With **allowed_subnets** you can also tie the token to the orchestrator's
  public address.

The token is encrypted at rest (AES-256-GCM) and never sent back by the API or
written to logs.

## What is different from Cloudflare

- **Minimum TTL.** deSEC accepts no TTL below the domain's minimum, usually
  3600 seconds. NurProxy asks for 60 seconds on DDNS anchors and on domains with
  failover; on deSEC these get the minimum instead. After an address change or a
  failover, resolvers may keep the old answer for up to an hour. If you rely on
  fast DDNS or failover, ask deSEC support for a lower minimum, or use another
  provider for that zone.
- **No CNAME at the zone apex.** A domain on the bare zone name
  (`example.com` itself) gets A/AAAA records with its agent's addresses
  instead of a CNAME. They follow address changes and failover, but with the
  minimum TTL above, so a move can take up to an hour to reach everyone. A
  domain on a tunnel edge is refused on the apex.
- **No proxy mode.** There is no orange cloud.

## Rate limits

deSEC throttles strictly: per domain at most 2 record changes per second,
15 per minute, 100 per hour and 300 per day; reads up to 10 per second and
50 per minute for the whole account, and at most **2000 requests per day** for
the whole account, whatever they do. NurProxy spaces its writes on one domain
and waits when deSEC answers `429 Too Many Requests` with a short
`Retry-After`. A longer wait shows up as an error on the domain ("rate limit
reached …"), and NurProxy leaves the account alone until that time.

To stay within the daily limit, NurProxy does not read unchanged records on
every sync. It spends about 1000 requests a day on looking for records that were
changed at deSEC, shared by all records of the account: with 4 records each is
checked about every 6 minutes, with 40 about every hour. Everything NurProxy
changes itself (a new domain, a new address, a failover) is written at once, and
**Retry** on a domain always reads its record.
A change deSEC keeps rejecting, for example because the token may not write or
delete that record, is repeated less and less often, down to the same interval;
after you changed the token's rights at deSEC, use **Retry** on the domain, or
wait for the interval for an agent's own records. A change that waits because
a limit is reached is written on the first sync after that.

While deSEC is down (server errors, no connection), NurProxy asks it about once a
minute instead of once per record, and writes what is waiting on the first sync
after it answers again. If deSEC still answers reads and only fails to write,
every try costs a write, so the time between tries grows to a tenth of the
outage so far, at most 10 minutes. After such an outage a failover or another
waiting change can therefore take up to 10 minutes more. A new domain and
**Retry** on a domain are tried at once.

Two DNS providers in NurProxy with
different tokens of the same deSEC account count as two accounts, so use one.

Every certificate costs two writes (the challenge TXT record and its removal),
every new domain one more. Creating many domains at once on one deSEC domain can
therefore run into the hourly or daily limit.

## Certificates (DNS-01)

Each change is DNSSEC-signed and then published on deSEC's name servers.
NurProxy waits up to five minutes for the challenge record to appear there
before it gives up (the default for other providers is 60 seconds).

## Errors

- **401**: the token is wrong, expired or was deleted. Create a new one and
  paste it under **Settings → DNS providers**.
- **403**: a scoping policy does not allow writing in this domain. Add a
  policy with `perm_write: true` for the domain.
- **Domain is not in this token's account**: the zone was removed in deSEC, or
  the token belongs to another account.
