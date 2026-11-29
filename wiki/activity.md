# Activity

Everything NurProxy changes, and everything that goes wrong, lands in the
activity log: who created or deleted a domain, which certificate failed to
renew, when an agent went offline, what changed on a host behind NurProxy's
back.

## In the dashboard

**Activity** in the navigation lists it newest first.

- One line per thing that happened. Deleting a domain writes several entries
  (the domain, its DNS record, its certificate, its config); they show as one
  line, "app4.example.com deleted (DNS, certificate, config)". The arrow at the
  end unfolds the single entries with their raw details.
- A red icon marks a failure, an amber one something to look at (drift, an
  agent going offline, a failover). **Problems only** hides the rest.
- The name links to the object, as long as it still exists.
- Filter by object type, time range or text. The text search also finds a
  domain, agent or server by its name.
- The Overview shows the latest five lines, recent problems first.

The filters are part of the address, so a link such as
`/activity?result=error&range=24h` opens the same view for someone else.

## API

`GET /api/v1/audit-log` returns the log newest first. All parameters are
optional and combine:

| Parameter | Meaning |
|---|---|
| `limit`, `offset` | Paging (`limit` 1–1000, default 50). |
| `source` | Channel: `ui`, `api`, `mcp`, `agent`, `system`, `dryrun`. |
| `entity_type` | Comma list, e.g. `domain,certificate`. |
| `entity_id` | One object. With `entity_type=domain` it also returns the domain's config and certificate entries. |
| `result` | `error`: failures and warnings. `ok`: the rest. |
| `severity` | Comma list of `info`, `warn`, `error`. |
| `q` | Text in the action, details or id, or the name of a live domain, agent or server. |
| `since`, `until` | RFC 3339 times. |

Each entry carries `severity` (`info`, `warn`, `error`, derived from the
action) and `entity_name`, the readable name (domain FQDN, agent or server
name). `entity_gone: true` means the object has been deleted; the name then
comes from its own earlier entries.

```sh
curl -H "Authorization: Bearer $NURPROXY_API_KEY" \
  "https://nurproxy.example.com/api/v1/audit-log?result=error&since=2026-11-28T00:00:00Z"
```

The response also has `total`, the number of matching entries, for paging.
