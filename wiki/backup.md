# Backup & restore

Everything NurProxy knows lives in the orchestrator's data directory. Agents
hold no state you need to back up: after a restore they reconnect and get their
config pushed again.

| Install | Data directory |
|---|---|
| Package / install script (systemd) | `/var/lib/nurproxy` |
| Docker Compose (`deploy/docker-compose.yml`) | volume `nurproxy-data`, mounted at `/data` |
| Started by hand | `--data-dir`, else `$NP_DATA_DIR`, else `./data` |

**Settings → System** shows the backup command with the data directory this
orchestrator actually runs with (from `GET /api/v1/system`, field `data_dir`).

## What a backup contains

`nurproxy backup` writes one `.tar.gz` with:

- `nurproxy.db`: a consistent snapshot of the database, taken while the
  orchestrator keeps running (`VACUUM INTO`, no downtime);
- `encryption.key`: decrypts the DNS provider tokens and TLS private keys in the
  database. A database without this key is useless;
- `acme-account.key`: the Let's Encrypt account, so certificates keep renewing;
- `recovery-authority.key`: signs the changes that the
  [root helpers](security#root-helper) on your agents carry out. Each helper
  trusts only the key it was set up with. Backups made before 0.8.0 lack it.

The archive holds the plaintext `encryption.key` and `recovery-authority.key`.
Treat the file like a password: anyone who has it can read every provider token
and private key, and can sign changes the root helpers accept.

## Back up

```bash
# Package / systemd install
sudo nurproxy backup --data-dir /var/lib/nurproxy -o /root/nurproxy-backup.tar.gz

# Docker
docker exec nurproxy nurproxy backup --data-dir /data -o /data/nurproxy-backup.tar.gz
docker cp nurproxy:/data/nurproxy-backup.tar.gz .
```

Without `-o` the file is named `nurproxy-backup-<UTC timestamp>.tar.gz` in the
current directory. Copy it off the host.

A nightly copy is enough for most setups, for example as a systemd timer or a
cron line:

```bash
0 3 * * * nurproxy backup --data-dir /var/lib/nurproxy -o /var/backups/nurproxy-$(date +\%F).tar.gz
```

Settings → System shows the backup command for a package install.

## Restore

Stop the orchestrator first, then restore into its data directory:

```bash
sudo systemctl stop nurproxy
sudo nurproxy restore --data-dir /var/lib/nurproxy --force /root/nurproxy-backup.tar.gz
sudo systemctl start nurproxy
```

`restore` refuses to overwrite an existing database unless `--force` is given,
and removes stale SQLite `-wal`/`-shm` files so an old journal can't replay over
the restored snapshot.

With Docker, restore into the volume from a one-off container while the
orchestrator is stopped:

```bash
docker compose -f deploy/docker-compose.yml stop orchestrator
docker run --rm -v nurproxy-data:/data -v "$PWD":/backup ghcr.io/nurrobin/nurproxy:latest \
  restore --data-dir /data --force /backup/nurproxy-backup.tar.gz
docker compose -f deploy/docker-compose.yml start orchestrator
```

A backup from an older NurProxy is migrated on the next start.
`nurproxy db version --data-dir DIR` shows the schema version of a data
directory and whether the binary is newer or older than it.

## Backup without the recovery key

`nurproxy backup` before 0.8.0 left `recovery-authority.key` out. If agents in
such a backup use a root helper, `restore` prints a warning. Without the old key
the orchestrator creates a new one at its next start and logs a warning. The
helpers then refuse every change: new domains, deletions and renewed certificates
no longer reach those hosts. What they already serve keeps running.

**The old data directory still exists:** stop the orchestrator, copy
`recovery-authority.key` from there into the restored data directory with the same
owner as the other files and mode `0600`, and start it again. Do this also when
a new key was already created; replace that one.

**The key is lost:** point every root helper at the new key. Running
`helper-bootstrap` again does not do it, because a helper never changes whom it
trusts on its own. On each agent host:

1. Ask the orchestrator for its key (replace the URL):

   ```bash
   sudo sh -c 'cd /var/lib/nurproxy-agent/state && printf "Authorization: Bearer %s" "$(cat token)" |
     curl -fsS -H @- "https://np.example.com/api/v1/agents/$(cat agent-id)/recovery/authority"'
   ```

2. Run `sudoedit /etc/nurproxy-agent/root-helper.json` and set
   `orchestrator_key_id` to the `key_id` from the answer and
   `orchestrator_public_key` to its `public_key`.
3. Run `sudo systemctl stop nurproxy-agent-helper.service`. The next change
   starts it again with the new key.

For a [named instance](agent-instances) the data is in
`/var/lib/nurproxy-agent/instances/NAME/state`, the file is
`/etc/nurproxy-agent/instances/NAME/root-helper.json` and the unit is
`nurproxy-agent-helper@NAME.service`.

Then take a new backup.

## Database size

The activity log is the largest part of the database. It keeps 90 days by
default ([Activity](activity#how-long-entries-are-kept)); the stored
records of root helper applies keep the newest 32 per agent.

Deleted rows leave free space inside the file. The orchestrator gives it back
by itself: a little after each daily cleanup, and in one go at start when more
than half of a file larger than 16 MB is free. To do it by hand:

```bash
sudo systemctl stop nurproxy          # optional, avoids waiting for writes
sudo nurproxy db vacuum --data-dir /var/lib/nurproxy
sudo systemctl start nurproxy
```

It needs free disk space of about the database size while it runs and prints
the size before and after.
Backups do not need it: `VACUUM INTO` only writes the used part anyway.

## Moving to a new host

1. `nurproxy backup` on the old host, copy the file over. If the old host runs
   a version before 0.8.0, copy `recovery-authority.key` from its data directory
   too ([why](#backup-without-the-recovery-key)).
2. Install NurProxy on the new host, stop the service, `nurproxy restore`.
3. Start it and point your agents at the new address. Agents keep their
   identity; if the orchestrator's URL changed, update `NP_ORCHESTRATOR` on each
   agent (see [Agent can't connect](agent-reachability)).

## Lost the admin password

That needs no backup:
`nurproxy auth reset-password --data-dir <dir>` on the host. See
[Security → Forgot the password](security#forgot-the-password).
