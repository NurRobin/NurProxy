# Moving a hand-built agent

This page moves a second agent you set up by hand to the [agent
instance](agent-instances) `nurproxy-agent@work`. Before `setup --instance`
existed, such an agent needed its own copy of the unit (for example
`nurproxy-agent-work.service`), its own user and a sudoers rule. It keeps its
identity in the move, so you do not approve it again.

Read the whole page before you start. These are manual steps, not a tested
migration script.

- **Traffic.** nginx keeps serving the existing vhosts while no agent runs. Only
  changes from the dashboard wait.
- **Failover.** If the agent's domains use [failover](failover), they move to
  their backup about two minutes after the agent stops (step 4) and come
  back when it runs again (step 9). If that will take longer, raise **Agent
  offline after** under **Settings → Sync** first (see [Failover
  settings](failover#settings)).
- **Way back.** You can return to the old agent until step 10. Everything you need
  for that goes to `/root/nurproxy-work-old`.
- **Apache.** The commands are for nginx. The directories, the include line and
  the test command for Apache are under [Proxy
  files](agent-instances#proxy-files).

## 1. Note the old settings

```bash
systemctl cat nurproxy-agent-work.service
sudo ls -l /etc/sudoers.d/
```

Write down from the output:

- `User=`, `EnvironmentFile=` and the data dir (`--data-dir`, or `NP_DATA_DIR`
  in the env file);
- the name of the sudoers file for this agent.

Then look at the user, the data dir, the env file and the include directory
(`NP_PROXY_CONFIG_DIR`). Use your own names and paths:

```bash
id nurproxy-work
sudo ls -ld /path/to/old/data-dir
sudo cat /path/to/old/agent.env
ls -ld /etc/nginx/nurproxy-work /etc/nginx/nurproxy-work/conf.d
sudo grep -rn 'nurproxy-work/conf.d' /etc/nginx
```

Keep the whole output. You need the user's groups, the owners and modes, and the
place of the include line if you go back.

Now pick the instance name. It determines the include directory
(`/etc/nginx/nurproxy-<name>/conf.d`) and the data dir
(`/var/lib/nurproxy-agent/instances/<name>/state`). If the old include directory
is `/etc/nginx/nurproxy-<something>/conf.d`, take `<something>`. The example
uses `work`.

## 2. Install or upgrade the package

Check the [requirements](agent-instances#requirements). If they tell you to stop
because the default agent came from `install.sh`, stop here too.

If the package does not ship the template unit yet, upgrade it now. The old agent
can keep running. The upgrade does not move its data dir, wherever it is. If the
data dir is directly in `/var/lib/nurproxy-agent`, for example
`/var/lib/nurproxy-agent/work`, the upgrade names it:

```
NurProxy leaves /var/lib/nurproxy-agent/work alone: it looks like another agent's data directory.
```

That is expected. Leave the directory there until step 11.

### If an older package moved the data dir

The `.deb` and `.rpm` packages up to 0.7.0-rc.2 moved such a directory into the
default agent's `state/` and gave it to the user `nurproxy`. Upgrading to a newer
package does not bring it back. Check:

```bash
sudo ls -ld /var/lib/nurproxy-agent/state/work /var/lib/nurproxy-agent/work
```

- **Only `/var/lib/nurproxy-agent/work` exists, or neither:** go on with step 3.
- **Only `state/work` exists:** put it back, because the old vhosts name
  certificates at the old path. Use the old agent's user and group from step 1:

```bash
sudo systemctl stop nurproxy-agent-work.service
sudo mv -T /var/lib/nurproxy-agent/state/work /var/lib/nurproxy-agent/work
sudo chown -R nurproxy-work:nurproxy-work /var/lib/nurproxy-agent/work
sudo systemctl start nurproxy-agent-work.service
sudo nginx -t
```

- **Both exist:** the old agent has started again with an empty data dir and
  registered as a new agent. If you approved that one, keep
  `/var/lib/nurproxy-agent/work` and go on with step 3. If not, stop the agent,
  move the new directory away with
  `sudo mv -T /var/lib/nurproxy-agent/work /root/nurproxy-work-unused`, run the
  commands above and reject the new pending agent in the dashboard.

## 3. Create the user

The instance runs as `nurproxy-work` with the primary group `nurproxy-work`.
What to do depends on the old agent's user:

- **`nurproxy-work` with that primary group:** nothing.
- **`nurproxy-work` with the primary group `nurproxy`:** change the group.

```bash
getent group nurproxy-work >/dev/null || sudo groupadd --system nurproxy-work
sudo usermod --gid nurproxy-work nurproxy-work
```

- **Another user:** create `nurproxy-work` the way setup does.

```bash
getent group nurproxy-locks >/dev/null || sudo groupadd --system nurproxy-locks
getent group nurproxy-work >/dev/null || sudo groupadd --system nurproxy-work
sudo useradd --system --gid nurproxy-work --groups nurproxy-locks \
  --home-dir /var/lib/nurproxy-agent/instances/work/state --no-create-home \
  --shell /usr/sbin/nologin nurproxy-work
```

## 4. Stop the old agent and back it up

The failover clock starts now.

```bash
sudo systemctl disable --now nurproxy-agent-work.service
sudo install -d -m 0700 /root/nurproxy-work-old
sudo cp -a /path/to/old/data-dir /root/nurproxy-work-old/data
```

Keep the old agent stopped, because two agents with the same identity must never
run at once.

## 5. Put the identity in place

The identity is the files `agent-id`, `token` and `cert.key`. The directories
above the new data dir must belong to root:

```bash
sudo install -d -o root -g root -m 0755 /var/lib/nurproxy-agent/instances /var/lib/nurproxy-agent/instances/work
```

**If the old data dir is already** `/var/lib/nurproxy-agent/instances/work/state`,
hand it to the new user:

```bash
sudo chown -R nurproxy-work:nurproxy-work /var/lib/nurproxy-agent/instances/work/state
sudo chmod 0700 /var/lib/nurproxy-agent/instances/work/state
```

**If it is somewhere else**, copy the identity, the certificates and the last
applied state from the backup:

```bash
OLD=/root/nurproxy-work-old/data
NEW=/var/lib/nurproxy-agent/instances/work/state
sudo install -d -o nurproxy-work -g nurproxy-work -m 0700 "$NEW" "$NEW/state"
sudo cp -p "$OLD/agent-id" "$OLD/token" "$OLD/cert.key" "$NEW/"
sudo test -d "$OLD/certs" && sudo cp -rp "$OLD/certs" "$NEW/"
for f in last-applied.bin tunnel.bin; do
  sudo test -f "$OLD/state/$f" && sudo cp -p "$OLD/state/$f" "$NEW/state/"
done
sudo chown -R nurproxy-work:nurproxy-work "$NEW"
```

Leave the old data dir where it is. The old vhosts still point to certificates in
it.

## 6. Carry over your own settings

Go through the old env file line by line. setup writes some settings itself, some
you drop, and the rest go into the instance's `extra.env` with the same name and
value:

| Line in the old env file | Where it goes |
|---|---|
| `NP_ORCHESTRATOR`, `NP_FQDN` | step 9, as flags |
| `NP_API_PORT` | step 9, as `--api-port` |
| `HTTPS_PROXY`, `HTTP_PROXY` | step 9, as `--proxy` |
| `NP_INSTANCE`, `NP_PROXY_MODE`, `NP_PROXY_TYPE`, `NP_PROXY_CONFIG_DIR` | drop, setup sets them |
| `NP_DATA_DIR` | drop, the unit sets it |
| `NP_PROXY_TEST_CMD`, `NP_PROXY_RELOAD_CMD` with `sudo` | drop, the root helper does this |
| `NO_PROXY` with more than `localhost,127.0.0.1,::1` | `extra.env` |
| `NP_PROXY_BINARY`, `NP_PROXY_SERVICE` | drop if they name the usual nginx or Apache (for example `/usr/sbin/nginx` and `nginx`), otherwise `extra.env` |
| Everything else, for example `NP_LOG_LEVEL=debug` | `extra.env` |

If lines are left for `extra.env`, create that file and the drop-in that reads
it now, as in [Your own settings](agent-instances#your-own-settings), but leave
out the restart. Create the directory first:

```bash
sudo install -d -o root -g root -m 0755 /etc/nurproxy-agent/instances /etc/nurproxy-agent/instances/work
```

An old `agent.yaml` needs the same check. Remove `data_dir`, `instance`, and
`proxy_test_cmd` and `proxy_reload_cmd` with `sudo`. If the data dir stayed in
place, edit the file there. Otherwise copy it over first:

```bash
sudo install -o nurproxy-work -g nurproxy-work -m 0600 /root/nurproxy-work-old/data/agent.yaml \
  /var/lib/nurproxy-agent/instances/work/state/agent.yaml
```

## 7. Take away the sudo rule

Move the sudoers file from step 1 to the backup. The instance does not use
`sudo`, its root helper does that work:

```bash
sudo mv /etc/sudoers.d/nurproxy-agent-work /root/nurproxy-work-old/sudoers
```

## 8. Hand the include directory to root

**If the old include directory is already** `/etc/nginx/nurproxy-work/conf.d`,
go on with [the owner](#set-the-owner).

### Copy the vhosts

Set `OLDINC` to the old directory. If this agent was the only one that used it:

```bash
OLDINC=/etc/nginx/old-work.d
sudo install -d -o root -g root -m 0755 /etc/nginx/nurproxy-work /etc/nginx/nurproxy-work/conf.d
sudo cp -p "$OLDINC"/nurproxy-*.conf /etc/nginx/nurproxy-work/conf.d/
```

**If others use the directory too**, for example `/etc/nginx/conf.d` or
`/etc/nginx/sites-available`, copy only this agent's files, because the default
agent's vhosts have the same prefix. The files are named `nurproxy-<domain>.conf`,
and this agent's dashboard lists its domains.

```bash
OLDINC=/etc/nginx/conf.d
sudo install -d -o root -g root -m 0755 /etc/nginx/nurproxy-work /etc/nginx/nurproxy-work/conf.d
for d in app.example.com api.example.com; do
  sudo cp -p "$OLDINC/nurproxy-$d.conf" /etc/nginx/nurproxy-work/conf.d/
done
```

### Set the owner

```bash
sudo chown -R root:root /etc/nginx/nurproxy-work
sudo chmod u=rwx,go=rx,g-s /etc/nginx/nurproxy-work /etc/nginx/nurproxy-work/conf.d
sudo find /etc/nginx/nurproxy-work/conf.d -type f -exec chmod 0644 {} +
```

### Switch the include

nginx must read each vhost exactly once, through an include in `nginx.conf`.
Without that include, the next reload by any agent drops every `work` domain.
With two, nginx serves the same names twice.

- **`nginx.conf` already includes `/etc/nginx/nurproxy-work/conf.d`:** nothing
  to do.
- **The include is in another file, or `OLDINC` was this agent's own:** add the
  two lines from [The include line](agent-instances#the-include-line) to
  `nginx.conf` and remove the old include line.
- **`OLDINC` is shared:** add the two lines to `nginx.conf`. Keep the old
  include line and the directory, other sites need them. Move only this agent's
  files out:

```bash
sudo install -d -m 0700 /root/nurproxy-work-old/vhosts
for d in app.example.com api.example.com; do
  sudo mv "$OLDINC/nurproxy-$d.conf" /root/nurproxy-work-old/vhosts/
done
```

With `sites-available`, also remove the links of the same names in
`sites-enabled`. Leave `.htpasswd` files in `OLDINC` for now, because the copied
vhosts still point to them.

Make the whole change in one go and then test it with `sudo nginx -t`.

## 9. Run setup

Use the same orchestrator URL and FQDN as before. Add `--proxy` with the old
`HTTPS_PROXY` and `--api-port` with the old `NP_API_PORT` if the old env file
had them:

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

Ignore the closing hint to approve the agent. Check the log instead:

```bash
sudo journalctl -u nurproxy-agent@work.service -n 30 --no-pager
```

- **`Agent adopted (status: ...)`:** it worked. The dashboard shows the agent online
  under its old name. The failover clock stops here.
- **`Waiting for adoption...` with a new agent ID:** the agent did not find its
  identity. Reject the new pending agent in the dashboard and copy the files from
  the backup again:

```bash
sudo systemctl stop nurproxy-agent@work.service
for f in agent-id token cert.key; do
  sudo install -o nurproxy-work -g nurproxy-work -m 0600 \
    "/root/nurproxy-work-old/data/$f" "/var/lib/nurproxy-agent/instances/work/state/$f"
done
sudo systemctl start nurproxy-agent@work.service
```

## 10. Set up the root helper

After this step you cannot return to the old agent. If you passed `--proxy` in
step 9, use `sudo env HTTPS_PROXY=<url>` in place of `sudo`:

```bash
sudo nurproxy-agent helper-bootstrap --instance work \
  --orchestrator https://orchestrator.example.com \
  --proxy-kind nginx
```

It prints one line of JSON. In the dashboard open the agent, go to **Diagnosis
& recovery**, click **Enroll helper…**, paste the line and click **Verify and
enroll helper**. More about this step: [Set up its root
helper](agent-instances#3-set-up-its-root-helper).

## 11. Check and clean up

Make the helper write all vhosts of the agent again. Edit one of its domains in
the dashboard, set **Max body size** to `1g` and save, then set it back and save.
One domain is enough, because each save sends the agent all its domains.

Then look for certificates and password files outside the instance's directory:

```bash
sudo grep -HiE 'ssl_?certificate|auth_basic_user_file|AuthUserFile' /etc/nginx/nurproxy-work/conf.d/*.conf \
  | grep -vE '/instances/work/(certs|auth)/'
```

No output means every vhost is rewritten. If a file is listed:

- **The agent page shows an error:** see "Changes are not applied" under [Other
  problems](agent-instances#other-problems).
- **The domain uses a raw config:** it keeps the paths written in it. Change
  them in the domain's raw config, or click **Reset to settings**.
- **No domain of this agent has that name:** the file is a leftover. Move it to
  `/root/nurproxy-work-old`.

Do not clean up before the list is empty, because a missing certificate makes
`nginx -t` fail for every agent on the host. Then:

1. Set **Agent offline after** back if you raised it.
2. Remove the old unit file (for example
   `/etc/systemd/system/nurproxy-agent-work.service`), run
   `sudo systemctl daemon-reload`, and remove the old env file.
3. Remove `OLDINC` if it was this agent's own. From a shared directory remove
   only this agent's `.htpasswd` files.
4. Remove the old data dir, unless it is the instance's.
5. Remove the old user if it is not `nurproxy-work` and nothing else runs as
   it. Never remove `nurproxy`, the default agent's user.
6. Run `sudo nginx -t`. If it passes, remove `/root/nurproxy-work-old`. It holds the
   agent's token and keys.

## Going back

Until step 10 you can return to the old agent. You need the output from step 1.
Go through these in order and skip what you had not reached yet.

**Stop the instance.**

```bash
sudo systemctl disable --now nurproxy-agent@work.service
```

**Restore the data dir**, if step 5 changed it in place. This brings back its
owner and the old `agent.yaml` too:

```bash
sudo rm -rf /var/lib/nurproxy-agent/instances/work/state
sudo cp -a /root/nurproxy-work-old/data /var/lib/nurproxy-agent/instances/work/state
```

**Restore the include.** In `nginx.conf`, remove the line
`# nurproxy-agent instance work` and the `include` under it if setup or step 8
added them, and put the old include line back. Move the files in
`/root/nurproxy-work-old/vhosts` back into the shared directory, with their links
in `sites-enabled`. Run `sudo nginx -t`.

**Restore the include directory's owner and mode** as step 1 showed them, for
example:

```bash
sudo chown -R root:nurproxy-work /etc/nginx/nurproxy-work/conf.d
sudo chmod 2775 /etc/nginx/nurproxy-work/conf.d
sudo find /etc/nginx/nurproxy-work/conf.d -type f -exec chmod g+w {} +
```

**Restore the sudo rule.**

```bash
sudo mv /root/nurproxy-work-old/sudoers /etc/sudoers.d/nurproxy-agent-work
sudo visudo -c
```

**Restore the user's groups** as `id` showed them. Use the first line if
`nurproxy` was the primary group, the second if it was an additional one:

```bash
sudo usermod --gid nurproxy nurproxy-work
sudo usermod -aG nurproxy nurproxy-work
```

**Start the old agent.**

```bash
sudo systemctl enable --now nurproxy-agent-work.service
```

After step 10 this no longer works. Once the helper is enrolled, the orchestrator
only sends this agent changes that need its helper, and the hand-built agent
cannot apply them. You cannot withdraw an enrollment.

See also: [Agent instances](agent-instances), [Existing-mode
permissions](existing-proxy-permissions).
