# Agent instances

An **agent instance** is a second (or third) NurProxy agent on a host that
already runs one. Each instance has its own name, system user, data, local API
port, root helper and **include directory**: a directory of vhost files that
the host's main nginx or Apache configuration includes. It talks to its own
orchestrator. The agents share the one nginx or Apache on the host.

The agent you install first is the **default agent** (`nurproxy-agent.service`).
A named instance runs as `nurproxy-agent@<name>.service`, and one command sets
it up: `nurproxy-agent setup --instance <name>` (see [Run setup](#1-run-setup)).
The rest of this page explains that command, what follows it and what to do
when something gets in the way.

## When you need it

- Two operators share one edge server, each with their own orchestrator. A
  typical case: your private NurProxy already runs on the host, and a company
  wants to manage its own domains on the same nginx with its own NurProxy.
- The host runs nginx or Apache for other things already, and both NurProxy
  setups should drive it rather than replace it.

## When you don't

- **One orchestrator.** One agent serves all domains that orchestrator assigns
  to the host. Add domains to it instead of adding an agent.
- **Built-in Caddy.** An instance drives the host's nginx or Apache, so that
  proxy has to be the one on ports 80 and 443. A default agent with the
  built-in Caddy holds those ports itself; switch it to [existing
  mode](existing-proxies) on the same nginx or Apache first. `setup --instance`
  never sets up a second built-in Caddy agent.
- **Hosts without the package.** The instance's systemd units ship with the
  `.deb`, `.rpm` and AUR packages. A host installed with `install.sh`, a
  Homebrew install or a container does not have them, and `setup --instance`
  refuses there, also when only the default agent came from `install.sh`.
  This page does not cover moving such a default agent to the package.
- **Self-update.** Named instances are upgraded with the package manager, not
  from the dashboard; see [Updates](#updates).

## Requirements

- Root on the host.
- A NurProxy agent package that ships the **template unit**
  `nurproxy-agent@.service`, the one unit file systemd starts for every
  instance name. Check:

  ```bash
  systemctl cat nurproxy-agent@.service
  ```

  It prints the unit with `User=nurproxy-%i`. "No files found" means the
  package is too old or the agent was not installed from a package.
- nginx or Apache installed, with its main configuration in the usual place:
  `/etc/nginx/nginx.conf`, `/etc/apache2/apache2.conf` (Debian, Ubuntu) or
  `/etc/httpd/conf/httpd.conf` (RHEL family).
- The orchestrator reachable **from this host**, and an FQDN for the new agent
  inside one of that orchestrator's DNS zones, as for any agent (see
  [DNS anchor](agents#dns-anchor-fqdn)). Use a name of its own, not the
  default agent's FQDN: each orchestrator manages the records of its agent's
  FQDN. Both names may point at the same IP.
- A name for the instance: 1 to 32 lowercase letters, digits and dashes, not
  starting or ending with a dash. `default` means the default agent. `helper`
  and `locks` are reserved, because the instance's paths or its user would
  collide with shared ones.

## Setting it up

The example on this page: a Debian host runs nginx and a default agent for a
private orchestrator. A second agent named `work` joins, for the orchestrator
at `https://orchestrator.example.com`, with the FQDN `edge-work.example.com`.

### 1. Run setup

If the host reaches the orchestrator only through an outbound proxy, add
`--proxy`; if both nginx and Apache are configured, add `--proxy-type` (see
[Options](#options)).

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

Without `--orchestrator` or `--fqdn` it asks for them. setup checks whether
the orchestrator answers from this host. A failure there is only a warning,
but it is the most common reason a new agent never shows up in the
dashboard: see [Agent can't connect](agent-reachability).

On the first run the output looks like this (shortened):

```text
✓ reached https://orchestrator.example.com (HTTP 200)
• created /etc/nurproxy-agent/instances
• created /etc/nurproxy-agent/instances/work
...
• created /etc/nginx/nurproxy-work/conf.d
• /etc/nginx/nginx.conf includes /etc/nginx/nurproxy-work/conf.d (backup /etc/nginx/nginx.conf.nurproxy-work.bak)
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
• env file /etc/nurproxy-agent/instances/work/agent.env
...
✓ nurproxy-agent@work.service enabled and started. Logs: journalctl -u nurproxy-agent@work.service -f
```

Any error ends the run with `setup failed: ...` and the reason; see
[Troubleshooting](#troubleshooting). setup checks the name, the port and the
owners of existing directories before it changes anything; if `nginx -t`
fails after it added the include, it restores `nginx.conf`.

Check that the agent runs and waits for approval:

```bash
systemctl is-active nurproxy-agent@work.service
sudo journalctl -u nurproxy-agent@work.service -n 30 --no-pager
```

The first prints `active`. The log contains, among the startup lines:

```text
  Instance:     work (reports only its own proxy config dir)
Waiting for adoption... (agent ID: ...)
```

If the unit is not `active`, see [The unit does not
start](#the-unit-does-not-start).

### 2. Approve it in the dashboard

Open the dashboard of the `work` orchestrator. Under **Agents** the new agent
is **Pending**. Approve it as any other agent (see [Agents](agents#lifecycle);
older texts and log lines call this "adopt"). In the dialog, pick the zone
that contains the instance's FQDN and the same [DNS mode](dns-modes) you would
pick for this host anyway: the instance has the host's public address. The
agent's log then shows `Agent adopted (status: ...)`.

The default agent's orchestrator never sees the `work` agent, and the other way
round.

### 3. Set up its root helper

The instance cannot write its include directory itself: the directory belongs
to root, and the agent's unit keeps `/etc` read-only. Writing vhosts and
certificates, testing and reloading the proxy go through the instance's own
**root helper**. Until the helper is enrolled, the agent cannot apply changes
to nginx, so do this step right after approving it.

```bash
sudo nurproxy-agent helper-bootstrap --instance work \
  --orchestrator https://orchestrator.example.com \
  --proxy-kind nginx
```

Note the flag name: `--proxy-kind` here, `--proxy-type` for setup. Use
`--proxy-kind apache` on an Apache host. `helper-bootstrap` does not read
`agent.env`: it fetches the orchestrator's signing key from the URL you give
and **pins** it, that is, the helper from then on accepts only requests signed
with that key. Give exactly the `NP_ORCHESTRATOR` from the instance's
`agent.env`; another orchestrator does not accept the agent's token.

The command prints one line of JSON, the helper's **Hello**: its ID, build and
public key, which the orchestrator uses to check the helper's answers from
then on. Then, in the dashboard:

1. Open the agent and go to **Diagnosis & recovery**.
2. Click **Enroll helper…** and paste the whole JSON line.
3. Click **Verify and enroll helper**.

The dashboard confirms with **Recovery helper enrolled**. The same section
shows the `helper-bootstrap` command with `--instance work` and the right
orchestrator address filled in, so you can also copy it from there. The
helper's private key never leaves the host.

The note **Root helper not set up. Only needed for fixes that need root.** in
that section does not apply to a named instance: it needs its helper for every
change.

Check the helper's socket:

```bash
systemctl is-active nurproxy-agent-helper@work.socket
```

It prints `active`. The helper service itself (`nurproxy-agent-helper@work.service`)
starts on demand and is usually inactive.

### 4. Add domains

Add servers and domains for the agent in the `work` dashboard as usual. Their
vhosts appear as `nurproxy-*.conf` files in the instance's include directory:

```bash
ls -l /etc/nginx/nurproxy-work/conf.d/
```

## Options

- `--proxy-type nginx|apache`: needed only when both nginx and Apache are
  configured on the host. Without it setup uses the one it finds.
- `--api-port N`: the agent's local API port. Without it setup keeps the port
  the instance already has, or takes the first free port from 8781 to 8879.
  It never takes 8780 (the default agent's), a port another instance uses, or
  a port that something else on the host listens on.
- `--proxy URL`: an outbound HTTP(S) or SOCKS5 proxy for the agent (`http`,
  `https`, `socks5`, `socks5h`). setup writes `HTTPS_PROXY`, `HTTP_PROXY` and
  `NO_PROXY=localhost,127.0.0.1,::1` into the instance's `agent.env`. To keep
  the URL out of the shell history, pass `--proxy -` and type or pipe it on
  stdin. A URL with spaces, quotes, `\`, `$` or a backtick is refused;
  percent-encode those characters. Pass it on **every** run: a run without
  `--proxy` removes the proxy variables from `agent.env` (setup warns about
  it).
- `--data-dir`, `--user` and `--bin` cannot be combined with `--instance`: the
  instance's unit fixes them.

### Running setup again

setup can run any number of times. With the same answers it changes nothing.
With other answers it rewrites `agent.env` as a whole and restarts the agent,
so lines you added there by hand are gone after the next run. Two setup runs
on one host wait for each other (`• waiting for another setup run to finish`).

### Your own settings

Keep settings that setup does not write in `agent.yaml` in the instance's data
dir (`/var/lib/nurproxy-agent/instances/work/state/agent.yaml`); setup never
touches it. For the same setting, a command-line flag of the unit wins over
`agent.env`, and `agent.env` wins over `agent.yaml`. The unit passes
`--instance` and `--data-dir` itself, so those two cannot be changed in either
file.

## What is on the host

For the instance `work`:

| Path | What |
|---|---|
| `nurproxy-agent@work.service` | the agent, from the template unit `nurproxy-agent@.service` |
| `nurproxy-agent-helper@work.socket`, `nurproxy-agent-helper@work.service` | its root helper; the socket is `/run/nurproxy-agent-helper/work.sock` |
| user and group `nurproxy-work` | the agent runs as this user |
| group `nurproxy-locks` | shared by all agents on the host; it may only write the lock directory `/run/nurproxy-agent-locks` (see [the config dir lock](existing-proxies#several-agents-on-one-host)) |
| `/etc/nurproxy-agent/instances/work/agent.env` | the agent's settings (root:nurproxy-work, 0640) |
| `/etc/nurproxy-agent/instances/work/root-helper.json` | the root helper's pinned configuration (after step 3) |
| `/var/lib/nurproxy-agent/instances/work/state/` | the agent's data dir (nurproxy-work, 0700) |
| `/var/lib/nurproxy-agent/instances/work/helper/`, `certs/` | the helper's store and the certificates it installs for nginx (root, 0700) |
| `/var/lib/nurproxy-agent/instances/work/helper-staging/` | where the agent hands files to the helper (root:nurproxy-work, 0770) |
| `/etc/nginx/nurproxy-work/conf.d/` | the instance's vhosts (root, 0755) |
| `/etc/nginx/nginx.conf.nurproxy-work.bak` | the main config as it was before setup added the include |

The data dir is called `state/` and has a subdirectory of the same name:

- `agent-id`, `token`: the agent's identity at its orchestrator, written at
  the first start. `cert.key`: the key that encrypts the agent's stored
  certificates and state.
- `certs/`: where the agent keeps certificates itself until its helper is
  enrolled. Afterwards the helper installs the copies nginx reads into
  `instances/work/certs/`.
- `state/last-applied.bin`: the last configuration it applied, so it can
  start without the orchestrator. `state/tunnel.bin`: its
  [Cloudflare Tunnel](agents#tunnel-edge-cloudflare-tunnel) assignment, if any.
- `agent.yaml`, if you or the dashboard wrote one.

`/var/lib/nurproxy-agent/instances` and `/var/lib/nurproxy-agent/instances/work`
belong to root and are not writable by the agent. Keep it that way: setup and
`helper-bootstrap` refuse to continue if one of them is owned by someone else
or writable by a group.

`agent.env` after the example run:

```bash
NP_API_PORT=8781
NP_FQDN=edge-work.example.com
NP_INSTANCE=work
NP_ORCHESTRATOR=https://orchestrator.example.com
NP_PROXY_CONFIG_DIR=/etc/nginx/nurproxy-work/conf.d
NP_PROXY_MODE=existing
NP_PROXY_TYPE=nginx
```

### The include line

setup adds the include only when the main configuration does not include the
directory yet. In nginx it goes at the end of the `http` block, so the first
`server` block nginx reads stays one of yours (nginx uses it as the default
server):

```nginx
http {
    # ... your configuration ...
    # nurproxy-agent instance work
    include /etc/nginx/nurproxy-work/conf.d/*.conf;
}
```

In Apache it goes at the end of the file:

```apache
# nurproxy-agent instance work
IncludeOptional /etc/apache2/nurproxy-work/*.conf
```

Before the change setup writes the backup, and afterwards it runs `nginx -t`
(Apache: `apache2ctl configtest` or `apachectl configtest`). If the test
fails, setup puts the original file back and stops. setup does not reload the
proxy; the include takes effect at the next reload, which the root helper does
with the first change it applies.

setup only looks at the main configuration file. An include of the same
directory somewhere else (for example in a file in `/etc/nginx/conf.d`) is not
seen, and setup adds a second one.

### The unit

The instance's unit runs as `nurproxy-work` with a tight sandbox: `/etc` and
most of the system are read-only, it may only write its `state/` and
`helper-staging/` directories and the lock directory, and it sets
`NoNewPrivileges`, so `sudo` cannot work inside it. The group write on the
include directory and the sudoers rule that [Existing-mode
permissions](existing-proxy-permissions) describes for other setups have no
effect here: everything that needs root goes through the root helper.

Do not use the dashboard's **Set up Existing** dialog for a named instance:
setup has already put it in existing mode. The group-write and sudoers
commands that dialog suggests do not work under the instance's unit, and a
group-writable include directory makes the next setup run refuse.

## The root helper

Each instance has its own root helper, set up with `helper-bootstrap --instance`.
It is narrower than the default agent's helper:

- It may write only into its own include directory, its own `certs/` and
  `helper-staging/`. The paths come from the instance name, never from a
  request or its config file.
- It may test and reload the shared proxy, add missing writable paths to its
  own agent unit's sandbox and fix the access rights of its own staging
  directory.
- It may not start or restart the proxy, install packages or open firewall
  ports. Those are host-wide: the default agent's helper does them, or you do
  them on the host. When a fix on the agent page would need one of them, the
  page says so.

Like the default agent's helper it starts on demand and exits when idle; the
idle time is `idle_exit_seconds` in
`/etc/nurproxy-agent/instances/work/root-helper.json` (see [Root
helper](security#root-helper)).

Running `helper-bootstrap` again for the same agent only refreshes the build
it is pinned to. If the agent, its user, the orchestrator's key, the proxy kind
or the proxy binary differ from what is pinned, it refuses with `Root helper
bootstrap refuses implicit trust or target rotation`: NurProxy never moves an
enrolled helper to another agent, orchestrator or proxy on its own.

## Updates

Upgrade named instances with the package manager. Self-update from the
dashboard does not work for them: the instance runs `/usr/bin/nurproxy-agent`,
which belongs to the package manager, and the agent page says so (see [Agent
upgrades](agent-upgrades#hosts-that-refuse)).

### .deb and .rpm

An upgrade with `apt upgrade` or `dnf upgrade`:

1. stops the default agent and every instance's agent, helper socket and
   helper, and stops the upgrade with `NurProxy cannot stop <unit>; stop it by
   hand and run the upgrade again.` if one does not stop;
2. re-pins every root helper to the new build (`nurproxy-agent
   helper-refresh-build`);
3. starts exactly the agents and helper sockets that ran before.

If one instance fails to refresh or start, the others still come back, and the
package script ends with `NurProxy agent upgrade finished with errors` and an
error status; on `.deb` apt then leaves the package half-configured. Fix the
instance the lines above that message name, then run `sudo dpkg --configure -a`
(`.deb`), or do steps 2 and 3 by hand: `sudo nurproxy-agent
helper-refresh-build`, then start the units that were running.

The closing message of the package only talks about the default agent. Check
the instances after an upgrade:

```bash
systemctl list-units 'nurproxy-agent@*' 'nurproxy-agent-helper@*'
```

### AUR

The AUR package runs no upgrade script. After the upgrade with your AUR helper,
re-pin the root helpers and restart every agent yourself. Until then the
helpers, which now start from the new binary, are still pinned to the old
build and refuse to work:

```bash
sudo nurproxy-agent helper-refresh-build
sudo systemctl restart nurproxy-agent.service nurproxy-agent@work.service
```

Name every instance in the restart.

## Moving a hand-built second agent

Before `setup --instance` existed, a second agent had to be set up by hand:
its own copy of the unit (for example `nurproxy-agent-work.service`), its own
user and a sudoers rule. To move such an agent to `nurproxy-agent@work` without
approving it again, keep its identity: the files `agent-id`, `token` and
`cert.key` in its data dir.

These steps follow from what setup and the units expect; they are not an
automated migration. Keep the old files until the end. nginx keeps serving the
existing vhosts while no agent runs; only changes from the dashboard wait. If
the agent's domains use [failover](failover), they move to their backup about
two minutes after the agent stops (`agent_offline_timeout` plus
`failover_grace`). Steps 1 to 3 do not touch the running agent, so do them
first; the clock starts at step 4. If steps 4 to 8 will take longer, raise
`agent_offline_timeout` for the move.

The instance name fixes the include directory
(`/etc/nginx/nurproxy-<name>/conf.d`, or the Apache variants) and the data dir
(`/var/lib/nurproxy-agent/instances/<name>/state`); setup has no option to
change them. The example uses the name `work` and the paths earlier versions
of this wiki described. If your old agent used other paths, pick the name that
matches its include directory, or move its `nurproxy-*.conf` files into
`/etc/nginx/nurproxy-<name>/conf.d` in step 6. An old include directory that
stays included next to the new one would serve the same `server_name`s twice.

### 1. Note the old settings

```bash
systemctl cat nurproxy-agent-work.service
```

Note `User=`, the `EnvironmentFile=` and the `--data-dir` (or `NP_DATA_DIR`).
In the env file note `NP_ORCHESTRATOR`, `NP_FQDN` and anything else you set;
setup writes only its own settings, so put the rest into `agent.yaml` later
(see [Your own settings](#your-own-settings)). Also note the name of the
sudoers file (`ls /etc/sudoers.d/`).

### 2. Install or upgrade the package

The package has to ship the template unit; check with
`systemctl cat nurproxy-agent@.service` as in [Requirements](#requirements).

### 3. Create the user

If the old agent already ran as `nurproxy-work` with the primary group
`nurproxy-work`, skip this; setup adds what is missing. If it ran as
`nurproxy-work` with the primary group `nurproxy`, setup refuses it; change
the primary group:

```bash
getent group nurproxy-work >/dev/null || sudo groupadd --system nurproxy-work
sudo usermod --gid nurproxy-work nurproxy-work
```

If there is no user `nurproxy-work` yet (the old agent ran under another name),
create it the way setup does:

```bash
getent group nurproxy-locks >/dev/null || sudo groupadd --system nurproxy-locks
getent group nurproxy-work >/dev/null || sudo groupadd --system nurproxy-work
sudo useradd --system --gid nurproxy-work --groups nurproxy-locks \
  --home-dir /var/lib/nurproxy-agent/instances/work/state --no-create-home \
  --shell /usr/sbin/nologin nurproxy-work
```

setup takes `nurproxy-work` out of the group `nurproxy` if it is a
supplementary member.

### 4. Stop the old agent

```bash
sudo systemctl disable --now nurproxy-agent-work.service
```

It must be stopped before setup runs: two agents with the same identity must
never run at once, and setup counts a port in use as taken.

### 5. Put the identity in place

The directories above the data dir must belong to root:

```bash
sudo install -d -o root -g root -m 0755 /var/lib/nurproxy-agent/instances /var/lib/nurproxy-agent/instances/work
```

**If the old data dir is already** `/var/lib/nurproxy-agent/instances/work/state`,
hand it to the new user:

```bash
sudo chown -R nurproxy-work:nurproxy-work /var/lib/nurproxy-agent/instances/work/state
sudo chmod 0700 /var/lib/nurproxy-agent/instances/work/state
```

**If it is somewhere else**, copy the identity and the state that belongs to it
(the files are explained under [What is on the host](#what-is-on-the-host)).
Set `OLD` to the old data dir:

```bash
OLD=/path/to/old/data-dir
NEW=/var/lib/nurproxy-agent/instances/work/state
sudo install -d -o nurproxy-work -g nurproxy-work -m 0700 "$NEW" "$NEW/state"
sudo cp -p "$OLD/agent-id" "$OLD/token" "$OLD/cert.key" "$NEW/"
sudo test -d "$OLD/certs" && sudo cp -rp "$OLD/certs" "$NEW/"
for f in last-applied.bin tunnel.bin; do
  sudo test -f "$OLD/state/$f" && sudo cp -p "$OLD/state/$f" "$NEW/state/"
done
sudo chown -R nurproxy-work:nurproxy-work "$NEW"
```

Copy, do not move: the old data dir is your way back, and the old vhosts may
still point to certificates in it. Do not copy `agent.yaml`.

In both cases, look for test or reload commands that use `sudo`:

```bash
sudo grep -n 'sudo' /var/lib/nurproxy-agent/instances/work/state/agent.yaml
```

Remove `proxy_test_cmd` and `proxy_reload_cmd` lines that it shows (note them
for the way back): `sudo` cannot work under the new unit. No output, or "No
such file", is fine.

### 6. Hand the include directory to root

```bash
sudo chown -R root:root /etc/nginx/nurproxy-work
sudo chmod u=rwx,go=rx,g-s /etc/nginx/nurproxy-work /etc/nginx/nurproxy-work/conf.d
sudo find /etc/nginx/nurproxy-work/conf.d -type f -exec chmod 0644 {} +
```

setup refuses an include directory that the agent's group could write, and the
root helper only takes over vhost files that belong to root.

Then find where the directory is included:

```bash
sudo grep -rn 'nurproxy-work/conf.d' /etc/nginx
```

If the include is in `/etc/nginx/nginx.conf`, setup keeps it. If it is in
another file, move it: add the two lines from [The include
line](#the-include-line) at the end of the `http` block in `nginx.conf` and
remove the old line (or its file, if it holds nothing else) in the same
sitting, then check with `sudo nginx -t`. Without an include line, the next
reload, for example one the default agent makes, drops every `work` domain;
with two, nginx sees the same vhosts twice. setup then finds the include and
leaves `nginx.conf` alone.

Remove the sudoers file you noted in step 1; it has no effect under the new
unit:

```bash
sudo rm /etc/sudoers.d/nurproxy-agent-work
```

### 7. Run setup

Use the same orchestrator URL and FQDN as before:

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

setup ends with "approve (adopt) it". After a move that is not needed. Check
the log instead:

```bash
sudo journalctl -u nurproxy-agent@work.service -n 30 --no-pager
```

It should show `Agent adopted (status: ...)`, and the dashboard shows the
agent online under its old name, without a new pending agent. If the log says
`Waiting for adoption...` with a new agent ID, the identity was not found:
stop `nurproxy-agent@work.service`, reject the new pending agent in the
dashboard, put the old `agent-id`, `token` and `cert.key` into the data dir as
in step 5, and start the unit again.

### 8. Set up the root helper

Run `helper-bootstrap --instance work` and enroll the Hello as in
[step 3 of the setup](#3-set-up-its-root-helper).

### 9. Check and clean up

Make a change for this agent in the dashboard (for example save a domain) and
check that the vhosts now point at the instance's certificate directory:

```bash
sudo grep -h 'ssl_certificate' /etc/nginx/nurproxy-work/conf.d/*.conf
```

The paths should start with `/var/lib/nurproxy-agent/instances/work/certs/`.
While a vhost still points into the old data dir, keep that directory: a
missing certificate makes `nginx -t` fail for every agent on the host.

Afterwards remove what the old setup left: its unit file (for example
`/etc/systemd/system/nurproxy-agent-work.service`, then
`sudo systemctl daemon-reload`) and its env file. Once you are sure you do not
need to go back, also remove the old data dir and, if it is not
`nurproxy-work`, the old user.

### Going back

Before step 8 you can return to the old agent:

1. Stop and disable `nurproxy-agent@work.service`.
2. Put back the old include line. If setup or you added one to `nginx.conf`,
   remove it (see [Remove the include](#3-remove-the-include)).
3. Give the include directory its old owner, group write and setgid bit again
   (see [Existing-mode permissions](existing-proxy-permissions)).
4. Put back the sudoers file and the `proxy_test_cmd` and `proxy_reload_cmd`
   lines in `agent.yaml`.
5. Undo group changes: the old primary group, and the group `nurproxy` if
   setup took the user out of it.
6. Give the old data dir its old owner, if you changed it in step 5.
7. Start the old unit with `sudo systemctl enable --now nurproxy-agent-work.service`.

After the helper is enrolled, the orchestrator only sends this agent changes
that need its helper, and an enrollment cannot be withdrawn. The hand-built
agent cannot apply them, so going back is no longer a real option.

## Removing an instance

There is no command for this. `nurproxy-agent uninstall` only removes the
default agent; do not run it for an instance. These steps undo what setup and
`helper-bootstrap` created, for the instance `work` on nginx:

### 1. Delete the agent in its dashboard

**Edit → Delete agent**, see [Agents](agents#deleting-an-agent).

### 2. Stop and disable its units

```bash
sudo systemctl disable --now nurproxy-agent@work.service nurproxy-agent-helper@work.socket
sudo systemctl stop nurproxy-agent-helper@work.service
```

### 3. Remove the include

Find the two lines setup added:

```bash
sudo grep -n -A1 '# nurproxy-agent instance work' /etc/nginx/nginx.conf
```

Delete the marker line and the `include` line under it with an editor, then
test and reload:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

On Apache the lines are in `apache2.conf` or `httpd.conf`; test with
`sudo apache2ctl configtest` (RHEL: `sudo apachectl configtest`) and reload
`apache2` or `httpd`.

### 4. Remove the instance's files

```bash
sudo rm -rf /etc/nginx/nurproxy-work /etc/nurproxy-agent/instances/work /var/lib/nurproxy-agent/instances/work
sudo rm -f /etc/nginx/nginx.conf.nurproxy-work.bak
```

### 5. Remove the user and its group

```bash
sudo userdel nurproxy-work
getent group nurproxy-work >/dev/null && sudo groupdel nurproxy-work
```

Keep the group `nurproxy-locks`: the default agent and other instances use it.

Removing the `.deb` or `.rpm` package stops and disables every instance's
units, but leaves their users, files and include lines in place. Removing the
AUR package stops nothing; do step 2 for every instance first.

## Troubleshooting

### setup and helper-bootstrap

| Message | What to do |
|---|---|
| `the template unit nurproxy-agent@.service is not installed` | Install or upgrade the agent from a package that ships it (see [Requirements](#requirements)). |
| `no nginx or Apache configuration found on this host` | An instance manages an existing nginx or Apache. Install and configure one first. |
| `both nginx and Apache are configured on this host` | Pass `--proxy-type nginx` or `--proxy-type apache`. |
| `found more than one apache configuration; set it up by hand` | Both the Debian and the RHEL Apache layout exist. setup cannot choose. |
| `cannot find a single 'http {' block closed by a line of its own` | Add the `include` line the message names at the end of the `http` block yourself and run setup again; it then sees the include and leaves the file alone. |
| `nginx -t rejected the new include, /etc/nginx/nginx.conf is restored` | The host's configuration fails its test. Run `sudo nginx -t`, fix what it reports and run setup again. |
| `<dir> exists with owner ... setup expects ...` | A directory from an earlier setup has another owner or a wider mode, for example a group-writable include directory. Set the owner and mode the message names (see [What is on the host](#what-is-on-the-host)). |
| `user nurproxy-work has nurproxy as its primary group` | Run the `usermod --gid` command from the message, then setup again. |
| `--api-port N is already used by ...` | The default agent or another instance has that port. Pick another one or leave `--api-port` out. |
| `--api-port N is in use on this host`, `no free API port between 8781 and 8879` | Pick a free port with `--api-port`. `sudo ss -ltnp` shows what listens where. |
| `... sets NP_API_PORT=N, which ... uses too` | Two instances have the same port in their `agent.env`. Run setup for one of them with another `--api-port`. |
| `restarting nurproxy-agent@work.service after its groups changed: ... (the next setup run retries it)` | setup restarts the agent when it added the user to `nurproxy-locks` or took it out of `nurproxy`, because a running process keeps its old groups. Look at the agent's log for why the restart failed, then run setup again. |
| `invalid instance name`, `instance name "helper" is reserved` | See the name rules under [Requirements](#requirements). |
| `Root helper bootstrap cannot read agent identity` | The instance's data dir has no `agent-id`: the agent has never started, or `--instance` names another instance. Check `systemctl status nurproxy-agent@work.service` and its log. |
| `Root helper bootstrap refuses implicit trust or target rotation` | The helper is already pinned to another agent, orchestrator or proxy. NurProxy does not switch that silently. |

### The unit does not start

When `systemctl is-active nurproxy-agent@work.service` prints `failed` or
`activating`, read why:

```bash
systemctl status nurproxy-agent@work.service
sudo journalctl -u nurproxy-agent@work.service -n 50 --no-pager
```

| What you see | What to do |
|---|---|
| `status=216/GROUP` | The group `nurproxy-locks` is missing, and systemd does not start the unit without it. Run `sudo systemd-sysusers`. |
| `agent instance "work" in existing mode needs its own proxy_config_dir (NP_PROXY_CONFIG_DIR)` | `NP_PROXY_CONFIG_DIR` is missing from `agent.env`. Run setup again. |
| `agent instance "work" cannot use the default instance's data dir ...` | `NP_DATA_DIR` or `data_dir` in `agent.yaml` names the default agent's data dir. Remove it. |
| Changes are not applied and `systemctl status nurproxy-agent-helper@work.service` shows it failed | Check `idle_exit_seconds` in `/etc/nurproxy-agent/instances/work/root-helper.json` (see [Root helper](security#root-helper)) and `journalctl -u nurproxy-agent-helper@work.service`. |

### Other problems

- **The agent never appears as Pending.** It cannot reach the orchestrator.
  Read its log (`journalctl -u nurproxy-agent@work.service`) and see
  [Agent can't connect](agent-reachability).
- **Changes are not applied** after approval. Check that the helper is
  enrolled (step 3) and its socket is active.
- **`config dir belongs to another agent instance`** in the agent's health:
  the agent's `NP_PROXY_CONFIG_DIR` lies in another instance's tree or in the
  default agent's layout (for example `/etc/nginx/conf.d`). Point it at
  `/etc/nginx/nurproxy-work/conf.d`, or run setup again.
- **`config dir is managed by another agent`** in the agent's health: two
  agents use the same directory. The message names the owner of the lock
  file; see [Several agents on one
  host](existing-proxies#several-agents-on-one-host).
- **One operator's broken file stops the other's changes.** `nginx -t` checks
  the whole host configuration, so every agent on the host waits until it is
  fixed.

See also: [Managing existing proxies](existing-proxies), [Agents](agents),
[Agent upgrades](agent-upgrades), [Security](security).
