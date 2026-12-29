# Agent instances

An **agent instance** is a second (or third) NurProxy agent on a host that
already runs one. The agents share the host's nginx or Apache. Each one has
its own name, system user, data, local API port and orchestrator.

The agent you install first is the **default agent** (`nurproxy-agent.service`).
You create a named instance with one command,
`nurproxy-agent setup --instance <name>`, and it runs as
`nurproxy-agent@<name>.service`.

Go straight to what you need:

- [Set up a new instance](#setting-it-up)
- [Move a second agent you built by hand](agent-instances-move)
- [Remove an instance](#removing-an-instance)
- Fix one that [does not start](#the-unit-does-not-start) or [does not apply
  changes](#other-problems)

Terms on this page:

- **vhost**: the nginx or Apache configuration file of one domain.
- **include directory**: the instance's own directory for its vhosts. The main
  nginx or Apache configuration includes it. The agent's settings call it
  `NP_PROXY_CONFIG_DIR`, its health messages "config dir".
- **root helper**: a small service that runs as root. It writes the vhosts and
  certificates and tests and reloads nginx or Apache, because the instance's
  agent has no rights to do that itself.

## When you need it

- Two operators share one edge server and each has their own orchestrator. For
  example, your private NurProxy already runs on the host, and a company wants
  to manage its own domains on the same nginx with its own NurProxy.
- nginx or Apache already serves other things on the host, and both NurProxy
  setups should use it instead of replacing it.

## When you don't

- **You have one orchestrator.** Add the domains to the agent you already have,
  because one agent serves all domains that orchestrator assigns to the host.
- **You want a second agent with the built-in Caddy.** `setup --instance` never
  sets one up. An instance uses the host's nginx or Apache, so that proxy has
  to be the one on ports 80 and 443. If your default agent runs the built-in
  Caddy, it holds those ports itself: switch it to [existing
  mode](existing-proxies) on the same nginx or Apache first.

## Requirements

**On the host**

- Root.
- nginx or Apache, with its main configuration in the usual place (see [Proxy
  files](#proxy-files)). `sudo ss -ltnp 'sport = :443'` shows who holds
  port 443. `caddy` means the built-in Caddy, see above.
- The `nurproxy-agent` package (`.deb`, `.rpm` or AUR) in version 0.8.0 or
  newer. It ships `nurproxy-agent@.service`, the unit file systemd starts for
  every instance name. Check both:

```bash
systemctl cat nurproxy-agent@.service
systemctl cat nurproxy-agent.service | grep ExecStart
```

| Result | What to do |
|---|---|
| The first prints a unit with `User=nurproxy-%i` | Go on. |
| "No files found", and `ExecStart` is `/usr/bin/nurproxy-agent` | The package is too old. Upgrade it with your package manager, or see the [README](https://github.com/NurRobin/NurProxy#install). |
| "No files found", and `ExecStart` is `/usr/local/bin/nurproxy-agent` | The default agent came from `install.sh`. Stop here: instances need the package, and moving that agent to the package is not covered by this wiki. [Open an issue](https://github.com/NurRobin/NurProxy/issues) before you try. |
| "No files found" for both | No agent is installed as a system service. Install the package as the [README](https://github.com/NurRobin/NurProxy#install) describes. Homebrew and container installs cannot run instances. |

Upgrading the package restarts the agents, see [Updates](#updates).

**At the orchestrator**

- **This host** has to reach it.
- It should run the agent's release or a newer one, as for every agent. An
  older one does not know instances, so it shows the command for
  [step 3](#3-set-up-its-root-helper) without `--instance`.
- The new agent needs an FQDN inside one of that orchestrator's DNS zones (see
  [DNS anchor](agents#dns-anchor-fqdn)). Do not reuse the default agent's
  FQDN, because each orchestrator manages the records of its agent's FQDN. Both
  names may point at the same IP.

**A name for the instance**

1 to 32 lowercase letters, digits and dashes, not starting or ending with a
dash. `default` means the default agent; `helper` and `locks` are reserved.

## Setting it up

The example on this page is a Debian host with nginx and a default agent for a
private orchestrator. You add a second agent named `work` for the orchestrator
at `https://orchestrator.example.com`, with the FQDN `edge-work.example.com`.

### 1. Run setup

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

Add these flags if they apply (more under [Options](#options)):

- `--proxy <url>` if the host reaches the orchestrator only through an outbound
  proxy. Pass it on every later run too.
- `--proxy-type nginx|apache` if both are configured on the host.

If you leave out `--orchestrator` or `--fqdn`, setup asks for them. It also
checks whether the orchestrator answers from this host. If it does not, you only
get a warning. Follow it up anyway, because this is the most common reason a new
agent never shows up in the dashboard (see [Agent can't
connect](agent-reachability)).

The first run prints this (shortened):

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

The agent is starting and will register with the orchestrator.
Open the dashboard and approve (adopt) it to finish.
Once it is approved, pin its root helper with: sudo nurproxy-agent helper-bootstrap --instance work --orchestrator <URL> --proxy-kind <nginx|apache>
```

The last line is [step 3](#3-set-up-its-root-helper). Do it after the approval.

If something fails, setup stops with `setup failed: ...` and the reason. Fix it
(see [Troubleshooting](#troubleshooting)) and run the same command again. setup
continues where it stopped.

Then check that the agent runs and waits for approval:

```bash
systemctl is-active nurproxy-agent@work.service
sudo journalctl -u nurproxy-agent@work.service -n 30 --no-pager
```

The first command prints `active`. Among the startup lines in the log you find:

```text
  Instance:     work (reports only its own proxy config dir)
Waiting for adoption... (agent ID: ...)
```

If the unit is not `active`, see [The unit does not
start](#the-unit-does-not-start).

### 2. Approve it in the dashboard

Open the dashboard of the orchestrator you gave setup
(`https://orchestrator.example.com`). Under **Agents** the new agent is
**Pending**. Approve it like any other agent (see [Agents](agents#lifecycle)).
Older texts and log lines call this "adopt". In the dialog:

- Choose any name. `edge-work` is prefilled from the FQDN, and it does not have
  to match the instance name.
- Pick the zone that contains the instance's FQDN and the same [DNS
  mode](dns-modes) you would pick for this host anyway, because the instance has
  the host's public address.

The agent's log then shows `Agent adopted (status: ...)`.

The default agent's orchestrator never sees the `work` agent, and the `work`
agent's orchestrator never sees the default agent.

Do not click **Set up Existing (nginx)** on the instance's page. setup has
already done that part. If you apply the permissions the dialog suggests, the
next setup run refuses the include directory.

### 3. Set up its root helper

Do this right after approving the agent. Only the root helper can write the
instance's vhosts (see [The unit](#the-unit)), so the agent cannot apply any
change until the helper is enrolled.

```bash
sudo nurproxy-agent helper-bootstrap --instance work \
  --orchestrator https://orchestrator.example.com \
  --proxy-kind nginx
```

- On an Apache host, use `--proxy-kind apache`.
- `--orchestrator` must be exactly the `NP_ORCHESTRATOR` in
  `/etc/nurproxy-agent/instances/work/agent.env`. The command does not read that
  file itself.
- If you use an outbound proxy, set it for this command too:

```bash
sudo env HTTPS_PROXY=http://proxy.example.com:3128 \
  nurproxy-agent helper-bootstrap --instance work \
  --orchestrator https://orchestrator.example.com \
  --proxy-kind nginx
```

The command logs in at the orchestrator as the agent, fetches the
orchestrator's signing key and **pins** it. From then on the helper accepts only
requests signed with that key.

It prints one line of JSON, the helper's **Hello**, with its ID, build and
public key. The orchestrator uses the public key to check the helper's answers
from then on. Enter the line in the dashboard:

1. Open the agent and go to **Diagnosis & recovery**.
2. Click **Enroll helper…** and paste the whole JSON line.
3. Click **Verify and enroll helper**.

The dashboard then shows **Recovery helper enrolled**. The helper's private key
never leaves the host.

You can also copy the `helper-bootstrap` command from that section. Compare its
`--orchestrator` with `NP_ORCHESTRATOR` before you run it, because the dashboard
fills in **Settings → Address for agents** or, if that is empty, the address
your browser uses (see [Orchestrator behind a reverse proxy or
VPN](agents#orchestrator-behind-a-reverse-proxy-or-vpn)).

Until the helper is enrolled, that section says **Root helper not set up**. A
named instance needs its helper for every change.

Check the helper's socket:

```bash
systemctl is-active nurproxy-agent-helper@work.socket
```

It prints `active`. The helper service itself
(`nurproxy-agent-helper@work.service`) starts on demand and is usually
inactive.

### 4. Add domains

Add servers and domains for the agent in its dashboard as usual. The vhosts
appear as `nurproxy-*.conf` files in the instance's include directory (for
Apache see [Proxy files](#proxy-files)):

```bash
ls -l /etc/nginx/nurproxy-work/conf.d/
```

## Options

- `--proxy-type nginx|apache`: needed only when both nginx and Apache are
  configured on the host. Without it setup uses the one it finds.
  (`helper-bootstrap` calls the same choice `--proxy-kind`.)
- `--api-port N`: the agent's local API port. Without it setup keeps the port
  the instance already has, or takes the first free port from 8781 to 8879.
  It never takes 8780 (the default agent's), a port another instance uses, or
  a port that something else on the host listens on.
- `--proxy URL`: an outbound proxy for the agent's connection to its
  orchestrator. This has nothing to do with nginx or Apache.
  - Schemes: `http`, `https`, `socks5`, `socks5h`.
  - setup writes `HTTPS_PROXY`, `HTTP_PROXY` and
    `NO_PROXY=localhost,127.0.0.1,::1` into the instance's `agent.env`.
  - `--proxy -` reads the URL from stdin, which keeps it out of the shell
    history.
  - A URL with spaces, quotes, `\`, `$` or a backtick is refused.
    Percent-encode those characters.
- `--data-dir`, `--user` and `--bin` cannot be combined with `--instance`. The
  instance's unit fixes them.

### Running setup again

Use the full command, with every flag that applied the first time:

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

setup writes `agent.env` anew on every run, so a flag you leave out can change
something:

| Flag | Without it |
|---|---|
| `--orchestrator`, `--fqdn` | setup asks for them; it does not take them from `agent.env` |
| `--proxy` | the proxy is **removed** from `agent.env`, with a warning |
| `--api-port` | the port stays as it is |
| `--proxy-type` | setup detects the proxy again, so pass it if both are configured |

The current values are in `/etc/nurproxy-agent/instances/work/agent.env`. If
the answers are the same, setup changes nothing. Otherwise it restarts the
agent. Two setup runs on one host wait for each other.

### Your own settings

Do not add lines to `agent.env`. The next setup run removes them. Put your
settings into a second file, in the same `NAME=value` form:

```bash
sudoedit /etc/nurproxy-agent/instances/work/extra.env
```

```ini
NP_LOG_LEVEL=debug
NP_PROXY_LOG_PATHS=/var/log/nginx/access.log,/var/log/nginx/error.log
```

Then tell the unit to read it. `sudo systemctl edit nurproxy-agent@work.service`
opens an editor; add:

```ini
[Service]
EnvironmentFile=/etc/nurproxy-agent/instances/work/extra.env
```

Restart the agent with `sudo systemctl restart nurproxy-agent@work.service`, now
and after every later change to the file.

`extra.env` wins over `agent.env`, so leave out what setup writes (see
[The env file](#the-env-file)). The one exception is a `NO_PROXY` of your own
next to `--proxy`. It replaces setup's value, so start it with
`localhost,127.0.0.1,::1`.

`agent.yaml` in the data dir works too, for the settings that have a key there.
Environment variables win over it.

## What is on the host

For the instance `work`:

| Path | What |
|---|---|
| `nurproxy-agent@work.service` | the agent, from the template unit `nurproxy-agent@.service` |
| `nurproxy-agent-helper@work.socket`, `nurproxy-agent-helper@work.service` | its root helper; the socket is `/run/nurproxy-agent-helper/work.sock` |
| user and group `nurproxy-work` | the agent runs as this user |
| group `nurproxy-locks` | shared by all agents on the host; it may only write the lock directory `/run/nurproxy-agent-locks` (see [the config dir lock](existing-proxies#the-config-dir-lock)) |
| `/etc/nurproxy-agent/instances/work/agent.env` | the agent's settings, written by setup (root:nurproxy-work, 0640) |
| `/etc/nurproxy-agent/instances/work/root-helper.json` | the root helper's pinned configuration (after step 3) |
| `/var/lib/nurproxy-agent/instances/work/state/` | the agent's data dir (nurproxy-work, 0700), see below |
| `/var/lib/nurproxy-agent/instances/work/helper/`, `certs/` | the helper's store and the certificates it installs for nginx (root, 0700) |
| `/var/lib/nurproxy-agent/instances/work/auth/`, `errorpages/` | basic-auth files and custom error pages; the helper creates them when a domain needs them |
| `/var/lib/nurproxy-agent/instances/work/helper-staging/` | where the agent hands files to the helper (root:nurproxy-work, 0770) |

### Proxy files

| | nginx | Apache on Debian, Ubuntu | Apache on RHEL family |
|---|---|---|---|
| Main configuration | `/etc/nginx/nginx.conf` | `/etc/apache2/apache2.conf` | `/etc/httpd/conf/httpd.conf` |
| Include directory (root, 0755) | `/etc/nginx/nurproxy-work/conf.d` | `/etc/apache2/nurproxy-work` | `/etc/httpd/nurproxy-work/conf.d` |
| Include line | `include <dir>/*.conf;` | `IncludeOptional <dir>/*.conf` | `IncludeOptional <dir>/*.conf` |
| Configuration test | `sudo nginx -t` | `sudo apache2ctl configtest` | `sudo apachectl configtest` |
| Reload | `sudo systemctl reload nginx` | `sudo systemctl reload apache2` | `sudo systemctl reload httpd` |

Before setup adds the include line, it saves a copy of the main configuration
next to the original, with `.nurproxy-work.bak` appended to the name.

### The data dir

The data dir has the same layout as any agent's data dir, including a
subdirectory that is also called `state`:

```text
/var/lib/nurproxy-agent/instances/work/state/
├── agent-id, token     the agent's identity at its orchestrator, written at the first start
├── cert.key            the key that encrypts its stored certificates and state
├── certs/              certificates the agent keeps itself until its helper is enrolled
├── agent.yaml          settings, if you or the dashboard wrote some
└── state/
    ├── last-applied.bin    the last configuration it applied, so it can start without the orchestrator
    └── tunnel.bin          its Cloudflare Tunnel assignment, if any
```

Once the helper is enrolled, it installs the certificates nginx reads into
`instances/work/certs/`. For tunnels see [Cloudflare
Tunnel](agents#tunnel-edge-cloudflare-tunnel).

`/var/lib/nurproxy-agent/instances` and `/var/lib/nurproxy-agent/instances/work`
belong to root, and the agent cannot write to them. Keep it that way. setup
and `helper-bootstrap` refuse to continue if one of them is owned by someone else
or writable by a group.

### The env file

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

With `--proxy` it also contains `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`.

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

In Apache it goes at the end of the file, with the same marker line above it.

After the change, setup runs the configuration test. If it fails, setup puts the
original file back and stops. setup does not reload the proxy. The include takes
effect at the next reload, which the root helper does with the first change it
applies.

setup only looks at the main configuration file. If another file already includes
the directory (for example one in `/etc/nginx/conf.d`), setup does not see that
and adds a second include.

### The unit

The instance's unit runs as `nurproxy-work` in a tight sandbox. `/etc` and most
of the system are read-only. The agent may only write its `state/` and
`helper-staging/` directories and the lock directory. The unit also sets
`NoNewPrivileges`, so `sudo` cannot work inside it.

Everything that needs root therefore goes through the root helper. Group write on
the include directory and a sudoers rule, which [Existing-mode
permissions](existing-proxy-permissions) describes for other setups, have no
effect here.

## The root helper

Each instance has its own root helper, set up with `helper-bootstrap --instance`.
It may do less than the default agent's helper:

- It may write only into its own include directory and its own directories in
  `/var/lib/nurproxy-agent/instances/work/` (`helper/`, `certs/`, `auth/`,
  `errorpages/`, `helper-staging/`), plus one drop-in for its own agent unit.
  The paths come from the instance name, never from a request or its config
  file.
- It may test and reload the shared proxy and fix the access rights of its own
  staging directory. The drop-in adds writable paths that are missing in the
  agent unit's sandbox.
- It may not start or restart the proxy, install packages or open firewall
  ports. Those affect the whole host, so the default agent's helper does
  them, or you do them on the host. If a fix on the agent page needs one of
  them, the page says so.

Like the default agent's helper, it starts on demand and exits when idle. The
idle time is `idle_exit_seconds` in
`/etc/nurproxy-agent/instances/work/root-helper.json` (see [Root
helper](security#root-helper)).

Running `helper-bootstrap` again for the same agent only refreshes the build
it is pinned to. If the agent, its user, the orchestrator's key, the proxy kind
or the proxy binary differ from what is pinned, it refuses with
`Root helper bootstrap refuses implicit trust or target rotation`, because
NurProxy never moves an enrolled helper to another agent, orchestrator or proxy
on its own.

## Updates

Upgrade named instances with the package manager. Self-update from the dashboard
does not work for them, because they run `/usr/bin/nurproxy-agent`, which belongs
to the package manager. The agent page says so too (see [Agent
upgrades](agent-upgrades#hosts-that-refuse)).

### .deb and .rpm

An upgrade with `apt upgrade` or `dnf upgrade`:

1. stops the default agent and every instance's agent, helper socket and
   helper, and stops the upgrade with `NurProxy cannot stop <unit>; stop it by
   hand and run the upgrade again.` if one does not stop;
2. re-pins every root helper to the new build (`nurproxy-agent
   helper-refresh-build`);
3. starts the agents and helper sockets that ran before.

If the upgrade stops early, for example because a unit does not stop, the script
starts the units that ran before again. If one agent or socket does not start,
the others still come back. A failed upgrade ends with an error, and the lines
above it name the cause. Then:

1. Fix what those lines name.
2. Run the package script again: `sudo dpkg --configure -a` on `.deb`,
   `sudo dnf reinstall nurproxy-agent` on `.rpm`.

The second run also starts the units the first one left stopped. It leaves out
units that are disabled and instances you have removed, and says so. To run a disabled unit anyway, start it yourself:

```bash
sudo systemctl start nurproxy-agent-helper@work.socket nurproxy-agent@work.service
```

**Exception:** if the script says `NurProxy keeps nurproxy-agent.service
stopped`, do not start the default agent by hand and do not reboot before the
second run has succeeded. Its data may be only partly moved to
`/var/lib/nurproxy-agent/state`. Started now, it could register as a new agent or
create a second key.

The script moves only the default agent's own data into `state/`. It leaves
anything else directly in `/var/lib/nurproxy-agent` where it is and names it with
`NurProxy leaves <path> alone`. That is not an error.

Check the instances after every upgrade, because the package's closing message
only covers the default agent:

```bash
systemctl list-units --all 'nurproxy-agent@*' 'nurproxy-agent-helper@*'
```

Every `nurproxy-agent@<name>.service` and every helper `.socket` should be
`active`. A helper `.service` is usually `inactive`.

### AUR

The AUR package runs no upgrade script, so you do its work by hand after the
upgrade with your AUR helper. Name every instance in the `stop`, `start` and
`restart` commands:

```bash
sudo nurproxy-agent helper-refresh-build
sudo systemctl stop nurproxy-agent-helper.service nurproxy-agent-helper@work.service
sudo systemctl reset-failed 'nurproxy-agent-helper*'
sudo systemctl start nurproxy-agent-helper.socket nurproxy-agent-helper@work.socket
sudo systemctl restart nurproxy-agent.service nurproxy-agent@work.service
```

Until you do this, the root helpers are pinned to the old build and refuse to
work. Restarting only the agents does not change that.

## Removing an instance

Do not run `nurproxy-agent uninstall` for an instance. It only removes the
default agent, with `--purge` including that agent's data, and leaves every
instance alone. There is no command that removes an instance. These steps undo by
hand what setup and `helper-bootstrap` created, here for the instance `work` on
nginx.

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

For Apache, the files and commands are under [Proxy files](#proxy-files).

### 4. Remove the instance's files

```bash
sudo rm -rf /etc/nginx/nurproxy-work /etc/nurproxy-agent/instances/work /var/lib/nurproxy-agent/instances/work
sudo rm -f /etc/nginx/nginx.conf.nurproxy-work.bak
sudo rm -rf /etc/systemd/system/nurproxy-agent@work.service.d
sudo systemctl daemon-reload
```

The directory `nurproxy-agent@work.service.d` exists only if you or the helper
added a drop-in to the unit. If you leave it, a later instance with the same
name picks it up.

### 5. Remove the user and its group

```bash
sudo userdel nurproxy-work
getent group nurproxy-work >/dev/null && sudo groupdel nurproxy-work
```

Keep the group `nurproxy-locks`. The default agent and other instances use it.

If you remove the `.deb` or `.rpm` package, it stops and disables every
instance's units but leaves their users, files and include lines in place.
Removing the AUR package stops nothing, so do step 2 for every instance first.

## Troubleshooting

"Run setup again" below always means the full command from [Running setup
again](#running-setup-again).

### Messages from setup, helper-bootstrap and upgrades

| Message | What to do |
|---|---|
| `the template unit nurproxy-agent@.service is not installed` | Install or upgrade the agent from a package that ships it (see [Requirements](#requirements)). |
| `no nginx or Apache configuration found on this host` | An instance manages an existing nginx or Apache. Install and configure one first. |
| `both nginx and Apache are configured on this host` | Pass `--proxy-type nginx` or `--proxy-type apache`. |
| `found more than one apache configuration; set it up by hand` | Both the Debian and the RHEL Apache layout exist. setup cannot choose. |
| `cannot find a single 'http {' block closed by a line of its own` | Add the `include` line the message names at the end of the `http` block yourself and run setup again; it then sees the include and leaves the file alone. |
| `nginx -t rejected the new include, /etc/nginx/nginx.conf is restored` | The host's configuration fails its test. Run `sudo nginx -t`, fix what it reports and run setup again. |
| `<dir> exists with owner ... setup expects ...` | A directory from an earlier setup has another owner or a wider mode, for example a group-writable include directory. Set the owner and mode the message names (see [What is on the host](#what-is-on-the-host)) and run setup again. |
| `user nurproxy-work has nurproxy as its primary group` | Run the `usermod --gid` command from the message, then setup again. |
| `--api-port N is already used by ...` | The default agent or another instance has that port. Pick another one or leave `--api-port` out. |
| `--api-port N is in use on this host`, `no free API port between 8781 and 8879` | Pick a free port with `--api-port`. `sudo ss -ltnp` shows what listens where. |
| `... sets NP_API_PORT=N, which ... uses too` | Two instances have the same port in their `agent.env`. Run setup for one of them with another `--api-port`. |
| `restarting nurproxy-agent@work.service after its groups changed: ... (the next setup run retries it)` | setup restarts the agent when it added the user to `nurproxy-locks` or took it out of `nurproxy`, because a running process keeps its old groups. Look at the agent's log for why the restart failed, then run setup again. |
| `invalid instance name`, `instance name "helper" is reserved` | See the name rules under [Requirements](#requirements). |
| `Root helper bootstrap cannot read agent identity` | The instance's data dir has no `agent-id`: the agent has never started, or `--instance` names another instance. See [The unit does not start](#the-unit-does-not-start). |
| `Root helper bootstrap cannot authenticate recovery authority` | The host cannot log in at the orchestrator URL you gave. Compare it with `NP_ORCHESTRATOR` in `agent.env`, and on a host behind an outbound proxy pass `HTTPS_PROXY` as in [step 3](#3-set-up-its-root-helper). |
| `Root helper bootstrap refuses implicit trust or target rotation` | The helper is already pinned to another agent, orchestrator or proxy; see [The root helper](#the-root-helper). |
| `NurProxy agent upgrade finished with errors`, `NurProxy agent upgrade failed` | A package upgrade did not finish or a unit did not come back; see [.deb and .rpm](#deb-and-rpm). |
| `NurProxy keeps nurproxy-agent.service stopped` | Do not start the agent by hand. Fix the error in the lines above and run the package script again; see [.deb and .rpm](#deb-and-rpm). |
| `NurProxy leaves <path> alone` | Nothing, if you know the directory. The upgrade does not touch data that is not the default agent's. For a hand-built agent see [Moving a hand-built agent](agent-instances-move). |

### The unit does not start

When `systemctl is-active nurproxy-agent@work.service` prints `failed` or
`activating` (systemd waits to restart it after an error), read why:

```bash
sudo systemctl status nurproxy-agent@work.service
sudo journalctl -u nurproxy-agent@work.service -n 50 --no-pager
```

| What you see | What to do |
|---|---|
| `status=216/GROUP` | The group `nurproxy-locks` is missing, and systemd does not start the unit without it. Run `sudo systemd-sysusers`. |
| `status=217/USER` | The user `nurproxy-work` is missing. Run setup again; it creates it. |
| `permission denied` on a file in the data dir, for example `agent-id` | Files in the data dir belong to another user, usually after a copy. Run `sudo chown -R nurproxy-work:nurproxy-work /var/lib/nurproxy-agent/instances/work/state`. |
| `loading config file .../agent.yaml: ...` | `agent.yaml` in the data dir is not valid YAML or has a wrong value. Fix the line the message names. |
| `agent instance "work" in existing mode needs its own proxy_config_dir (NP_PROXY_CONFIG_DIR)` | `NP_PROXY_CONFIG_DIR` is missing from `agent.env`. Run setup again. |
| `agent instance "work" cannot use the default instance's data dir` | A changed unit or drop-in passes the default agent's `--data-dir`. Find it with `systemctl cat nurproxy-agent@work.service` and remove it. |
| Something else | Search the message in the [open issues](https://github.com/NurRobin/NurProxy/issues). If it is not there, open one with the output of the two commands above, `nurproxy-agent -version` and your distribution. Remove names, addresses and tokens first. |

After the fix, start the agent and check it:

```bash
sudo systemctl reset-failed nurproxy-agent@work.service
sudo systemctl restart nurproxy-agent@work.service
systemctl is-active nurproxy-agent@work.service
```

### Other problems

Health messages appear on the agent's page in its dashboard.

- **The agent never appears as Pending.** It cannot reach the orchestrator. Read
  its log (`sudo journalctl -u nurproxy-agent@work.service -n 50 --no-pager`)
  and see [Agent can't connect](agent-reachability).
- **Changes are not applied** after approval. Check these causes in this order:
  - The helper is not enrolled: do [step 3](#3-set-up-its-root-helper).
  - `systemctl is-active nurproxy-agent-helper@work.socket` does not print
    `active`: run `sudo systemctl reset-failed nurproxy-agent-helper@work.socket`
    and `sudo systemctl start nurproxy-agent-helper@work.socket`.
  - The agent page shows **Root helper breaker is open**: see
    [below](#the-root-helper-breaker-is-open).
  - After an upgrade the helper is still pinned to the old build: see
    [AUR](#aur) or [.deb and .rpm](#deb-and-rpm).
  - `sudo systemctl status nurproxy-agent-helper@work.service` shows it failed:
    read `sudo journalctl -u nurproxy-agent-helper@work.service -n 50 --no-pager`.
    If you set `idle_exit_seconds` in
    `/etc/nurproxy-agent/instances/work/root-helper.json`, it must be 0 or
    between 10 and 86400; with any other value the helper does not start.
- `config dir belongs to another agent instance` in the agent's health:
  the agent's `NP_PROXY_CONFIG_DIR` lies in another instance's tree or in the
  default agent's layout (for example `/etc/nginx/conf.d`). Point it at
  `/etc/nginx/nurproxy-work/conf.d`, or run setup again.
- `config dir is managed by another agent` in the agent's health: two
  agents use the same include directory. The message names the owner of the
  lock file; see [The config dir lock](existing-proxies#the-config-dir-lock).
- `agent API cannot listen on ...` in the agent's health: another program
  took the instance's API port. The agent keeps working, but `nurproxy-agent
  apply` cannot reach it. Run setup again with another `--api-port`.
- **One operator's broken file stops the other's changes.** `nginx -t` checks
  the whole host configuration, so no agent on the host can apply changes until
  the file is fixed.

### The root helper breaker is open

An apply failed and the helper could not prove that it undid everything, so it
refuses every further change. The dashboard's message shows the default agent's
paths. For an instance, do this instead:

1. Fix the cause the message names until `sudo nginx -t` passes, then reload
   nginx.
2. Move the instance's breaker file away and restart its helper and agent:

```bash
sudo mv /var/lib/nurproxy-agent/instances/work/helper/breaker.json /root/nurproxy-work-breaker.json
sudo systemctl stop nurproxy-agent-helper@work.service
sudo systemctl restart nurproxy-agent@work.service
```

The message disappears after the next successful apply.

See also: [Moving a hand-built agent](agent-instances-move), [Managing existing
proxies](existing-proxies), [Agents](agents), [Agent upgrades](agent-upgrades),
[Security](security).
