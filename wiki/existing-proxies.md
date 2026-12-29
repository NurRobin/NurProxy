# Managing existing proxies

Every agent serves traffic through a **proxy backend**. There are two:

- **Built-in** (default) — the agent runs its own **Caddy** process and owns it
  and its config end to end. The packages and the install script do not
  include Caddy: install Caddy 2.7 or newer on the host (the Docker image has
  it already). See [Caddy for the built-in proxy](#caddy-for-the-built-in-proxy).
- **Existing** — the agent manages an **already-installed nginx or Apache** on the
  host. It writes that proxy's config files on disk and reloads the service, but
  leaves the process itself under your control (systemd, your package manager).

Pick **Existing** when the edge server already runs nginx/Apache for other things
and you want NurProxy to drive it rather than replace it. Otherwise stay on
**Built-in** — it's the simpler, lower-privilege path.

## Switching an agent to Existing

Switching is deliberately a two-touch action: configure it in the dashboard, then
confirm it once on the host. The privileged jump — from "talks to a local admin
API" to "can write `/etc/nginx` and reload the service" — only ever happens with a
shell present on the machine. The orchestrator can never flip an agent into a
host-file mutator on its own; see [Why a code, not a toggle](#why-a-code-not-a-toggle).

### In the dashboard

1. Open the agent and click **Set up Existing (nginx)** (or **(apache)**). The
   dialog **Set up Existing proxy** opens.
2. Confirm the detected proxy type and paths (config dir, test/reload commands).
   NurProxy fills these in from what it found on the host; adjust if your layout
   differs.
3. Click **Prepare & generate code**. You get a one-time **confirmation code**
   (`XXXX-XXXX`, valid ~15 minutes) and two ready-to-run commands.

### On the host

Run **one** of the two commands, matching how the agent is installed:

```bash
# package or install script:
sudo nurproxy-agent apply <CODE>

# a named instance (nurproxy-agent@work):
sudo nurproxy-agent apply <CODE> --instance work

# docker install:
docker exec <container> nurproxy-agent apply <CODE> --data-dir /data
```

The command finds the data directory of the installed service. If you run the
agent with a `--data-dir` of its own, add the same option here. Started with
`sudo`, it continues as the user that owns the data directory, so it never
writes the agent's files as root.

If it stops with `permission denied` on `agent.yaml`, an older version left that
file to root. The message contains the `chown` command that fixes it. The code
is still valid afterwards.

The agent authenticates with its **local identity** (the token in its data dir)
plus the code, pulls the change you prepared, writes it into `agent.yaml`, and
**hot-applies** it. There is **no agent restart** and no dropped connection — the
backend swaps live, the bundled Caddy is stopped cleanly if you're leaving
Built-in, and the dashboard reflects the new mode and health on the next
heartbeat.

### Why a code, not a toggle

The code binds *one* dashboard intent to *one* local apply. A remote "flip this
agent to Existing" button would let the orchestrator unilaterally turn any agent
into something that edits host files and reloads services — a privilege
escalation we don't want to exist. Keeping the apply on the host preserves the
control-plane trust boundary (the agent only ever dials out; the orchestrator
never reaches in) while still letting you configure everything from the
dashboard.

## Granting the required permissions

Existing mode needs exactly two privileges, and **neither is blanket `sudo`**:

1. **Write** the proxy's config directory — via group ownership, no sudo at
   runtime.
2. **Reload** the service — via a sudoers entry scoped to *exactly* the test +
   reload commands.

The agent probes both on apply (and at startup). A missing grant is **non-fatal**:
the agent stays connected and online, and the dashboard health card tells you
which grant is still missing. `nurproxy-agent apply` also **prints the exact
commands for your host** — with the detected agent user and absolute binary
paths — whenever a permission is missing, so you can copy them straight off the
terminal.

### 1. Write the managed config dirs via group ownership

Add the agent user to a dedicated group that owns the directories the agent
writes. No sudo is needed by the agent at runtime once this is set. Only these
directories get group write, never the whole config tree (Debian layout shown;
on RHEL it is `/etc/nginx/conf.d` or `/etc/httpd/conf.d` alone):

```bash
sudo groupadd -f nurproxy
sudo usermod -aG nurproxy <agent-user>
sudo mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
sudo chgrp nurproxy /etc/nginx/sites-available /etc/nginx/sites-enabled
sudo chmod g+ws /etc/nginx/sites-available /etc/nginx/sites-enabled
```

This step and the next are for the default agent. An instance set up with
`setup --instance` needs neither, see [Agent instances](agent-instances#the-unit).
For a named agent you set up by hand, use its own group `nurproxy-<name>` on its
own include directory. `nurproxy-agent apply` prints the right group.

The agent only ever writes its own `nurproxy-*.conf` files (plus the matching
`sites-enabled` symlink on Debian). It never rewrites your hand-written vhosts
without an explicit **Accept** in the drift-review flow.

### 2. Reload via a scoped sudoers entry

The reload is the only privileged command. Grant `NOPASSWD` for **exactly** the
test and reload commands — no wildcards, no shell. The line goes to a temporary
file first and is only installed when `visudo -cf` accepts it, so a typo can
never lock you out of sudo:

```bash
# nginx:
f=$(mktemp)
echo '<agent-user> ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload' > "$f"
sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" /etc/sudoers.d/nurproxy-agent
rm -f "$f"
```

For Apache, use the configtest + graceful-reload pair instead (and
`/etc/apache2/sites-available` / `sites-enabled` in step 1):

```bash
# apache:
f=$(mktemp)
echo '<agent-user> ALL=(root) NOPASSWD: /usr/sbin/apachectl configtest, /usr/sbin/apachectl graceful' > "$f"
sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" /etc/sudoers.d/nurproxy-agent
rm -f "$f"
```

The dashboard's **Set up Existing proxy** dialog prints exactly these commands
with your agent user and detected paths filled in.

> Pin **absolute** binary paths in both the sudoers line and the agent's
> test/reload commands. A bare `nginx` resolved off `$PATH` won't match a sudoers
> rule that names `/usr/sbin/nginx`.

For the full permission model — distro-specific config-dir paths, the
`agent.yaml` keys, systemd/Polkit and capabilities alternatives, and how the
agent surfaces a missing grant — see
[Existing-mode permissions](existing-proxy-permissions).

## What you're trading

Switching to Existing grants the agent **file-write + service-reload** rights on
the host, and — with central TLS — certificate **private keys live on the agent**.
That is the cost of letting NurProxy manage an already-installed proxy. It stays
**least privilege** (group ownership + a sudoers line scoped to two exact
commands), never blanket sudo. For the full threat-model note, read
[Existing-mode permissions → Threat model](existing-proxy-permissions) and the
[Security notes](security).

## Caddy for the built-in proxy

The agent looks for the Caddy it runs in this order:

1. `NP_CADDY_BINARY` (or `--caddy-binary`, or `caddy_binary` in `agent.yaml`).
   If that path is not an executable file, the agent reports it and does not
   fall back to another Caddy.
2. `/usr/lib/nurproxy-agent/caddy`.
3. `caddy` on `PATH`.

At start the agent logs which Caddy it uses and its version, and reports the
version to the orchestrator (agent page: *Built-in (Caddy 2.8.4)*).
`nurproxy-agent setup` checks the same and says what is missing.

- **Version.** Caddy 2.7 or newer is needed for domains behind Cloudflare to
  see the visitor's address (`CF-Connecting-IP`). An older Caddy serves
  everything else; the agent logs a warning and the dashboard shows a note
  on the agent and on such domains. Some distributions ship older versions
  (Ubuntu 26.04: 2.6.2). Caddy's own package repositories carry the
  current one: <https://caddyserver.com/docs/install>.
- **caddy.service.** A Caddy package starts its own `caddy.service`, which
  takes ports 80 and 443 before the agent's Caddy can. The agent names it in
  the error when the bind fails, and `setup` warns about it. Stop it and keep
  it from coming back:

  ```bash
  sudo systemctl disable --now caddy
  sudo systemctl mask caddy
  sudo systemctl restart nurproxy-agent
  ```

  Masking does not uninstall the package, so the binary stays and is updated
  with the system.

## Several agents on one host

Two operators can share one nginx or Apache, each with its own agent and
orchestrator (for example a private one and a company one). The second agent
is a **named instance**, `nurproxy-agent@<name>`. One command sets it up with its
own user, data dir, API port and include directory:

```bash
sudo nurproxy-agent setup --instance work \
  --orchestrator https://orchestrator.example.com \
  --fqdn edge-work.example.com
```

Afterwards you approve it and set up its root helper. [Agent
instances](agent-instances) has every step, updates, removal and error messages.
If you already set up a second agent by hand, see [Moving a hand-built
agent](agent-instances-move).

These rules apply to every agent on a shared host. `setup --instance` takes care
of the config dir, data dir and API port for you.

- **Own config dir per agent.** Point each agent at its own directory with
  `NP_PROXY_CONFIG_DIR` and include that directory from the main config:
  - nginx: `/etc/nginx/nurproxy-<name>/conf.d`, from `nginx.conf`;
  - Apache on Debian/Ubuntu: `/etc/apache2/nurproxy-<name>`, with
    `IncludeOptional` from `apache2.conf`;
  - Apache on RHEL-family systems: `/etc/httpd/nurproxy-<name>/conf.d`, with
    `IncludeOptional` from `httpd.conf`.
- **Never share a config dir.** An agent only adopts, checks and removes files
  in its own directory. If two agents share one, each takes the other's
  `nurproxy-*.conf` for its own and removes the ones its orchestrator does not
  know. The packages guard against this, see [The config dir
  lock](#the-config-dir-lock).
- **Never add an instance user to the group `nurproxy`.** That group opens the
  default agent's root helper socket and its `agent.env`.
- **Own data dir.** The data dir holds the agent's identity, token and
  `agent.yaml`. A named agent uses `/var/lib/nurproxy-agent/instances/<name>/state`
  unless `NP_DATA_DIR` (or `data_dir` in its `agent.yaml`) names another one.
  It refuses to start with the first agent's `/var/lib/nurproxy-agent` or
  `/var/lib/nurproxy-agent/state`, because two agents sharing them would
  register as one. Name the instance with `NP_INSTANCE` or `-instance`, not
  only in `agent.yaml`: the agent looks for `agent.yaml` in the instance's
  data dir, so a name found only in the first agent's file is refused too.
- **Own API port.** The local agent API listens on 127.0.0.1:8780 by default.
  Every other agent needs its own `NP_API_PORT`. setup picks a free one from
  8781 on.
- **Own Caddy admin port.** An agent in built-in mode talks to its bundled
  Caddy on 127.0.0.1:2019. Give a second built-in agent another one with
  `NP_CADDY_ADMIN_PORT`. It also needs its own
  `NP_CADDY_HTTP_PORT`/`NP_CADDY_HTTPS_PORT` or `NP_CADDY_LISTEN_HOST`, because
  only one process can bind :80/:443 on an address. `setup --instance` does not
  set up such an agent. Agents in existing mode do not use the admin port.
- **Named agents see only their own directory.** A named agent in existing
  mode refuses to start without its own `NP_PROXY_CONFIG_DIR`, and refuses a
  switch to any other directory from the dashboard. It reports only what is in
  its own directory to its orchestrator. Upstreams and certificates from
  `conf.d`, `nginx.conf`, certbot or acme.sh are left out, because they belong
  to the other operator.
- **One configuration check for all.** `nginx -t` checks the whole host
  configuration, so a broken file of one operator also stops the other's
  changes until it is fixed.

### The config dir lock

An agent cannot use a config dir that belongs to another agent. It is refused,
and a health message says why. Two checks decide:

- **By path.** The directories under `/etc/nginx/nurproxy-<name>`,
  `/etc/apache2/nurproxy-<name>` and `/etc/httpd/nurproxy-<name>` belong to the
  instance `<name>`, and the default layouts (`/etc/nginx/sites-available`,
  `/etc/nginx/conf.d`, `/etc/apache2/sites-available`, `/etc/httpd/conf.d`) to
  the default agent. Any other agent is always refused there, lock or not.
- **By lock.** An agent locks the directory it manages with a file in
  `/run/nurproxy-agent-locks`. A second agent that asks for the same
  directory, also through a symlink or another name for it, is refused, and the
  message names the owner of the lock file. The lock is released when the
  agent stops or switches to built-in or to another directory.

The lock reports a misconfiguration. It is not a security boundary, so it never
keeps an agent off its own directory. If the owner finds its lock held by someone
else, or created by another user, it still starts and shows a warning in its
health. Look for the process that holds the lock in that case.

The packages set up what the lock needs:

- The group `nurproxy-locks` owns only the lock directory. The packaged units
  add it with `SupplementaryGroups=nurproxy-locks`, and systemd does not start
  them without it. If the group is gone, run `sudo systemd-sysusers`, which
  creates it from `/usr/lib/sysusers.d/nurproxy-agent.conf`. Because of this
  group no instance may be called `locks`.
- systemd creates the lock directory at boot (tmpfiles.d, `root:nurproxy-locks`,
  mode 3770: only members of the group can write in it, and only a file's
  owner can remove it). Without the directory (an `install.sh` host), or when
  the agent may not write it, the agent only logs a warning.
