# Nightly builds

Nightly builds come from the `dev` branch: what will be in the next release,
before it goes through release candidates. They are meant for testing on hosts
you can afford to break, not for production. Every stable channel (the GitHub
"Latest" release, Docker `:latest`, Homebrew, AUR and the `stable` apt/yum repo)
stays on the last release.

**Status:** nightlies need the nightly workflow (`.github/workflows/nightly.yml`)
on `main`, because GitHub runs scheduled and manually started workflows only
from the default branch. They start with the first release that ships it
(0.8.0). The `nightly` apt suite and `install.sh --channel nightly` (the
commands below fetch `install.sh` from `main`) exist from that release on.

## What a nightly is

Once a night, if `dev` has new commits and CI on them is green, a tag like
`v0.7.0-nightly.20261201.42` is cut from `dev` and built by the normal release
workflow:

- **Version**: the next minor after the last release, `-nightly.`, the UTC date,
  and the build number. Nightlies sort above the last release (and its patch
  releases) and below the next release candidate and final release, both for
  NurProxy and for `apt`/`dpkg`.
- **Published as** a GitHub **pre-release** with the same files as a release:
  binaries, `.deb`/`.rpm`, `checksums.txt` with its cosign signature, SBOMs.
  There are **no container images** for nightlies.
- **Kept**: the last 7 nightlies. Older nightly releases and tags are deleted.

## Debian / Ubuntu: the `nightly` apt suite

The package repository has a second suite, `nightly`. It carries every release
plus the newest nightly, so `apt upgrade` always moves to the highest version:
the nightly while it is newer than the last release, the release once it ships,
and the next nightly after that. It never moves a host back to an older version.

Set up the repository key as on [nurrobin.github.io/NurProxy](https://nurrobin.github.io/NurProxy),
then point the source at `nightly` instead of `stable`:

```bash
echo "deb [signed-by=/usr/share/keyrings/nurproxy.gpg] https://nurrobin.github.io/NurProxy/apt nightly main" \
  | sudo tee /etc/apt/sources.list.d/nurproxy.list
sudo apt update
sudo apt upgrade        # or: sudo apt install nurproxy / nurproxy-agent
```

Back to stable: change `nightly` back to `stable`. apt does not downgrade on its
own; you stay on the nightly until the next release is newer, or install a
release explicitly with `sudo apt install nurproxy-agent=<version>`. Before you
do that for the agent, read
[Going back to an older agent package](#going-back-to-an-older-agent-package).

There is no nightly yum/dnf repository. On RPM systems, download the `.rpm` from
the [nightly pre-release](https://github.com/NurRobin/NurProxy/releases) and
install it with `sudo dnf install ./nurproxy-agent-*.rpm`.

Package installs never self-update (see [Agent upgrades](agent-upgrades#hosts-that-refuse)),
so on a `.deb` host apt is the way to follow nightlies.

### Going back to an older agent package

Agent packages before 0.8.0 do not know the directories `instances/` and
`errorpages/` in `/var/lib/nurproxy-agent`. Their install script moves both into
the default agent's data directory `state/` and gives them to the user
`nurproxy`. The default agent can then read the token of every
[named instance](agent-instances), and the instances no longer find their data.
Move the directories out before you install the older package. Skip steps 1 and 2
if the host has no named instance.

**The domains of named instances are offline until you upgrade again**, because
older packages cannot run instances.

1. For each instance, stop and disable its units:

   ```bash
   sudo systemctl disable --now nurproxy-agent@NAME.service nurproxy-agent-helper@NAME.socket
   sudo systemctl stop nurproxy-agent-helper@NAME.service
   ```

2. For each instance, comment out its include line in the main nginx or Apache
   configuration, then test and reload. [Remove the
   include](agent-instances#3-remove-the-include) shows how to find the line; the
   files and commands for Apache are under [Proxy
   files](agent-instances#proxy-files). On nginx:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

   Do not skip this. The instance's vhosts name certificates in `instances/`.
   If the include stays active when that directory is gone, the test of the whole
   configuration fails: the default agent cannot apply changes any more, and
   nginx or Apache does not come back after a restart or reboot, which takes
   down every site on the host.
3. Move the directories out and install the older package:

   ```bash
   sudo install -d -m 0700 /root/nurproxy-agent-0.8
   for d in instances errorpages; do
     sudo test ! -e "/var/lib/nurproxy-agent/$d" || sudo mv "/var/lib/nurproxy-agent/$d" /root/nurproxy-agent-0.8/
   done
   sudo apt install nurproxy-agent=<version>
   ```

Also remove `idle_exit_seconds` from the root helper's file before you go back
to 0.6.0 or older ([Security](security#root-helper)).

After you upgrade to 0.8.0 or newer again, keep this order:

1. Move the directories back to `/var/lib/nurproxy-agent/`, `instances/` with
   everything in it.
2. Only then make the include lines active again, test and reload.
3. Enable each instance:
   `sudo systemctl enable --now nurproxy-agent-helper@NAME.socket nurproxy-agent@NAME.service`.

**You already went back without these steps.** If the host has named instances,
comment out their include lines now (step 2 above), before nginx or Apache
restarts: the downgrade has moved their certificates away. Leave the lines
commented out until the certificates are back.

The next upgrade to 0.8.0 or newer moves what it finds in `state/` to a new
directory `/var/backups/nurproxy-agent/downgrade.XXXXXX`, which only root can
open, and prints where. Empty directories are removed. It does not put instance
data back by itself, because the default agent could have changed it. That
includes the key of the instance's root helper. For each instance, decide whether
you trust everybody who can act as the user `nurproxy` on this host.

**If you do not,** [remove the instance](agent-instances#removing-an-instance),
including its include line and its vhosts, and [set it up
again](agent-instances#setting-it-up) as a new agent.

**If you do,** put its data back (as root; replace `NAME` and `XXXXXX`):

1. Its identity and settings:

   ```bash
   install -d -m 0755 /var/lib/nurproxy-agent/instances /var/lib/nurproxy-agent/instances/NAME
   cp -a /var/backups/nurproxy-agent/downgrade.XXXXXX/instances/NAME/state /var/lib/nurproxy-agent/instances/NAME/
   chown -R -h nurproxy-NAME:nurproxy-NAME /var/lib/nurproxy-agent/instances/NAME/state
   chmod 0700 /var/lib/nurproxy-agent/instances/NAME/state
   ```

2. `helper/` and `certs/` from the same place, but owned by `root:root` with
   mode 0700.
3. Run `nurproxy-agent setup --instance NAME` again with the same answers. It
   creates what is missing, adds the include line again and starts the agent.
   The configuration test it runs fails if `certs/` is not back yet.
4. Delete the include line you commented out and the marker line above it, then
   test and reload.
5. Start its root helper's socket:
   `systemctl enable --now nurproxy-agent-helper@NAME.socket`.

**The older package stops with `NurProxy agent state migration collision:
instances`** (or `errorpages`) and leaves the agent stopped. The cause is
leftovers in `state/` from an earlier downgrade.

1. If the host has named instances, protect their current data first. The script
   stopped before it moved `/var/lib/nurproxy-agent/instances`, but its next run
   would move it and give it to `nurproxy`. Do steps 1 to 3 at the top of this
   section, without the `apt install` command. If `systemctl disable` says that
   a unit does not exist, run `sudo systemctl stop` with the same two units.
2. Move the leftovers to a different directory, so they do not mix with the
   current data:

   ```bash
   sudo install -d -m 0700 /root/nurproxy-agent-leftovers
   for d in instances errorpages; do
     sudo test ! -e "/var/lib/nurproxy-agent/state/$d" || sudo mv "/var/lib/nurproxy-agent/state/$d" /root/nurproxy-agent-leftovers/
   done
   ```

3. Finish the installation: `sudo dpkg --configure -a`.

## Binary installs: `install.sh --channel nightly`

```bash
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
  | sh -s -- agent --channel nightly --orchestrator https://np.example.com --fqdn edge1.example.com
```

`--channel nightly` installs the newest nightly; it cannot be combined with
`--version` (pass the nightly tag to `--version` to pin one).

An agent installed this way can follow later nightlies with
[self-update](agent-upgrades): nightlies are pre-releases, so the upgrade must
allow them explicitly, for example

```bash
nurproxy agent upgrade <agent-id> --version 0.7.0-nightly.20261202.43 --allow-prerelease
```

or the pre-release option in the dashboard's upgrade dialog. Nightlies are signed by the same
release workflow as releases, so the agent verifies them the same way.
**Upgrade automatically** never moves an agent to a pre-release, nightlies
included.

## Things to know

- An orchestrator on a nightly marks agents on the last release as outdated;
  the default upgrade target is then the orchestrator's nightly, which needs the
  pre-release option.
- Database migrations of a nightly run on its first start. Going back to an
  older release afterwards is not supported; take a [backup](backup) first.
- A nightly is only as tested as `dev` at that moment: CI passed, nothing more.
