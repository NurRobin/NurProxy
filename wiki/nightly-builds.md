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
Move the directories out first:

```bash
# For each named instance (older packages cannot run them):
sudo systemctl disable --now nurproxy-agent@NAME.service nurproxy-agent-helper@NAME.socket
sudo systemctl stop nurproxy-agent-helper@NAME.service

sudo install -d -m 0700 /root/nurproxy-agent-0.8
for d in instances errorpages; do
  sudo test ! -e "/var/lib/nurproxy-agent/$d" || sudo mv "/var/lib/nurproxy-agent/$d" /root/nurproxy-agent-0.8/
done
sudo apt install nurproxy-agent=<version>
```

After you upgrade to 0.8.0 or newer again, move them back and enable the
instances with `sudo systemctl enable --now`. Also remove `idle_exit_seconds`
from the root helper's file before you go back to 0.6.0 or older
([Security](security#root-helper)).

**You already went back without this step.** The next upgrade to 0.8.0 or newer
moves what it finds in `state/` to a new directory
`/var/backups/nurproxy-agent/downgrade.XXXXXX`, which only root can open, and
prints where. Empty directories are removed. It does not put instance data back
by itself, because the default agent could have changed it. For each instance:

1. Take over only its identity and settings, not `helper/` or `certs/`
   (as root; replace `NAME` and `XXXXXX`):

   ```bash
   install -d -m 0755 /var/lib/nurproxy-agent/instances /var/lib/nurproxy-agent/instances/NAME
   cp -a /var/backups/nurproxy-agent/downgrade.XXXXXX/instances/NAME/state /var/lib/nurproxy-agent/instances/NAME/
   chown -R -h nurproxy-NAME:nurproxy-NAME /var/lib/nurproxy-agent/instances/NAME/state
   chmod 0700 /var/lib/nurproxy-agent/instances/NAME/state
   ```

2. Its root helper's own key is in `helper/`. If you trust everybody who can
   act as the user `nurproxy` on this host, copy `helper/` and `certs/` the same
   way, but owned by `root:root` with mode 0700. Otherwise set the instance up
   again as a new agent.
3. Run `nurproxy-agent setup --instance NAME` again with the same answers. It
   creates what is missing and starts the agent.

If an older package ends with `NurProxy agent state migration collision:
instances` and leaves the agent stopped, the same leftovers are the cause. Move
`/var/lib/nurproxy-agent/state/instances` and `state/errorpages` to a directory
only root can open, then run `sudo dpkg --configure -a`.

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
