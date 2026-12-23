# Nightly builds

Nightly builds come from the `dev` branch: what will be in the next release,
before it goes through release candidates. They are meant for testing on hosts
you can afford to break, not for production. Every stable channel (the GitHub
"Latest" release, Docker `:latest`, Homebrew, AUR and the `stable` apt/yum repo)
stays on the last release.

**Status:** nightlies start once the nightly workflow
(`.github/workflows/nightly.yml`) is on `main`. GitHub runs scheduled and
manually started workflows only from the default branch, and the workflow is
only on `dev` so far; it reaches `main` with the next release. The same holds
for the rest of this page: the `nightly` apt suite and `install.sh --channel
nightly` (the commands below fetch `install.sh` from `main`) only exist from
that release on. Until then there are no nightly tags or pre-releases.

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
release explicitly with `sudo apt install nurproxy-agent=<version>`.

There is no nightly yum/dnf repository. On RPM systems, download the `.rpm` from
the [nightly pre-release](https://github.com/NurRobin/NurProxy/releases) and
install it with `sudo dnf install ./nurproxy-agent-*.rpm`.

Package installs never self-update (see [Agent upgrades](agent-upgrades#hosts-that-refuse)),
so on a `.deb` host apt is the way to follow nightlies.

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
