#!/usr/bin/env bash
# Runs the agent's install paths on empty Debian and Alpine images: the README
# command (install.sh, which runs `nurproxy-agent install`) and `setup`
# without a package, plus the root-only Go tests.
#
# Needs docker. The containers are unprivileged and have no network and no
# init: systemctl and OpenRC's tools are stubs, curl serves a local release.
# So this checks accounts, files and the unit, not that systemd starts it.
# Usage: test/freshinstall/run.sh [image ...]
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:trixie-slim alpine:3.23)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 0755 "$work"
cd "$root"
case "$(go env GOARCH)" in arm) arch=armv7 ;; *) arch=$(go env GOARCH) ;; esac
export CGO_ENABLED=0
asset="nurproxy-agent_0.0.1_linux_$arch.tar.gz"
go build -o "$work/nurproxy-agent" ./cmd/nurproxy-agent
tar -czf "$work/$asset" -C "$work" nurproxy-agent
(cd "$work" && sha256sum "$asset" >checksums.txt)
go test -c -o "$work/agent.test" ./cmd/nurproxy-agent
cp scripts/install.sh "$work/"

cat >"$work/curl" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w | --connect-timeout) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
cp "/work/${url##*/}" "$out" && printf '200 '
STUB

cat >"$work/inside.sh" <<'INSIDE'
set -eu
data=/var/lib/nurproxy-agent
fail() { echo "FAIL: $*" >&2; exit 1; }
owner() { stat -c '%U:%G %a' "$1"; }
want() { [ "$(owner "$1")" = "$2" ] || fail "$1 is $(owner "$1"), want $2"; }
as_agent() { su -s /bin/sh nurproxy -c "$1"; }

install -m 0755 /work/curl /usr/local/bin/curl
if [ -f /etc/alpine-release ]; then
  tools="rc-update rc-service"; service=/etc/init.d/nurproxy-agent
else
  tools=systemctl; service=/etc/systemd/system/nurproxy-agent.service
fi
mkdir -p "${service%/*}"
for tool in $tools; do
  printf '#!/bin/sh\nexit 0\n' >"/usr/local/bin/$tool"
  chmod 0755 "/usr/local/bin/$tool"
done

# A path without "-" that is missing keeps systemd from starting the unit.
check_service() {
  [ -f "$service" ] || fail "no service definition"
  for path in $(sed -n 's/^ReadWritePaths=//p' "$service"); do
    case "$path" in -*) ;; *) [ -d "$path" ] || fail "the unit needs $path, which is missing" ;; esac
  done
}

echo "== README command"
umask 077
# Debian's plain `su` leaves root with a PATH like this one, without sbin.
install_agent() {
  PATH=/usr/local/bin:/usr/bin:/bin sh /work/install.sh agent --version 0.0.1 --orchestrator http://127.0.0.1:1 --fqdn edge1.example.com >/tmp/out 2>&1 ||
    { cat /tmp/out; fail "install.sh"; }
}
install_agent
check_service
want "$data" "nurproxy:nurproxy 750"
want "$data/agent.yaml" "nurproxy:nurproxy 640"
as_agent "test -r $data/agent.yaml && touch $data/probe" || fail "the agent cannot use its data dir"

echo "== install again over a planted link"
echo secret >/etc/np-target
as_agent "ln -sf /etc/np-target $data/agent.yaml"
install_agent
want /etc/np-target "root:root 600"
[ "$(cat /etc/np-target)" = secret ] || fail "the link target was overwritten"
want "$data/agent.yaml" "nurproxy:nurproxy 640"

echo "== uninstall --purge keeps a named instance"
mkdir -p "$data/instances/work/state"
echo t >"$data/instances/work/state/token"
nurproxy-agent uninstall --purge --yes >/tmp/out
[ -f "$data/instances/work/state/token" ] || fail "the instance lost its data"
[ ! -e "$data/agent.yaml" ] || fail "the default agent's data is still there"
rm -rf "$data"
if command -v userdel >/dev/null; then userdel nurproxy; else deluser nurproxy >/dev/null; fi

echo "== setup without a package"
mkdir -p /etc/nurproxy-agent
touch /etc/nurproxy-agent/agent.env
chmod 0644 /etc/nurproxy-agent/agent.env
nurproxy-agent setup --orchestrator http://127.0.0.1:1 --fqdn edge1.example.com >/tmp/out 2>&1 || { cat /tmp/out; fail setup; }
check_service
want "$data" "root:root 755"
want "$data/state" "nurproxy:nurproxy 750"
as_agent "touch $data/state/probe" || fail "the agent cannot use its data dir"
[ -f /etc/alpine-release ] || want /etc/nurproxy-agent/agent.env "root:nurproxy 640"

echo "== setup again over what an older release left"
if [ ! -f /etc/alpine-release ]; then
  sed -i 's/^ReadWritePaths=-/ReadWritePaths=/' "$service"
  chmod 0750 "$data"
  nurproxy-agent setup --orchestrator http://127.0.0.1:1 --fqdn edge1.example.com >/tmp/out 2>&1 || { cat /tmp/out; fail "second setup"; }
  check_service
  want "$data" "root:root 755"
fi

echo "== install refuses to give away root's directories"
mkdir -p "$data/helper"
if nurproxy-agent install --orchestrator http://127.0.0.1:1 --fqdn edge1.example.com >/tmp/out 2>&1; then fail "install took $data"; fi
grep -q 'nurproxy-agent setup' /tmp/out || { cat /tmp/out; fail "no hint at setup"; }
want "$data" "root:root 755"

echo "== a planted state directory is refused every time"
rm -rf "$service" "$data/state"
mkdir "$data/state"
chown nurproxy:nurproxy "$data"
for run in 1 2; do
  if nurproxy-agent setup --orchestrator http://127.0.0.1:1 --fqdn edge1.example.com >/tmp/out 2>&1; then fail "run $run handed over root's directory"; fi
  grep -q 'refusing to hand' /tmp/out || { cat /tmp/out; fail "run $run failed for another reason"; }
  case "$(owner "$data/state")" in root:root*) ;; *) fail "state is $(owner "$data/state")" ;; esac
  want "$data" "nurproxy:nurproxy 755"
done

echo "== apply as root"
umask 022
/work/agent.test -test.run '^TestApplyAsRootWorksAsTheAgent$' -test.v >/tmp/out 2>&1 || { cat /tmp/out; fail apply; }
grep -q -- '--- PASS' /tmp/out || { cat /tmp/out; fail "the root test did not run"; }
echo ok
INSIDE

for image in "${images[@]}"; do
  echo "### $image"
  docker run --rm --network none -v "$work:/work:ro" "$image" sh /work/inside.sh
done
