#!/usr/bin/env bash
# Runs the real root helper under real systemd, with the unit files from
# deploy/packaging, in a container per target distribution, and checks the
# idle exit:
#   - no request is lost when it arrives around the moment the helper exits
#     (socket activation, Accept=no, connection queued in systemd's socket),
#   - cold vs warm round-trip latency,
#   - helper RSS over time (idle_exit_seconds=0 as the "before" baseline).
#
# Needs docker and network for apt. The containers are NOT privileged: systemd
# runs as PID 1 with CAP_SYS_ADMIN in a private cgroup namespace, so /proc/sys,
# /dev and the host's terminals stay read-only or out of reach. Do not add
# --privileged: a privileged systemd container applies its sysctl.d to the host
# kernel and can take over the host's tty1 (it logged out a desktop session).
# Usage: test/helperidle/run.sh [image ...]   (default: debian:12 debian:13 ubuntu:24.04)
# Env:   IDLE=10 (seconds, >= 10)  BOUNDARY=28  LATENCY=10  OUT=./helperidle-results
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
IDLE=${IDLE:-10}
BOUNDARY=${BOUNDARY:-28}
LATENCY=${LATENCY:-10}
OUT=${OUT:-$PWD/helperidle-results}
# Belt and braces: even unprivileged, do not run next to a local desktop
# session unless asked to.
if [ -z "${NP_HELPERIDLE_FORCE:-}" ] && loginctl list-sessions --no-legend 2>/dev/null | awk '{print $4}' | grep -q '^seat'; then
  echo "refusing: a local seat session is active (set NP_HELPERIDLE_FORCE=1 to run anyway)" >&2
  exit 2
fi
images=("$@")
[ ${#images[@]} -gt 0 ] || images=(debian:12 debian:13 ubuntu:24.04)
version=helperidle-test

work=$(mktemp -d)
cleanup() {
  docker ps -q --filter "name=np-helperidle-.*-$$" | xargs -r docker stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
trap 'rm -rf "$work"' EXIT
chmod 0755 "$work"
mkdir -p "$OUT"
(cd "$root" && CGO_ENABLED=0 go build -ldflags "-X main.version=$version" -o "$work/nurproxy-agent" ./cmd/nurproxy-agent)
(cd "$root" && CGO_ENABLED=0 go build -tags integration -o "$work/client" ./test/helperidle/client)
cp "$root"/deploy/packaging/nurproxy-agent-helper.service "$root"/deploy/packaging/nurproxy-agent-helper.socket "$work/"

cat >"$work/inside.sh" <<'INSIDE'
#!/bin/bash
set -euo pipefail
IDLE=$1 BOUNDARY=$2 LATENCY=$3 VERSION=$4
install -o root -g root -m 0755 /opt/np/nurproxy-agent /usr/bin/nurproxy-agent
printf '#!/bin/sh\nexit 0\n' >/usr/sbin/nginx && chmod 0755 /usr/sbin/nginx
id nurproxy >/dev/null 2>&1 || useradd --system --no-create-home nurproxy
install -d -o root -g root -m 0755 /etc/nurproxy-agent
install -d -o root -g root -m 0700 /var/lib/nurproxy-agent /var/lib/nurproxy-agent/helper
uid=$(id -u nurproxy)
key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
write_config() {
  local idle_field=""
  [ "$1" = default ] || idle_field=",\"idle_exit_seconds\":$1"
  cat >/etc/nurproxy-agent/root-helper.json <<JSON
{"agent_id":"agent-1","helper_instance_id":"helper-1","expected_build_id":"$VERSION","agent_user":"nurproxy","agent_uid":$uid,"orchestrator_key_id":"orchestrator-1","orchestrator_public_key":"$key","attestation_key_id":"attestation-1","attestation_private_key_file":"/var/lib/nurproxy-agent/helper/attestation.key","store_dir":"/var/lib/nurproxy-agent/helper","proxy_target":{"kind":"nginx","binary":"/usr/sbin/nginx","unit":"nginx.service","systemctl_binary":"/usr/bin/systemctl","config_roots":["/etc/nginx"]},"package_target":{"manager":"/usr/bin/apt-get","package":"nginx"}$idle_field}
JSON
  chmod 0600 /etc/nurproxy-agent/root-helper.json
}
cp /opt/np/nurproxy-agent-helper.service /opt/np/nurproxy-agent-helper.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now nurproxy-agent-helper.socket >/dev/null 2>&1

rss_sampler() { # label seconds
  local end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    pid=$(systemctl show -p MainPID --value nurproxy-agent-helper.service)
    rss=0
    if [ "$pid" != 0 ] && [ -r "/proc/$pid/status" ]; then
      rss=$(awk '/^VmRSS:/{print $2}' "/proc/$pid/status" 2>/dev/null || echo 0)
    fi
    echo "$1,$(date +%s.%N),$pid,${rss:-0}"
    sleep 1
  done
}
probe() { runuser -u nurproxy -- /opt/np/client "$@"; }

echo "== systemd $(systemctl --version | head -1)"
echo "== before: idle_exit_seconds=0"
write_config 0
systemctl stop nurproxy-agent-helper.service 2>/dev/null || true
rss_sampler never 40 >/out/rss.csv &
probe -mode latency -idle 8s -count 3 >/out/never.json || echo "never: failures"
wait
echo "== after: idle_exit_seconds=$IDLE"
write_config "$IDLE"
systemctl stop nurproxy-agent-helper.service 2>/dev/null || true
since=$(date '+%Y-%m-%d %H:%M:%S')
total=$(( (IDLE + 3) * LATENCY + IDLE * BOUNDARY + 30 ))
rss_sampler idle "$total" >>/out/rss.csv &
sampler=$!
rc=0
probe -mode latency -idle "${IDLE}s" -count "$LATENCY" >/out/latency.json || rc=1
probe -mode boundary -idle "${IDLE}s" -count "$BOUNDARY" >/out/boundary.json || rc=1
sleep $(( IDLE + 5 ))
kill $sampler 2>/dev/null || true
journalctl -u nurproxy-agent-helper.service --since "$since" -o short-precise --no-pager >/out/journal.txt || true
echo "starts=$(grep -c 'Started' /out/journal.txt || true) idle_exits=$(grep -c 'helper idle' /out/journal.txt || true) failed=$(grep -ci 'failed' /out/journal.txt || true)"
systemctl show -p NRestarts -p Result -p ActiveState nurproxy-agent-helper.service
exit $rc
INSIDE
chmod +x "$work/inside.sh"

run_image() {
  local image=$1 tag name dir
  tag="np-helperidle-$(echo "$image" | tr ':/' '--')"
  name="$tag-$$"
  dir="$OUT/$(echo "$image" | tr ':/' '--')"
  mkdir -p "$dir"
  docker build -q -t "$tag" - >/dev/null <<DOCKERFILE
FROM $image
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv >/dev/null && rm -rf /var/lib/apt/lists/*
# Keep every unit off that touches the kernel, devices or terminals, so the
# container's systemd only runs what the test needs.
RUN for u in systemd-sysctl.service systemd-binfmt.service proc-sys-fs-binfmt_misc.automount systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udev-trigger.service systemd-udev-settle.service systemd-logind.service systemd-vconsole-setup.service getty.target getty@.service autovt@.service serial-getty@.service console-getty.service; do ln -sf /dev/null /etc/systemd/system/\$u; done
STOPSIGNAL SIGRTMIN+3
# Unprivileged, docker mounts the container's own cgroup read-only; systemd
# needs it writable. The private cgroup namespace keeps the remount to the
# container's subtree.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup && exec /sbin/init"]
DOCKERFILE
  docker run -d --rm --name "$name" --cap-add SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --cgroupns=private -e container=docker --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
    -v "$work:/opt/np:ro" -v "$dir:/out" "$tag" >/dev/null
  for _ in $(seq 1 60); do
    state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
    case "$state" in running|degraded) break ;; esac
    sleep 1
  done
  local rc=0
  docker exec "$name" /opt/np/inside.sh "$IDLE" "$BOUNDARY" "$LATENCY" "$version" >"$dir/run.log" 2>&1 || rc=$?
  docker stop "$name" >/dev/null 2>&1 || true
  echo "$image rc=$rc ($dir)"
  return $rc
}

pids=()
for image in "${images[@]}"; do
  run_image "$image" &
  pids+=($!)
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
exit $status
