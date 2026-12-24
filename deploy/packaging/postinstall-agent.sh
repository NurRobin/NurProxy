#!/bin/sh
set -e

# loaded_instance_units PATTERN prints the loaded units of named instances that
# match PATTERN (for example 'nurproxy-agent@*.service'), one per line and in
# any state. Only names an instance can have are printed.
loaded_instance_units() {
  systemctl list-units --all --plain --no-legend "$1" 2>/dev/null | awk '{print $1}' | while read -r unit; do
    case "$unit" in
      nurproxy-agent@*.service | nurproxy-agent-helper@*.service | nurproxy-agent-helper@*.socket)
        instance_name=${unit#*@}
        instance_name=${instance_name%.*}
        case "$instance_name" in
          '' | *[!a-z0-9-]*) ;;
          *) printf '%s\n' "$unit" ;;
        esac
        ;;
    esac
  done
}

# unit_up UNIT is true unless UNIT is fully stopped. A unit waiting for its
# automatic restart ("activating") or still shutting down counts as up.
unit_up() {
  case "$(systemctl show -p ActiveState --value "$1" 2>/dev/null)" in
    '' | inactive | failed) return 1 ;;
  esac
}

# stop_agent_units stops the default agent and every named instance's agent
# and root helper before the upgrade touches their configuration. It remembers
# which agents and helper sockets were up in agent_was_active,
# active_instance_agents and active_instance_sockets, so
# refresh_and_start_units brings exactly those back. Units are stopped in any
# state, because "is-active" misses one that systemd is about to restart, and
# the upgrade ends if one is still up afterwards.
stop_agent_units() {
  agent_was_active=0
  active_instance_agents=
  active_instance_sockets=
  instance_agents=$(loaded_instance_units 'nurproxy-agent@*.service')
  instance_sockets=$(loaded_instance_units 'nurproxy-agent-helper@*.socket')
  instance_helpers=$(loaded_instance_units 'nurproxy-agent-helper@*.service')
  if unit_up nurproxy-agent.service; then
    agent_was_active=1
  fi
  for unit in $instance_agents; do
    if unit_up "$unit"; then
      active_instance_agents="$active_instance_agents $unit"
    fi
  done
  for unit in $instance_sockets; do
    if unit_up "$unit"; then
      active_instance_sockets="$active_instance_sockets $unit"
    fi
  done

  # Agents first, then the sockets, so nothing can start a helper again.
  agent_units="nurproxy-agent.service $instance_agents nurproxy-agent-helper.socket $instance_sockets nurproxy-agent-helper.service $instance_helpers"
  for unit in $agent_units; do
    systemctl stop "$unit" 2>/dev/null || true
  done
  for unit in $agent_units; do
    if unit_up "$unit"; then
      echo "NurProxy cannot stop $unit; stop it by hand and run the upgrade again." >&2
      exit 1
    fi
  done
}

# refuse_linked_dirs DIR fails when one of the directories this script creates
# or chowns directly in DIR is a symlink or not a directory. Old layouts let the
# agent user own DIR, so it could have planted a link that makes root change
# owner and mode of its target. DIR must be writable only by root by now.
refuse_linked_dirs() {
  for name in state helper helper-staging certs auth errorpages instances; do
    path="$1/$name"
    if [ -L "$path" ] || { [ -e "$path" ] && [ ! -d "$path" ]; }; then
      echo "NurProxy refuses $path: it must be a real directory (use a bind mount to move it elsewhere)" >&2
      return 1
    fi
  done
}

# secure_instance_roots DIR makes every instance directory directly in DIR
# (/var/lib/nurproxy-agent/instances) owned by root and writable only by root.
# The group stays: an operator may give the instance's group traverse rights
# (root:nurproxy-NAME 0710), and chmod go-w already takes away group write.
# The root helper keeps its store, certificates and staging directly in it;
# an agent that could write there could swap them. The agent gets only the
# state/ directory below. Entries that are not real directories are reported
# and left alone; the root helper refuses such an instance.
secure_instance_roots() {
  if [ -L "$1" ] || [ ! -d "$1" ]; then
    echo "NurProxy refuses $1: it must be a real directory" >&2
    return 1
  fi
  for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
      continue
    fi
    if [ -L "$entry" ] || [ ! -d "$entry" ]; then
      echo "NurProxy leaves non-directory instance entry alone: $entry" >&2
      continue
    fi
    chown -h root "$entry"
    chmod go-w "$entry"
  done
}

# refresh_and_start_units re-pins every root helper to the new build, then
# starts the units stop_agent_units stopped. A failed refresh (one broken
# instance is enough) or a failed start does not keep the other units down;
# it sets units_failed, and the script exits non-zero at the end.
refresh_and_start_units() {
  units_failed=0
  if ! "$agent_binary" helper-refresh-build; then
    echo "NurProxy root helper build refresh failed; the lines above name the instance." >&2
    units_failed=1
  fi
  systemctl daemon-reload
  # A request between the binary swap and helper-refresh-build can start the
  # new helper against the old build ID a few times; clear that before start.
  systemctl reset-failed nurproxy-agent-helper.service nurproxy-agent-helper.socket 2>/dev/null || true
  systemctl reset-failed 'nurproxy-agent-helper@*.service' 'nurproxy-agent-helper@*.socket' 'nurproxy-agent@*.service' 2>/dev/null || true
  systemctl enable --now nurproxy-agent-helper.socket
  for unit in $active_instance_sockets; do
    systemctl start "$unit" || units_failed=1
  done
  if [ "$agent_was_active" -eq 1 ]; then
    systemctl start nurproxy-agent.service || units_failed=1
  fi
  for unit in $active_instance_agents; do
    systemctl start "$unit" || units_failed=1
  done
}

agent_binary=/usr/bin/nurproxy-agent
agent_was_active=0
units_failed=0

# Checked before any unit is stopped, so a refused upgrade leaves the agent
# running.
install -d -o root -g root -m 0755 /var/lib/nurproxy-agent
refuse_linked_dirs /var/lib/nurproxy-agent

if command -v systemctl >/dev/null 2>&1; then
  stop_agent_units
fi
# Again with every agent stopped: an old agent with CAP_CHOWN from a legacy
# drop-in could have taken the directory back after the first check.
install -d -o root -g root -m 0755 /var/lib/nurproxy-agent
refuse_linked_dirs /var/lib/nurproxy-agent

if ! getent group nurproxy >/dev/null 2>&1; then
  groupadd --system nurproxy
fi
if ! id -u nurproxy >/dev/null 2>&1; then
  nologin_shell=$(command -v nologin || printf '%s' /usr/sbin/nologin)
  useradd --system --gid nurproxy --home-dir /var/lib/nurproxy-agent/state --shell "$nologin_shell" nurproxy
fi
# The config dir lock dir has its own group, never nurproxy: an instance user
# in nurproxy could reach the default agent's root helper and secrets. The
# agent units add nurproxy-locks as a supplementary group, so it must exist
# before any of them starts. tmpfiles.d recreates the dir on every boot.
if ! getent group nurproxy-locks >/dev/null 2>&1; then
  groupadd --system nurproxy-locks
fi
if command -v systemd-tmpfiles >/dev/null 2>&1; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/nurproxy-agent.conf ||
    echo "warning: could not create /run/nurproxy-agent-locks; it is created on next boot" >&2
fi

legacy_dropin_backup=/var/backups/nurproxy-agent/legacy-dropins
install -d -o root -g root -m 0700 "$legacy_dropin_backup"
disable_legacy_dropin() {
  legacy_path=$1
  expected_digest=$2
  if [ ! -e "$legacy_path" ] && [ ! -L "$legacy_path" ]; then
    return
  fi
  if [ ! -f "$legacy_path" ] || [ -L "$legacy_path" ]; then
    echo "NurProxy refuses non-regular legacy drop-in: $legacy_path" >&2
    exit 1
  fi
  actual_digest=$(sha256sum "$legacy_path" | awk '{print $1}')
  if [ "$actual_digest" != "$expected_digest" ]; then
    echo "NurProxy refuses modified operator drop-in: $legacy_path" >&2
    exit 1
  fi
  backup_path="$legacy_dropin_backup/${legacy_path##*/}"
  if [ -e "$backup_path" ] || [ -L "$backup_path" ]; then
    echo "NurProxy legacy drop-in backup already exists: $backup_path" >&2
    exit 1
  fi
  mv -- "$legacy_path" "$backup_path"
}

disable_legacy_dropin /etc/systemd/system/nurproxy-agent.service.d/10-cap-chown.conf 71c1b1e52be6db3695cae1bdd93d4099b5f6ef47ef8334e4d1b333729ff2e9e7
disable_legacy_dropin /etc/systemd/system/nurproxy-agent.service.d/10-nurproxy-writepaths.conf 50aaeffd8375da927c66d2e9d22af9e5ee834ffb12b18f8db6125d27da4437de
disable_legacy_dropin /etc/systemd/system/nurproxy-agent.service.d/20-nurproxy-caps.conf c39e4fa9d6b5f78b4a6e33d616e72acb9b4c8299377ad7f36f40a81359edc87a

install -d -o nurproxy -g nurproxy -m 0700 /var/lib/nurproxy-agent/state

for entry in /var/lib/nurproxy-agent/* /var/lib/nurproxy-agent/.[!.]* /var/lib/nurproxy-agent/..?*; do
  if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
    continue
  fi
  name=${entry##*/}
  case "$name" in
    state|helper|helper-staging|certs|auth|errorpages|instances) continue ;;
  esac
  if [ -e "/var/lib/nurproxy-agent/state/$name" ] || [ -L "/var/lib/nurproxy-agent/state/$name" ]; then
    echo "NurProxy agent state migration collision: $name" >&2
    exit 1
  fi
  mv -- "$entry" /var/lib/nurproxy-agent/state/
done

find /var/lib/nurproxy-agent/state -xdev -exec chown -h nurproxy:nurproxy {} +
chmod 0700 /var/lib/nurproxy-agent/state

install -d -o root -g nurproxy -m 0770 /var/lib/nurproxy-agent/helper-staging
install -d -o root -g root -m 0700 /var/lib/nurproxy-agent/helper
install -d -o root -g root -m 0700 /var/lib/nurproxy-agent/certs
find /var/lib/nurproxy-agent/helper /var/lib/nurproxy-agent/certs -xdev -exec chown -h root:root {} +

install -d -o root -g root -m 0755 /var/lib/nurproxy-agent/instances
secure_instance_roots /var/lib/nurproxy-agent/instances

install -d -o root -g root -m 0755 /etc/nurproxy-agent
if [ -e /etc/nurproxy-agent/agent.env ]; then
  chown root:nurproxy /etc/nurproxy-agent/agent.env
  chmod 0640 /etc/nurproxy-agent/agent.env
fi

if command -v systemctl >/dev/null 2>&1; then
  refresh_and_start_units
fi

# package_upgrade reads the postinst arguments: deb passes "configure
# <old-version>" (no old version on a fresh install), rpm the number of
# installed copies (1 on a fresh install, 2 during an upgrade).
package_upgrade() {
  case "${1:-}" in
    configure)
      if [ -n "${2:-}" ]; then
        return 0
      fi
      ;;
    [0-9]*)
      if [ "$1" -gt 1 ]; then
        return 0
      fi
      ;;
  esac
  return 1
}

# agent_configured reports whether `nurproxy-agent setup` (or the operator)
# filled in the orchestrator URL; the packaged example keeps a placeholder.
agent_configured() {
  if [ ! -f "$1" ]; then
    return 1
  fi
  orchestrator=$(sed -n 's/^NP_ORCHESTRATOR=//p' "$1" | tail -n 1)
  orchestrator=${orchestrator#\"}
  orchestrator=${orchestrator%\"}
  [ -n "$orchestrator" ] && [ "$orchestrator" != "https://your-dashboard-url" ]
}

# print_completion_message ENV_FILE VERSION WAS_ACTIVE POSTINST_ARGS...
print_completion_message() {
  env_file=$1
  new_version=$2
  was_active=$3
  shift 3
  if package_upgrade "$@" && agent_configured "$env_file"; then
    upgraded="nurproxy-agent upgraded"
    if [ -n "$new_version" ]; then
      upgraded="$upgraded to $new_version"
    fi
    if [ "$was_active" -eq 1 ]; then
      echo "$upgraded, service restarted."
    else
      echo "$upgraded. The service was not running; start it with: sudo systemctl start nurproxy-agent"
    fi
    return 0
  fi
  echo "NurProxy agent installed. Finish setup with:"
  echo "  sudo nurproxy-agent setup"
  echo
  echo "That asks for the orchestrator URL and this agent's FQDN, then starts the service."
}

installed_version=$(/usr/bin/nurproxy-agent -version 2>/dev/null | awk '{print $2}') || installed_version=
print_completion_message /etc/nurproxy-agent/agent.env "$installed_version" "$agent_was_active" "$@"

if [ "$units_failed" -eq 1 ]; then
  echo "NurProxy agent upgrade finished with errors (see above); the units that could start were started." >&2
  exit 1
fi
