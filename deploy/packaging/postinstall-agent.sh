#!/bin/sh
set -e

# is_instance_unit UNIT is true for the agent, root helper and helper socket
# units of a named instance. Only names an instance can have match.
is_instance_unit() {
  case "$1" in
    nurproxy-agent@*.service | nurproxy-agent-helper@*.service | nurproxy-agent-helper@*.socket) ;;
    *) return 1 ;;
  esac
  instance_name=${1#*@}
  instance_name=${instance_name%.*}
  case "$instance_name" in
    '' | *[!a-z0-9-]*) return 1 ;;
  esac
}

# loaded_instance_units PATTERN prints the loaded units of named instances that
# match PATTERN (for example 'nurproxy-agent@*.service'), one per line and in
# any state.
loaded_instance_units() {
  systemctl list-units --all --plain --no-legend "$1" 2>/dev/null | awk '{print $1}' | while read -r unit; do
    if is_instance_unit "$unit"; then
      printf '%s\n' "$unit"
    fi
  done
}

# unit_up UNIT is true unless UNIT is fully stopped. A unit waiting for its
# automatic restart ("activating") or still shutting down counts as up.
unit_up() {
  case "$(systemctl show -p ActiveState --value "$1" 2>/dev/null)" in
    '' | inactive | failed) return 1 ;;
  esac
}

# in_list WORD LIST is true when WORD is one of the words in LIST.
in_list() {
  case " $2 " in
    *" $1 "*) return 0 ;;
  esac
  return 1
}

# save_pending_units UNITS records the units an unfinished upgrade still has to
# start, so the next run starts them although they are not running by then.
# The file is below /run on purpose: a reboot starts every enabled unit anyway.
save_pending_units() {
  if [ -z "$1" ]; then
    rm -f "$pending_units_file"
  elif ! printf '%s\n' "$1" >"$pending_units_file"; then
    echo "warning: could not write $pending_units_file; if this upgrade fails, start these units by hand:$1" >&2
  fi
}

# still_wanted UNIT is true when a unit an earlier run left stopped should
# still run. An operator can disable it or remove its instance between the runs.
still_wanted() {
  if ! systemctl is-enabled --quiet "$1" 2>/dev/null; then
    return 1
  fi
  if is_instance_unit "$1"; then
    [ -f "/etc/nurproxy-agent/instances/$instance_name/agent.env" ]
  fi
}

# stop_agent_units stops the default agent and every named instance's agent
# and root helper before the upgrade touches their configuration. It remembers
# which agents and helper sockets were up in agent_was_active,
# helper_socket_was_active, active_instance_agents and active_instance_sockets,
# so refresh_and_start_units (or restart_after_abort) brings exactly those back.
# Units an earlier, failed run left stopped count as up while they are still
# wanted. Units are stopped in any state, because "is-active" misses one that
# systemd is about to restart, and the upgrade ends if one is still up afterwards.
stop_agent_units() {
  agent_was_active=0
  helper_socket_was_active=0
  active_instance_agents=
  active_instance_sockets=
  instance_agents=$(loaded_instance_units 'nurproxy-agent@*.service')
  instance_sockets=$(loaded_instance_units 'nurproxy-agent-helper@*.socket')
  instance_helpers=$(loaded_instance_units 'nurproxy-agent-helper@*.service')
  if unit_up nurproxy-agent.service; then
    agent_was_active=1
  fi
  if unit_up nurproxy-agent-helper.socket; then
    helper_socket_was_active=1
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

  earlier_units=
  if [ -f "$pending_units_file" ] && [ ! -L "$pending_units_file" ]; then
    earlier_units=$(cat "$pending_units_file")
  fi
  for unit in $earlier_units; do
    if ! unit_up "$unit" && ! still_wanted "$unit"; then
      printf 'NurProxy no longer starts %s, which an earlier upgrade left stopped: it is disabled or its instance is gone.\n' "$unit" >&2
      continue
    fi
    case "$unit" in
      nurproxy-agent.service) agent_was_active=1 ;;
      nurproxy-agent-helper.socket) helper_socket_was_active=1 ;;
      *)
        if ! is_instance_unit "$unit" || in_list "$unit" "$active_instance_agents $active_instance_sockets"; then
          continue
        fi
        case "$unit" in
          *.socket) active_instance_sockets="$active_instance_sockets $unit" ;;
          nurproxy-agent@*) active_instance_agents="$active_instance_agents $unit" ;;
        esac
        ;;
    esac
  done

  stopped_units="$active_instance_sockets"
  if [ "$helper_socket_was_active" -eq 1 ]; then
    stopped_units=" nurproxy-agent-helper.socket$stopped_units"
  fi
  if [ "$agent_was_active" -eq 1 ]; then
    stopped_units="$stopped_units nurproxy-agent.service"
  fi
  stopped_units="$stopped_units$active_instance_agents"
  save_pending_units "$stopped_units"
  units_stopped=1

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

# exists PATH is true for anything at PATH, including a dangling symlink.
exists() {
  [ -e "$1" ] || [ -L "$1" ]
}

# foreign_dir_reason PATH DIR prints why the directory PATH, directly in DIR,
# is not the default agent's, and fails when nothing speaks against it. Known
# owners are root, nurproxy and whoever owns the default agent's identity
# files: `nurproxy-agent install --user` let the old agent run as any user.
foreign_dir_reason() {
  if [ -L "$1" ] || [ ! -d "$1" ]; then
    return 1
  fi
  for file in agent-id token cert.key agent.yaml runtime.json; do
    if exists "$1/$file"; then
      echo "it looks like another agent's data directory"
      return 0
    fi
  done
  dir_owner=$(stat -c %u "$1")
  if [ "$dir_owner" = 0 ] || [ "$dir_owner" = "$(id -u nurproxy)" ]; then
    return 1
  fi
  for file in "$2/agent-id" "$2/token" "$2/state/agent-id" "$2/state/token"; do
    if [ -f "$file" ] && [ ! -L "$file" ] && [ "$dir_owner" = "$(stat -c %u "$file")" ]; then
      return 1
    fi
  done
  echo "it belongs to another user ($(stat -c %U "$1"))"
}

# legacy_entry NAME DIR is true when DIR/NAME is the default agent's own.
legacy_entry() {
  exists "$2/$1" && ! foreign_dir_reason "$2/$1" "$2" >/dev/null
}

# migrate_legacy_state DIR moves the default agent's data from DIR, where
# agents up to v0.4 and those from install.sh keep it, into DIR/state. Only
# the names those agents use are moved. All of them are checked first, so a
# collision ends the upgrade with nothing moved.
migrate_legacy_state() {
  to_move=
  for name in $legacy_state_names; do
    if ! legacy_entry "$name" "$1"; then
      continue
    fi
    if exists "$1/state/$name"; then
      echo "NurProxy agent state migration collision: $name" >&2
      exit 1
    fi
    to_move="$to_move $name"
  done
  for name in $to_move; do
    state_migration=moving
    mv -- "$1/$name" "$1/state/"
  done
}

# set_aside_downgrade_leftovers DIR clears what a downgrade left in DIR/state.
# The scripts before 0.8.0 move every entry of DIR they do not know into state/
# and give it to nurproxy. Left there, it makes the next downgrade end
# with a "state migration collision" and the agent stopped. Empty directories
# are removed. The rest is never put back by itself, because the default agent
# could write to it: it goes, root-owned, into a new directory only root can
# enter. That directory is outside DIR, or the next downgrade would move it too.
set_aside_downgrade_leftovers() {
  set_aside=
  for name in $downgrade_names; do
    if ! exists "$1/state/$name" || rmdir "$1/state/$name" 2>/dev/null; then
      continue
    fi
    if [ -z "$set_aside" ]; then
      set_aside=$(mktemp -d "$downgrade_backup/downgrade.XXXXXX")
    fi
    mv -- "$1/state/$name" "$set_aside/"
    find "$set_aside/$name" -xdev -exec chown -h root:root {} +
    printf 'NurProxy moved %s to %s: an earlier downgrade had put it into state/.\n' "$1/state/$name" "$set_aside/$name" >&2
    if [ "$name" = instances ]; then
      echo "It holds the data of named instances, and the default agent could read their tokens. See \"Going back to an older agent package\" on the Nightly builds wiki page." >&2
    fi
  done
}

# report_foreign_entries DIR names everything directly in DIR that the default
# agent does not use. It stays where it is, with its owner and mode: it can be
# the data directory of an agent set up by hand, with proxy files that name
# certificates in it. state.selfupdate is the self-update's root-owned side.
report_foreign_entries() {
  for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    if ! exists "$entry"; then
      continue
    fi
    name=${entry##*/}
    case "$name" in
      state|state.selfupdate|helper|helper-staging|certs|auth|errorpages|instances) continue ;;
    esac
    reason=$(foreign_dir_reason "$entry" "$1") || reason="it is not part of the default agent's data"
    printf 'NurProxy leaves %s alone: %s.\n' "$entry" "$reason" >&2
  done
}

# default_agent_startable DIR is true when the default agent would find its
# data after an aborted upgrade. Without its identity it would register as a new
# agent, and without cert.key it would write a second key; both collide with the
# old files in every later upgrade.
default_agent_startable() {
  case "$state_migration" in
    moving) return 1 ;;
    done) return 0 ;;
  esac
  # This run moved nothing, but an earlier one may have stopped halfway. What
  # counts is the directory the unit systemd has loaded reads: the new unit
  # DIR/state, older ones DIR, which is also the agent's default.
  case "$(systemctl show -p ExecStart --value nurproxy-agent.service 2>/dev/null)" in
    *"$1/state"*)
      for name in $legacy_state_names; do
        if legacy_entry "$name" "$1"; then
          return 1
        fi
      done
      ;;
    *"data-dir $1 "* | *"data-dir=$1 "* | *"data-dir $1/ "* | *"data-dir=$1/ "*)
      identity_in "$1"
      ;;
    *data-dir*) ;; # an operator's own directory, which no upgrade touches
    *) identity_in "$1" ;;
  esac
}

# identity_in DIR fails when an identity file was moved from DIR to DIR/state.
identity_in() {
  for name in agent-id token cert.key; do
    if exists "$1/state/$name" && ! exists "$1/$name"; then
      return 1
    fi
  done
}

# start_unit UNIT starts UNIT. A failure is recorded in units_failed and
# pending_units and does not keep the other units down. A unit that is still
# stopping is only queued, because waiting for it could take forever.
start_unit() {
  if unit_up "$1"; then
    systemctl start --no-block "$1" && return 0
  else
    systemctl start "$1" && return 0
  fi
  units_failed=1
  pending_units="$pending_units $1"
}

# restart_after_abort brings back what stop_agent_units stopped when the
# upgrade ends early. The new binary is in place already, so the root helpers
# are re-pinned to it. systemd reloads its units only once the data matches
# them; before that the units loaded before the upgrade fit.
restart_after_abort() {
  echo "NurProxy agent upgrade failed; starting the units that were running before." >&2
  pending_units=
  if ! "$agent_binary" helper-refresh-build; then
    echo "NurProxy root helper build refresh failed; the lines above name the instance." >&2
  fi
  if [ "$state_migration" = "done" ]; then
    systemctl daemon-reload
  fi
  for unit in $stopped_units; do
    systemctl reset-failed "$unit" 2>/dev/null || true
    if [ "$unit" = nurproxy-agent.service ] && ! default_agent_startable /var/lib/nurproxy-agent; then
      echo "NurProxy keeps nurproxy-agent.service stopped: the move of its data to /var/lib/nurproxy-agent/state is not finished." >&2
      pending_units="$pending_units $unit"
      continue
    fi
    start_unit "$unit"
  done
  save_pending_units "$pending_units"
  if [ -n "$pending_units" ]; then
    echo "NurProxy did not start:$pending_units. Fix the error above and run the upgrade again; it starts them." >&2
  fi
}

# on_exit runs whenever the script ends and keeps its exit code.
on_exit() {
  status=$?
  trap - EXIT HUP INT TERM
  set +e
  if [ "$units_stopped" -eq 1 ] && [ -n "$stopped_units" ]; then
    restart_after_abort
  fi
  exit "$status"
}

# refresh_and_start_units re-pins every root helper to the new build, then
# starts the units stop_agent_units stopped. A failed refresh (one broken
# instance is enough) or a failed start does not keep the other units down;
# it sets units_failed, and the script exits non-zero at the end.
refresh_and_start_units() {
  units_failed=0
  pending_units=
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
    start_unit "$unit"
  done
  if [ "$agent_was_active" -eq 1 ]; then
    start_unit nurproxy-agent.service
  fi
  for unit in $active_instance_agents; do
    start_unit "$unit"
  done
  units_stopped=0
  save_pending_units "$pending_units"
}

agent_binary=/usr/bin/nurproxy-agent
pending_units_file=/run/nurproxy-agent-upgrade.pending
agent_was_active=0
units_failed=0
# 1 while units this script stopped wait to be started again.
units_stopped=0
# none, then moving from the first moved entry on, then done.
state_migration=none
# Everything an agent keeps directly in its data directory, except certs/ and
# state/, which are the root helper's and the new data directory here.
legacy_state_names="agent-id token cert.key agent.yaml runtime.json logs recovery self-update errorpages-caddy dryrun-disk-certs nurproxy-agent.log nurproxy-agent.err.log"
# What agents since 0.8.0 keep next to state/ and older scripts do not know.
downgrade_names="instances errorpages state.selfupdate"
downgrade_backup=/var/backups/nurproxy-agent

trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Checked before any unit is stopped, so a refused upgrade leaves the agent
# running.
install -d -o root -g root -m 0755 /var/lib/nurproxy-agent
refuse_linked_dirs /var/lib/nurproxy-agent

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

# Before the migration: an upgrade that ends here has not split the data yet.
set_aside_downgrade_leftovers /var/lib/nurproxy-agent
migrate_legacy_state /var/lib/nurproxy-agent
find /var/lib/nurproxy-agent/state -xdev -exec chown -h nurproxy:nurproxy {} +
chmod 0700 /var/lib/nurproxy-agent/state

install -d -o root -g nurproxy -m 0770 /var/lib/nurproxy-agent/helper-staging
install -d -o root -g root -m 0700 /var/lib/nurproxy-agent/helper
install -d -o root -g root -m 0700 /var/lib/nurproxy-agent/certs
find /var/lib/nurproxy-agent/helper /var/lib/nurproxy-agent/certs -xdev -exec chown -h root:root {} +
state_migration="done"
report_foreign_entries /var/lib/nurproxy-agent

# "nurproxy-agent setup --instance" creates it. Without named instances it stays
# away, so a downgrade finds nothing to move.
if exists /var/lib/nurproxy-agent/instances; then
  install -d -o root -g root -m 0755 /var/lib/nurproxy-agent/instances
  secure_instance_roots /var/lib/nurproxy-agent/instances
fi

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
