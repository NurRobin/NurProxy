#!/bin/sh
# Stop and disable the service on real removal (not on upgrade).
# deb passes "remove"; rpm passes "0" on final erase.
set -e

# instance_units prints every loaded or enabled unit of a named instance
# (agents, root helper sockets and root helper services), one per line.
# Only names an instance can have are printed.
instance_units() {
  {
    systemctl list-units --all --plain --no-legend 'nurproxy-agent@*.service' 'nurproxy-agent-helper@*.socket' 'nurproxy-agent-helper@*.service' 2>/dev/null || true
    systemctl list-unit-files --plain --no-legend 'nurproxy-agent@*.service' 'nurproxy-agent-helper@*.socket' 2>/dev/null || true
  } | awk '{print $1}' | while read -r unit; do
    case "$unit" in
      nurproxy-agent@*.service | nurproxy-agent-helper@*.service | nurproxy-agent-helper@*.socket) ;;
      *) continue ;;
    esac
    instance_name=${unit#*@}
    instance_name=${instance_name%.*}
    case "$instance_name" in
      '' | *[!a-z0-9-]*) ;;
      *) printf '%s\n' "$unit" ;;
    esac
  done | sort -u
}

if [ "$1" = "remove" ] || [ "$1" = "0" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --no-reload disable --now nurproxy-agent.service 2>/dev/null || true
    systemctl --no-reload disable --now nurproxy-agent-helper.socket 2>/dev/null || true
    systemctl --no-reload stop nurproxy-agent-helper.service 2>/dev/null || true

    # Named instances, in the same order: agents, helper sockets, helpers.
    units=$(instance_units)
    for unit in $units; do
      case "$unit" in
        nurproxy-agent@*) systemctl --no-reload disable --now "$unit" 2>/dev/null || true ;;
      esac
    done
    for unit in $units; do
      case "$unit" in
        nurproxy-agent-helper@*.socket) systemctl --no-reload disable --now "$unit" 2>/dev/null || true ;;
      esac
    done
    for unit in $units; do
      case "$unit" in
        nurproxy-agent-helper@*.service) systemctl --no-reload stop "$unit" 2>/dev/null || true ;;
      esac
    done
  fi
fi
