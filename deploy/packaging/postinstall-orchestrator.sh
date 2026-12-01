#!/bin/sh
# Post-install for the nurproxy orchestrator package. The orchestrator starts
# with sane defaults, so enable + start it straight away.
set -e

/usr/bin/nurproxy permissions --data-dir /var/lib/nurproxy --environment-file /etc/nurproxy/nurproxy.env --systemd-drop-in /etc/systemd/system/nurproxy.service.d/data-dir.conf

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl enable --now nurproxy.service
  # On an UPGRADE the unit may have changed; enable --now does not restart an
  # already-running service, so try-restart picks up the new unit. (Fresh install:
  # enable --now just started it, so this is a harmless no-op restart.)
  systemctl try-restart nurproxy.service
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

# print_completion_message VERSION HAS_SYSTEMD POSTINST_ARGS...
print_completion_message() {
  new_version=$1
  has_systemd=$2
  shift 2
  if [ "$has_systemd" -ne 1 ]; then
    return 0
  fi
  if package_upgrade "$@"; then
    upgraded="nurproxy upgraded"
    if [ -n "$new_version" ]; then
      upgraded="$upgraded to $new_version"
    fi
    echo "$upgraded, service restarted."
    return 0
  fi
  echo "nurproxy started. Open the dashboard on the configured port (default 8080)."
  echo "Edit /etc/nurproxy/nurproxy.env and 'systemctl restart nurproxy' to change it."
}

has_systemd=0
if command -v systemctl >/dev/null 2>&1; then
  has_systemd=1
fi
installed_version=$(/usr/bin/nurproxy version 2>/dev/null | awk '{print $2}') || installed_version=
print_completion_message "$installed_version" "$has_systemd" "$@"
