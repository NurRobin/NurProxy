#!/usr/bin/env bash
# measure.sh <label> [samples] [interval_s]
#
# Samples every nurproxy / nurproxy-agent process on a real host (run as root
# so /proc of the agent and its root helper is readable) and writes one CSV row
# per process and sample to $OUT_DIR/np-measure-<label>.csv (default /tmp).
# Roles: orch, agent, helper (the agent's root-helper subcommand).
set -euo pipefail
label=${1:?usage: measure.sh <label> [samples] [interval_s]}
n=${2:-60}
iv=${3:-15}
out="${OUT_DIR:-/tmp}/np-measure-$label.csv"
echo "ts,pid,role,rss_kb,rss_anon_kb,rss_file_kb,pss_kb,pss_anon_kb,swap_kb,cpu_ticks,threads,vctx,nvctx,fds" >"$out"
for _ in $(seq 1 "$n"); do
  for pid in $(pgrep -x nurproxy; pgrep -x nurproxy-agent); do
    [[ -r /proc/$pid/status ]] || continue
    args=$(tr '\0' ' ' <"/proc/$pid/cmdline")
    case "$args" in *root-helper*) role=helper ;; *nurproxy-agent*) role=agent ;; *) role=orch ;; esac
    st=$(cat "/proc/$pid/status")
    sm=$(cat "/proc/$pid/smaps_rollup" 2>/dev/null || true)
    g() { echo "$st" | awk -v k="$1:" '$1==k{print $2}'; }
    s() { echo "$sm" | awk -v k="$1:" '$1==k{print $2}'; }
    ticks=$(awk '{print $14+$15}' "/proc/$pid/stat")
    fds=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
    echo "$(date +%s),$pid,$role,$(g VmRSS),$(g RssAnon),$(g RssFile),$(s Pss),$(s Pss_Anon),$(g VmSwap),$ticks,$(g Threads),$(g voluntary_ctxt_switches),$(g nonvoluntary_ctxt_switches),$fds" >>"$out"
  done
  sleep "$iv"
done
echo "wrote $out"
