#!/usr/bin/env python3
"""sample.py <label> <seconds> [interval]

Samples every NurProxy daemon of a running sandbox for <seconds> and appends one
JSON line per process to $RESULTS: RSS/PSS, CPU s/min, threads and, when the
stack runs with PPROF=1, goroutines, heap and allocation rate from pprof.
The orchestrator row also counts the requests per route logged to
$ORCH_LOG (default $WORKDIR/orch.log) during the window.

Env: see npfoot.py, plus PP=0 to skip pprof, ORCH_LOG. Touch
$WORKDIR/stop-<label> to end a run early.
"""
import collections
import json
import os
import re
import sys
import time

import npfoot

USAGE = "usage: sample.py <label> <seconds> [interval]"

# "2026/01/02 15:04:05 GET /api/v1/agents/<id>/heartbeat 200 1.2ms"
REQUEST_LINE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (/\S*) (\d{3}) ")
ID_SEGMENT = re.compile(r"^(?=.*\d)[0-9a-zA-Z_-]{8,}$|^\d+$")


def route_key(method, path):
    """Collapse ids in a path so /agents/<uuid>/heartbeat counts as one route."""
    parts = ["{id}" if ID_SEGMENT.match(p) else p for p in path.split("?")[0].split("/")]
    return method + " " + "/".join(parts)


def log_offset(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def count_routes(path, start):
    if start is None:
        return None
    counts = collections.Counter()
    with open(path, errors="replace") as f:
        f.seek(start)
        for line in f:
            m = REQUEST_LINE.search(line)
            if m:
                counts[route_key(m.group(1), m.group(2))] += 1
    return dict(counts.most_common())


def snap(pid):
    with open("/proc/%d/status" % pid) as f:
        status = f.read()
    with open("/proc/%d/smaps_rollup" % pid) as f:
        smaps = f.read()

    def st(key):
        return int(re.search(key + r":\s+(\d+)", status).group(1))

    def sm(key):
        return int(re.search(r"^" + key + r":\s+(\d+)", smaps, re.M).group(1))

    return dict(rss=st("VmRSS"), anon=st("RssAnon"), pss=sm("Pss"), thr=st("Threads"),
                ticks=npfoot.cpu_ticks(pid), t=time.time())


def pprof(role):
    port = npfoot.pprof_port(role)
    try:
        out = npfoot.pprof_heap(port, gc=True)
        out["gor"] = npfoot.pprof_goroutines(port)
        return out
    except Exception as e:  # pprof off or process busy: keep the /proc numbers
        return {"err": str(e)[:60]}


def main():
    if len(sys.argv) < 3:
        sys.exit(USAGE)
    label, duration = sys.argv[1], float(sys.argv[2])
    interval = float(sys.argv[3]) if len(sys.argv) > 3 else 5
    use_pprof = os.environ.get("PP", "1") == "1"
    orch_log = os.environ.get("ORCH_LOG", os.path.join(npfoot.WORKDIR, "orch.log"))
    stop_file = os.path.join(npfoot.WORKDIR, "stop-" + label)

    procs = npfoot.processes()
    if not procs:
        sys.exit("no running nurproxy / nurproxy-agent process found")
    first = {p: snap(p) for p in procs}
    peak = {p: first[p]["rss"] for p in procs}
    pp0 = {p: pprof(procs[p]) for p in procs} if use_pprof else {}
    log_start = log_offset(orch_log)

    end = time.time() + duration
    while time.time() < end and not os.path.exists(stop_file):
        time.sleep(min(interval, max(0, end - time.time())))
        for p in procs:
            try:
                peak[p] = max(peak[p], snap(p)["rss"])
            except OSError:
                pass

    last = {}
    for p in procs:
        try:
            last[p] = snap(p)
        except OSError:
            pass
    pp1 = {p: pprof(procs[p]) for p in procs} if use_pprof else {}
    routes = count_routes(orch_log, log_start)

    rows = []
    for p in sorted(last, key=lambda p: (procs[p] != "orch", procs[p])):
        a, b = first[p], last[p]
        dt = b["t"] - a["t"]
        cpu = (b["ticks"] - a["ticks"]) / os.sysconf("SC_CLK_TCK")
        q, q0 = pp1.get(p, {}), pp0.get(p, {})
        row = dict(
            label=label, proc=procs[p],
            rss_mb=round(b["rss"] / 1024, 1), rss_max_mb=round(peak[p] / 1024, 1),
            anon_mb=round(b["anon"] / 1024, 1), pss_mb=round(b["pss"] / 1024, 1), thr=b["thr"],
            cpu_s_per_min=round(cpu / dt * 60, 3) if dt else 0,
            cpu_pct=round(cpu / dt * 100, 2) if dt else 0,
            gor=q.get("gor"),
            heap_alloc_mb=round(q.get("HeapAlloc", 0) / 1e6, 2),
            heap_inuse_mb=round(q.get("HeapInuse", 0) / 1e6, 2),
            sys_mb=round(q.get("Sys", 0) / 1e6, 1),
            objs=q.get("HeapObjects"),
            alloc_mb_per_min=round((q.get("TotalAlloc", 0) - q0["TotalAlloc"]) / 1e6 / dt * 60, 2)
            if dt and "TotalAlloc" in q0 else None,
            gc_per_min=round((q.get("NumGC", 0) - q0["NumGC"]) / dt * 60, 1) if dt and "NumGC" in q0 else None,
        )
        if procs[p] == "orch" and routes is not None:
            row["requests"] = sum(routes.values())
            row["routes"] = routes
        rows.append(row)

    with open(npfoot.RESULTS, "a") as f:
        for row in aggregate(rows):
            line = json.dumps(row)
            f.write(line + "\n")
            print(line)


def aggregate(rows):
    """More than three agents collapse into one averaged row."""
    agents = [r for r in rows if r["proc"].startswith("agent:")]
    out = [r for r in rows if not r["proc"].startswith("agent:")]
    if len(agents) <= 3:
        return out + agents
    keys = ("rss_mb", "rss_max_mb", "anon_mb", "pss_mb", "cpu_s_per_min", "cpu_pct", "gor",
            "heap_alloc_mb", "heap_inuse_mb", "sys_mb", "alloc_mb_per_min", "gc_per_min")
    avg = {k: round(sum((r[k] or 0) for r in agents) / len(agents), 2) for k in keys}
    out.append({**agents[0], **avg, "proc": "agent(avg of %d)" % len(agents)})
    return out


if __name__ == "__main__":
    main()
