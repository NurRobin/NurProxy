#!/usr/bin/env python3
"""epbench.py [N]

Per-endpoint cost on the orchestrator: N sequential GETs per endpoint, then
orchestrator CPU ms, wall ms and allocated MB per request plus response size.
Needs the orchestrator pprof endpoint (PPROF=1 make dev-sandbox) for the
allocation column. Env: see npfoot.py.
"""
import os
import sys
import time
import urllib.request

import npfoot


def get(path):
    req = urllib.request.Request(npfoot.BASE + path, headers={"Authorization": "Bearer " + npfoot.api_key()})
    with urllib.request.urlopen(req, timeout=60) as f:
        return f.read()


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    orch = [p for p, role in npfoot.processes().items() if role == "orch"]
    if len(orch) != 1:
        sys.exit("expected exactly one orchestrator process, found %d (set BIN_DIR)" % len(orch))
    pid = orch[0]
    tick_ms = 1000 / os.sysconf("SC_CLK_TCK")

    def total_alloc():
        return npfoot.pprof_heap(npfoot.PPROF_PORT).get("TotalAlloc", 0)

    aid = npfoot.api("GET", "/api/v1/agents")[0]["id"]
    endpoints = ["/api/v1/health", "/api/v1/auth/status", "/api/v1/agents", "/api/v1/zones",
                 "/api/v1/domains", "/api/v1/agents/upgrade-rollout", "/api/v1/certificates",
                 "/api/v1/artifacts", "/api/v1/settings", "/api/v1/providers",
                 "/api/v1/agents/%s/servers" % aid, "/api/v1/audit-log?limit=50", "/metrics"]
    for ep in endpoints:
        try:
            size = len(get(ep))
        except Exception as e:
            print(ep, "ERR", e)
            continue
        a0, t0, w0 = total_alloc(), npfoot.cpu_ticks(pid), time.time()
        for _ in range(n):
            get(ep)
        wall = time.time() - w0
        ticks = npfoot.cpu_ticks(pid) - t0
        alloc = total_alloc() - a0
        print("%-42s bytes=%8d cpu_ms/req=%6.2f wall_ms/req=%6.2f alloc_MB/req=%6.2f"
              % (ep, size, ticks * tick_ms / n, wall * 1000 / n, alloc / n / 1e6))


if __name__ == "__main__":
    main()
