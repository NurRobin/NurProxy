#!/usr/bin/env python3
"""scale.py <target_total_domains>

Creates central-TLS domains (round-robin over every agent's servers) until the
sandbox holds <target_total_domains>, then waits up to 15 min for all of them
to turn active. Prints one JSON summary line. Env: see npfoot.py.
"""
import collections
import json
import sys
import time

import npfoot


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: scale.py <target_total_domains>")
    target = int(sys.argv[1])
    zone = npfoot.zone_id()
    servers = []
    for agent in npfoot.api("GET", "/api/v1/agents"):
        servers += [s["id"] for s in npfoot.api("GET", "/api/v1/agents/%s/servers" % agent["id"])]
    if not servers:
        sys.exit("no servers in the sandbox")

    i = len(npfoot.api("GET", "/api/v1/domains"))
    t0, errs = time.time(), 0
    while i < target:
        body = {"subdomain": "d%d" % i, "zone_id": zone, "server_id": servers[i % len(servers)],
                "port": 8000 + (i % 1000), "ssl_mode": "central"}
        try:
            npfoot.api("POST", "/api/v1/domains", body, timeout=60)
        except Exception as e:
            errs += 1
            if errs < 4:
                print("ERR", e, npfoot.http_error_body(e), file=sys.stderr)
        i += 1
    t1 = time.time()

    while True:
        doms = npfoot.api("GET", "/api/v1/domains")
        active = sum(1 for d in doms if d["status"] == "active")
        if active >= len(doms) or time.time() - t1 > 900:
            break
        time.sleep(1)
    print(json.dumps(dict(target=target, total=len(doms), active=active, create_s=round(t1 - t0, 1),
                          converge_s=round(time.time() - t1, 1), errs=errs,
                          status=dict(collections.Counter(d["status"] for d in doms)))))


if __name__ == "__main__":
    main()
