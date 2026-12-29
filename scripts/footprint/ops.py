#!/usr/bin/env python3
"""ops.py <op> <count>

  update     change the port of <count> domains, waiting for convergence after each
  renew      force-renew <count> certificates, 0.5 s apart
  discovery  run the first server-discovery source <count> times
  dash       <count> dashboard refreshes (Domains + Agents page requests)

Prints one JSON line with the wall time. Env: see npfoot.py; ZONE is the
sandbox zone name for renew (default sandbox.test).
"""
import json
import os
import sys
import time

import npfoot

ZONE = os.environ.get("ZONE", "sandbox.test")


def wait_active():
    t = time.time()
    while time.time() - t < 300:
        if all(d["status"] == "active" for d in npfoot.api("GET", "/api/v1/domains")):
            return
        time.sleep(0.3)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    op, n = sys.argv[1], int(sys.argv[2])
    t0 = time.time()
    doms = npfoot.api("GET", "/api/v1/domains")
    if op == "update":
        for i in range(n):
            d = doms[(i * 7 + 3) % len(doms)]
            try:
                npfoot.api("PUT", "/api/v1/domains/%s" % d["id"], {"port": 20000 + i})
            except Exception as e:
                print("ERR", e, npfoot.http_error_body(e), file=sys.stderr)
                break
            wait_active()
    elif op == "renew":
        for i in range(n):
            d = doms[(i * 7 + 3) % len(doms)]
            try:
                npfoot.api("POST", "/api/v1/certificates/renew", {"host": "%s.%s" % (d["subdomain"], ZONE)})
            except Exception as e:
                print("ERR", e, npfoot.http_error_body(e), file=sys.stderr)
                break
            time.sleep(0.5)
    elif op == "discovery":
        sid = npfoot.api("GET", "/api/v1/discovery/sources")[0]["id"]
        for _ in range(n):
            npfoot.api("POST", "/api/v1/discovery/sources/%s/run" % sid)
            time.sleep(0.2)
    elif op == "dash":
        aid = npfoot.api("GET", "/api/v1/agents")[0]["id"]
        pages = ["/api/v1/domains", "/api/v1/agents", "/api/v1/zones", "/api/v1/settings",
                 "/api/v1/providers", "/api/v1/certificates", "/api/v1/artifacts",
                 "/api/v1/agents/%s/servers" % aid, "/api/v1/auth/status"]
        for _ in range(n):
            for p in pages:
                npfoot.api("GET", p)
    else:
        sys.exit(__doc__)
    print(json.dumps(dict(op=op, n=n, wall_s=round(time.time() - t0, 2))))


if __name__ == "__main__":
    main()
