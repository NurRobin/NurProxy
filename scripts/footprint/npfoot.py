"""Shared helpers for the footprint scripts: sandbox API access, process lookup
and pprof reads. Everything is configured through environment variables so the
scripts run against any `make dev-sandbox` checkout:

  WORKDIR     sandbox directory with apikey/zone files   (default ./.dev-sandbox)
  BASE        orchestrator URL                            (default http://localhost:$PORT, PORT=8099)
  PPROF_PORT  orchestrator pprof port; agent n = +n       (default 6060)
  BIN_DIR     only count processes whose binary lives here (default: any)
  RESULTS     JSON-lines file sample.py appends to        (default ./footprint-results.jsonl)
"""
import json
import os
import re
import urllib.request

WORKDIR = os.environ.get("WORKDIR", os.path.join(os.getcwd(), ".dev-sandbox"))
BASE = os.environ.get("BASE", "http://localhost:%s" % os.environ.get("PORT", "8099"))
PPROF_PORT = int(os.environ.get("PPROF_PORT", "6060"))
BIN_DIR = os.environ.get("BIN_DIR", "")
RESULTS = os.environ.get("RESULTS", os.path.join(os.getcwd(), "footprint-results.jsonl"))

ORCH_NAMES = ("nurproxy", "nurproxy-headless")
AGENT_NAME = "nurproxy-agent"


def _read(name):
    with open(os.path.join(WORKDIR, name)) as f:
        return f.read().strip()


def api_key():
    return _read("apikey")


def zone_id():
    return _read("zone")


def api(method, path, body=None, timeout=120):
    req = urllib.request.Request(
        BASE + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + api_key(), "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as f:
        data = f.read()
        return json.loads(data) if data else None


def http_error_body(e):
    read = getattr(e, "read", None)
    return read()[:300] if read else b""


def processes():
    """pid -> role for running NurProxy daemons: "orch" or "agent:<host label>".
    CLI invocations (nurproxy auth ..., nurproxy-agent root-helper ...) are skipped."""
    found = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            exe = os.readlink("/proc/%s/exe" % pid)
            with open("/proc/%s/cmdline" % pid) as f:
                cmd = f.read().split("\0")
        except OSError:
            continue
        if BIN_DIR and not exe.startswith(BIN_DIR.rstrip("/") + "/"):
            continue
        name = os.path.basename(exe)
        if len(cmd) > 1 and cmd[1] and not cmd[1].startswith("-"):
            continue
        if name in ORCH_NAMES:
            found[int(pid)] = "orch"
        elif name == AGENT_NAME:
            fqdn = [cmd[i + 1] for i, c in enumerate(cmd[:-1]) if c in ("-fqdn", "--fqdn")]
            found[int(pid)] = "agent:" + (fqdn[0].split(".")[0] if fqdn else "?")
    return found


def pprof_port(role):
    """Port layout of `PPROF=1 make dev-sandbox`: orchestrator PPROF_PORT,
    agent edge<n> PPROF_PORT+n."""
    if role == "orch":
        return PPROF_PORT
    digits = re.sub(r"\D", "", role)
    return PPROF_PORT + int(digits or 0)


def pprof_heap(port, gc=False):
    url = "http://127.0.0.1:%d/debug/pprof/heap?debug=1%s" % (port, "&gc=1" if gc else "")
    text = urllib.request.urlopen(url, timeout=5).read().decode()
    out = {}
    for key in ("HeapAlloc", "HeapInuse", "HeapSys", "Sys", "NumGC", "HeapObjects", "TotalAlloc", "Mallocs"):
        m = re.search(r"# %s = (\d+)" % key, text)
        if m:
            out[key] = int(m.group(1))
    return out


def pprof_goroutines(port):
    url = "http://127.0.0.1:%d/debug/pprof/goroutine?debug=1" % port
    text = urllib.request.urlopen(url, timeout=3).read().decode()
    return int(re.search(r"total (\d+)", text).group(1))


def cpu_ticks(pid):
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])
