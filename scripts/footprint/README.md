# Footprint measurement

Scripts to measure CPU, memory, allocations and request mix of the orchestrator
and agents, so a change can be compared before and after. They need Linux
(`/proc`) and Python 3 (standard library only).

## Local sandbox

```bash
PPROF=1 AGENTS=3 make dev-sandbox            # pprof on 127.0.0.1:6060 (orch), :6061.. (agents)
python3 scripts/footprint/scale.py 500       # grow to 500 domains, wait for active
python3 scripts/footprint/sample.py idle500 600     # 10 min idle sample
python3 scripts/footprint/ops.py update 10          # 10 single-domain changes
python3 scripts/footprint/ops.py renew 20           # 20 forced renewals
python3 scripts/footprint/epbench.py 30             # cost per API endpoint
```

`sample.py` appends one JSON line per process to `$RESULTS`
(default `./footprint-results.jsonl`): RSS/PSS, CPU seconds per minute,
threads, and with pprof goroutines, heap and allocation rate. The orchestrator
row also carries `routes`, the requests per route logged during the window.

| Variable | Default | Meaning |
|---|---|---|
| `WORKDIR` | `./.dev-sandbox` | sandbox dir; `apikey`, `zone` and `orch.log` are read from here |
| `BASE` | `http://localhost:$PORT` (`PORT`=8099) | orchestrator URL |
| `PPROF_PORT` | `6060` | orchestrator pprof port, agent `edge<n>` uses `PPROF_PORT+n` |
| `BIN_DIR` | any | only count processes whose binary lives in this directory |
| `RESULTS` | `./footprint-results.jsonl` | output of `sample.py` |
| `ORCH_LOG` | `$WORKDIR/orch.log` | log used for the request count |
| `PP` | `1` | `0` skips the pprof reads |
| `ZONE` | `sandbox.test` | zone name for `ops.py renew` |

## Real hosts

`measure.sh <label> [samples] [interval_s]` runs as root on an orchestrator or
agent host and writes `$OUT_DIR/np-measure-<label>.csv` (default `/tmp`), one
row per process and sample, with the root helper as its own role.

For heap and CPU profiles of a production process, start it with
`NP_PPROF_ADDR=127.0.0.1:6060` and reach the port through an SSH tunnel:

```bash
ssh -L 6060:127.0.0.1:6060 <host>
go tool pprof http://127.0.0.1:6060/debug/pprof/profile?seconds=60
```
