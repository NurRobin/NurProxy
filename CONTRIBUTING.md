# Contributing to NurProxy

## Branch model

NurProxy uses a two-tier protected-branch flow. **No one pushes directly to
`main` or `dev`** — every change lands through a pull request that passes CI.

| Branch        | Role                                  | Protected |
| ------------- | ------------------------------------- | --------- |
| `main`        | Release branch. Always deployable.    | yes       |
| `dev`         | Integration branch. Day-to-day target.| yes       |
| `feat/*` etc. | Short-lived work branches.            | no        |

### Everyday flow

1. Branch off **`dev`**:
   ```bash
   git checkout dev && git pull
   git checkout -b feat/my-change
   ```
2. Commit using [Conventional Commits](https://www.conventionalcommits.org/)
   (`feat:`, `fix:`, `chore:`, `docs:`, `test:`).
3. Open a PR into **`dev`**. CI (Lint, Test, Build) must pass before it can merge.
4. When `dev` is ready to ship, open a PR from **`dev` into `main`**. That merge
   is what cuts a release-ready `main`.

Tagging a `v*` tag on `main` triggers the release workflow (GoReleaser).

### Branch naming

`feat/…` features · `fix/…` bug fixes · `chore/…` tooling/infra · `docs/…` docs ·
`test/…` tests.

## Before you open a PR

```bash
make test    # go test -race ./...
make lint    # golangci-lint + frontend eslint
make build   # builds dashboard + both binaries
```

CI runs the same checks on every PR into `main` and `dev`; all three
(**Lint**, **Test**, **Build**) are required to merge.

## Protection rules (enforced on `main` and `dev`)

- Pull request required before merging (no direct pushes).
- Required status checks: `Lint`, `Test`, `Build` (branch must be up to date).
- Force-pushes and branch deletion are blocked.
- Conversation resolution required before merge.

`main` additionally enforces these rules for administrators.

## Sandbox / dry-run mode

For local development and CI you can run the orchestrator in **dry-run mode**: it runs the full control plane — reconciler, DNS state machine, certificate issuance and renewal — but **simulates every DNS and ACME call instead of executing it**. No live Cloudflare zone, no Let's Encrypt round trips, and no rate-limit risk. DNS mutations land in an in-memory store that reads back correctly (so `create CNAME → present TXT challenge → clean up TXT` sequences behave realistically), and ACME issuance returns a self-signed certificate with a 90-day validity.

```bash
# Mock everything (DNS + ACME):
NP_DRY_RUN=true ./nurproxy

# Or per subsystem, for partial testing:
NP_DNS_DRY_RUN=true ./nurproxy     # mock DNS, real ACME (DNS-01 cannot complete — see note)
NP_ACME_DRY_RUN=true ./nurproxy    # real DNS, mock ACME

# Exercise issuance error paths without waiting for a real failure:
NP_ACME_DRY_RUN=true NP_DRY_RUN_FAIL=ratelimit ./nurproxy   # ratelimit | challenge | propagation
```

Note that `NP_DNS_DRY_RUN` (mock DNS) combined with **real** ACME cannot complete a DNS-01 challenge: the challenge TXT record only lands in the in-memory DNS store and is never published to a resolvable zone, so Let's Encrypt can't validate it. Use that combination for non-issuance DNS testing only; for full TLS flows use `NP_DRY_RUN` (mock both) or `NP_ACME_DRY_RUN` (real DNS, mock ACME).

The `-dry-run` CLI flag is equivalent to `NP_DRY_RUN=true`. Every simulated call is logged and tagged in the audit log with `source: dryrun`, the dashboard shows a persistent **"Dry-run mode"** banner, and `/api/v1/health` reports `dry_run`, `dns_dry_run`, and `acme_dry_run` so there's no confusion with a live instance. Provider setup (validate + list zones) is mocked too, so you can wire up a Cloudflare provider with a dummy token and run the whole flow end-to-end without provisioning anything.

### The agent runs dry too

The agent has its own sandbox mode (`-dry-run` / `NP_DRY_RUN`): the reverse proxy is simulated entirely in-memory — no Caddy subprocess, no `:80`/`:443` binding, no privileged file ops — while registration, adoption, heartbeat, the push stream, and route rendering all run for real. Because nothing binds a port, you can run many agents on one machine. Route rendering still goes through the real renderer, so the artifacts match production built-in Caddy exactly.

```bash
nurproxy-agent -dry-run -orchestrator http://localhost:8080 -fqdn edge1.example.com
```

### One command for the whole stack

`make dev-sandbox` builds and launches a dry-run orchestrator plus one or more dry-run agents and seeds a working topology (provider with a dummy token, zone, adopted agents, servers, and central-TLS domains) — a fully populated, "live"-looking environment with zero external calls and zero privileges. Knobs: `AGENTS=3`, `PORT=9000`, `KEEP=0` (tear down after seeding). The launcher lives at [`scripts/dev-sandbox.sh`](scripts/dev-sandbox.sh).

`make test-sandbox` runs the same flow as a self-contained end-to-end test (`test/sandbox`, behind the `sandbox` build tag): it boots both binaries in dry-run, drives the REST API to stand up a central-TLS domain, and asserts the control plane converges (domain active, certificate issued, DNS records simulated, audit tagged `dryrun`) — no secrets, no external dependencies. It also runs in CI. When a real `caddy` is on PATH (or `NP_SANDBOX_CADDY` points to one), the test also runs the rendered Caddy config through `caddy validate`; with `nginx` on PATH (or `NP_SANDBOX_DOCKER=1`) the rendered nginx vhosts get a real `nginx -t`.

### Live profile: real traffic

`PROFILE=live make dev-sandbox` keeps DNS and ACME simulated but lets the agents run a real Caddy on unprivileged loopback ports (`127.0.0.1:18080` / `:18443` by default) in front of a small fake upstream, so you can watch a real request and a real TLS handshake go through the config NurProxy rendered. It needs a `caddy` binary (PATH or `CADDY_BIN`) and no root:

```bash
PROFILE=live make dev-sandbox
curl -k --resolve app1.sandbox.test:18443:127.0.0.1 https://app1.sandbox.test:18443/
```

`make test-sandbox-live` is the scripted version (it skips when caddy is missing). The ports come from three agent options that default to the usual 80/443 on all interfaces: `-caddy-http-port`, `-caddy-https-port`, `-caddy-listen-host`.

## Tech stack

- **Backend**: Go, SQLite (embedded, no CGo), single binary
- **Frontend**: React, TypeScript, Tailwind CSS, built with Vite, embedded via `go:embed`
- **Proxy backends**: Caddy (built-in), nginx, Apache, pluggable via the `proxy.Proxy` interface
- **TLS**: Central DNS-01 issuance via [lego](https://github.com/go-acme/lego), encrypted cert store; Caddy self-ACME as fallback
- **DNS**: Provider plugin system (Cloudflare implemented)
- **Builds**: Multi-arch (amd64, arm64, armv7) via GoReleaser; signed releases with SBOMs

## Project structure

```
cmd/nurproxy/          Orchestrator entry point
cmd/nurproxy-agent/    Agent entry point
internal/orchestrator/ Orchestrator logic (API, database, reconciler)
internal/agent/        Agent logic (proxy management, adoption, heartbeat)
internal/agent/proxy/  Proxy backend interface + Caddy, nginx, Apache implementations
internal/provider/     DNS provider plugin system
internal/shared/       Shared code (models, auth, crypto, route generation)
web/                   Dashboard (Vite + React + Tailwind)
```
