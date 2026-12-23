#!/bin/sh
#
# NurProxy installer — downloads the latest release binary and, for a single
# component, registers it as a native service (systemd / launchd / OpenRC /
# FreeBSD rc.d) in one shot.
#
# Usage:
#   install.sh [agent|orchestrator|both|binary] [options] [-- service-flags]
#
# Components:
#   agent          install nurproxy-agent + register the service
#   orchestrator   install nurproxy + register the service
#   both           install both binaries only (default; no service)
#   binary         alias for "both" — binaries only, never a service
#
# Any flag the installer does not recognise (e.g. --orchestrator, --fqdn,
# --port, --data-dir, --user) is passed straight through to the binary's own
# `install` subcommand. So the canonical one-liner just works:
#
#   curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
#     | sh -s -- agent --orchestrator https://np.example.com --fqdn edge1.example.com
#
#   curl -fsSL .../install.sh | sh -s -- orchestrator --port 8080
#
# Options:
#   --version <tag>   release to install (default: latest)
#   --channel <c>     stable (default: the latest release) or nightly (the
#                     newest nightly pre-release built from the dev branch;
#                     for testing, not for production)
#   --bin-dir <dir>   install location (default: /usr/local/bin)
#   --repo <owner/r>  GitHub repo (default: NurRobin/NurProxy)
#   --proxy <url>     outbound HTTP(S) proxy, e.g. http://proxy.example.com:3128:
#                     used for every download and handed to `<binary> install
#                     --proxy`, which writes HTTPS_PROXY, HTTP_PROXY and
#                     NO_PROXY=localhost,127.0.0.1,::1 into the service's
#                     environment (systemd units). A URL with a password is
#                     visible in the process list while this script runs; set
#                     NP_PROXY in the environment instead.
#   --no-service      install the binary only, skip service registration
#   --component <c>   deprecated alias for the positional component
#   -h, --help        show this help
#
# Env overrides: REPO, VERSION, CHANNEL, INSTALL_DIR, NP_PROXY (same as
# --proxy, which wins when both are given). A HTTPS_PROXY already in
# the environment is used by curl for the downloads only; pass --proxy to also
# configure the installed service.

set -eu

REPO="${REPO:-NurRobin/NurProxy}"
VERSION="${VERSION:-latest}"
CHANNEL="${CHANNEL:-stable}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
COMPONENT=""
NO_SERVICE=0
PROXY="${NP_PROXY:-}"

# PASS holds passthrough service-flags, one per line, so values may contain spaces.
PASS=""
append_pass() {
  if [ -z "$PASS" ]; then PASS="$1"; else PASS="$PASS
$1"; fi
}

err() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
usage() { sed -n '/^#!/d; s/^# \{0,1\}//p' "$0" 2>/dev/null; }

# --- parse args ------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    agent|orchestrator|both|binary)
      if [ -z "$COMPONENT" ]; then COMPONENT="$1"; else append_pass "$1"; fi
      shift ;;
    --component) COMPONENT="${2:-}"; shift 2 ;;
    --component=*) COMPONENT="${1#*=}"; shift ;;
    --version)   VERSION="${2:-}"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --bin-dir)   INSTALL_DIR="${2:-}"; shift 2 ;;
    --bin-dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --channel)   CHANNEL="${2:-}"; shift 2 ;;
    --channel=*) CHANNEL="${1#*=}"; shift ;;
    --repo)      REPO="${2:-}"; shift 2 ;;
    --repo=*)    REPO="${1#*=}"; shift ;;
    --proxy)     PROXY="${2:-}"; [ -n "$PROXY" ] || err "--proxy needs a URL"; shift 2 ;;
    --proxy=*)   PROXY="${1#*=}"; [ -n "$PROXY" ] || err "--proxy needs a URL"; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do append_pass "$1"; shift; done ;;
    *) append_pass "$1"; shift ;;
  esac
done

[ -n "$COMPONENT" ] || COMPONENT="both"
# The service install gets --proxy too, so the daemon uses the same proxy. The
# URL may hold a password: "-" makes the binary read it from stdin, see
# run_service_install.
if [ -n "$PROXY" ]; then append_pass "--proxy"; append_pass "-"; fi
if [ "$COMPONENT" = "binary" ]; then COMPONENT="both"; NO_SERVICE=1; fi
case "$COMPONENT" in
  orchestrator|agent|both) : ;;
  *) err "invalid component: ${COMPONENT} (agent|orchestrator|both|binary)" ;;
esac
case "$CHANNEL" in
  stable) : ;;
  nightly) [ "$VERSION" = "latest" ] || err "--channel nightly and --version exclude each other" ;;
  *) err "invalid channel: ${CHANNEL} (stable|nightly)" ;;
esac

# --- requirements & platform ----------------------------------------------
command -v curl >/dev/null 2>&1 || err "curl is required"
command -v tar  >/dev/null 2>&1 || err "tar is required"

# sha256 verifier: sha256sum on Linux, shasum (perl, ships with macOS) elsewhere.
if command -v sha256sum >/dev/null 2>&1; then
  SHA256="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA256="shasum -a 256"
else
  err "sha256sum (or shasum) is required to verify downloads"
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux|darwin|freebsd) : ;;
  msys*|mingw*|cygwin*|windows*) err "Windows is not supported — run NurProxy on Linux, macOS, or FreeBSD (or in WSL2/Docker)" ;;
  *) err "unsupported OS: $os" ;;
esac

case "$(uname -m)" in
  x86_64|amd64)         arch="amd64" ;;
  aarch64|arm64)        arch="arm64" ;;
  armv7l|armv7|armhf)   arch="armv7" ;;
  *) err "unsupported architecture: $(uname -m)" ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# fetch <url> <outfile> [curl-options] — runs curl and, when it fails, says
# why in plain words (DNS, connection, timeout, TLS, HTTP status) and exits.
# On success FETCH_REDIRECT holds the Location of an unfollowed redirect.
# FETCH_NOT_FOUND, when set, replaces the explanation given for an HTTP 404.
# PROXY, when set (--proxy), is handed to curl in the environment, not with -x:
# it may hold a password, and arguments show up in the process list.
fetch() {
  f_url="$1"; f_out="$2"; shift 2
  f_rc=0
  # shellcheck disable=SC2030 # meant for this one curl call only
  f_meta="$(if [ -n "${PROXY:-}" ]; then export https_proxy="$PROXY" http_proxy="$PROXY"; fi
    curl -fs --connect-timeout 30 -w '%{http_code} %{redirect_url}' -o "$f_out" "$@" "$f_url")" || f_rc=$?
  f_code="${f_meta%% *}"
  FETCH_REDIRECT=""
  case "$f_meta" in *" "*) FETCH_REDIRECT="${f_meta#* }" ;; esac
  [ "$f_rc" -eq 0 ] && return 0
  f_host="${f_url#*://}"; f_host="${f_host%%/*}"
  case "$f_rc" in
    5)  f_why="could not resolve the proxy host (curl exit 5)" ;;
    6)  f_why="could not resolve ${f_host}: DNS lookup failed (curl exit 6)" ;;
    7)  f_why="could not connect to ${f_host}: connection refused or no route (curl exit 7)" ;;
    28) f_why="timed out talking to ${f_host} (curl exit 28)" ;;
    35|51|58|60) f_why="TLS handshake or certificate check with ${f_host} failed (curl exit ${f_rc}); a TLS-intercepting proxy or missing CA certificates?" ;;
    22) f_why="${f_url} answered HTTP ${f_code}"
        if [ "$f_code" = "404" ]; then
          f_why="${f_why} (${FETCH_NOT_FOUND:-not found: wrong --version or --repo, or no asset for this platform?})"
        fi ;;
    *)  f_why="request to ${f_url} failed (curl exit ${f_rc})" ;;
  esac
  echo "error: ${f_why}" >&2
  # shellcheck disable=SC2031 # the caller's own variable
  if [ -n "${PROXY:-}" ]; then
    echo "hint: --proxy is set; check that the proxy is reachable and allows ${f_host}" >&2
  elif [ -n "${HTTPS_PROXY:-}${https_proxy:-}" ]; then
    echo "hint: HTTPS_PROXY is set; check that the proxy is reachable and allows ${f_host}" >&2
  else
    echo "hint: behind a proxy? run again with --proxy http://<proxy>:<port> (or set HTTPS_PROXY for the downloads only)" >&2
  fi
  exit 1
}

# resolve_release — sets TAG (the git tag, e.g. v0.8.0) and REL_VERSION (the
# version inside asset names, e.g. 0.8.0) without the GitHub REST API, which
# has a low anonymous rate limit and is blocked on some networks.
resolve_release() {
  if [ "$CHANNEL" = "nightly" ]; then
    # Nightly still looks its tag up through api.github.com: plain github.com
    # has no "newest pre-release" redirect. The downloads below do not use
    # the API. Kept until there is a decision on how nightly should resolve.
    info "looking up the newest nightly of ${REPO}"
    fetch "https://api.github.com/repos/${REPO}/releases?per_page=50" "${tmp}/releases.json" -L
    # The releases list is newest first; nightly tags carry "-nightly.".
    VERSION="$(grep -o '"tag_name": *"[^"]*-nightly\.[^"]*"' "${tmp}/releases.json" \
      | head -n1 \
      | sed -E 's/.*"([^"]*)"$/\1/')" || true
    [ -n "$VERSION" ] || err "no nightly release found for ${REPO}"
  fi
  if [ "$VERSION" = "latest" ]; then
    info "looking up the latest release of ${REPO}"
    # github.com answers /releases/latest with a redirect to /releases/tag/<tag>.
    fetch "https://github.com/${REPO}/releases/latest" /dev/null -I
    # A renamed or transferred repository first redirects to the new
    # name's /releases/latest; follow a few such hops before parsing.
    hops=0
    while [ "$hops" -lt 5 ]; do
      case "$FETCH_REDIRECT" in
        https://github.com/*/releases/latest) fetch "$FETCH_REDIRECT" /dev/null -I ;;
        *) break ;;
      esac
      hops=$((hops + 1))
    done
    case "$FETCH_REDIRECT" in
      */releases/tag/?*) TAG="${FETCH_REDIRECT##*/releases/tag/}" ;;
      *) err "could not determine the latest release of ${REPO} (no release published yet?)" ;;
    esac
    case "$TAG" in */*|*"?"*|*" "*) err "unexpected latest-release redirect: ${FETCH_REDIRECT}" ;; esac
  else
    TAG="v${VERSION#v}"
  fi
  REL_VERSION="${TAG#v}"
  RELEASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
}

# fetch_checksums — downloads the release's checksums.txt into $tmp (once).
fetch_checksums() {
  [ -f "${tmp}/checksums.txt" ] && return 0
  FETCH_NOT_FOUND="release ${TAG} publishes no checksums.txt — cannot verify downloads; incomplete or still-uploading release?"
  fetch "${RELEASE_URL}/checksums.txt" "${tmp}/checksums.txt" -L
  FETCH_NOT_FOUND=""
}

# verify_checksum <asset-filename> — checks the downloaded asset in $tmp against
# checksums.txt. Fails hard on a mismatch or a missing checksum entry.
verify_checksum() {
  asset="$1"
  fetch_checksums
  info "verifying checksum for ${asset}"
  # Match the filename field exactly (grep would treat dots in the asset name
  # as regex wildcards) and accept the "*name" binary-mode form. An empty
  # match must fail here explicitly: without pipefail a failed grep piped
  # into `$SHA256 -c` is not a reliable failure on every implementation.
  sum_line="$(awk -v a="$asset" '$2 == a || $2 == "*" a' "${tmp}/checksums.txt")"
  [ -n "$sum_line" ] || err "no checksum entry for ${asset} in checksums.txt — aborting (incomplete release?)"
  ( cd "$tmp" && printf '%s\n' "$sum_line" | $SHA256 -c - >/dev/null 2>&1 ) \
    || err "checksum verification FAILED for ${asset} — aborting (corrupt or tampered download?)"
}

# install_binary <comp-asset-name> — downloads, verifies, and installs that binary.
# Asset names follow the goreleaser archive template: <comp>_<version>_<os>_<arch>.
install_binary() {
  comp="$1"
  asset="${comp}_${REL_VERSION}_${os}_${arch}.tar.gz"

  info "downloading ${comp} ${TAG} (${os}/${arch})"
  fetch "${RELEASE_URL}/${asset}" "${tmp}/${asset}" -L
  verify_checksum "$asset"
  tar -xzf "${tmp}/${asset}" -C "$tmp" "$comp" || err "could not extract ${comp}"

  info "installing ${comp} -> ${INSTALL_DIR}/${comp}"
  $SUDO install -m 0755 "${tmp}/${comp}" "${INSTALL_DIR}/${comp}"
}

# run_service_install <binary> — runs `<binary> install <passthrough>` as root.
run_service_install() {
  bin="${INSTALL_DIR}/$1"
  info "registering service: ${bin} install"
  # Split PASS on newlines only so flag values keep their spaces.
  oldifs="$IFS"; IFS='
'
  # shellcheck disable=SC2086
  set -- $PASS
  IFS="$oldifs"
  if [ -n "$PROXY" ]; then
    printf '%s\n' "$PROXY" | $RUNROOT "$bin" install "$@"
  else
    $RUNROOT "$bin" install "$@"
  fi
}

# print_next_steps — the closing hint when no service was registered. With
# --proxy the suggested commands carry it too, or the services would run
# without the proxy the downloads needed. A proxy URL with credentials is not
# echoed back.
print_next_steps() {
  ps_proxy=""
  if [ -n "${PROXY:-}" ]; then
    case "$PROXY" in
      *@*) ps_proxy=" --proxy <proxy URL>" ;;
      *)   ps_proxy=" --proxy ${PROXY}" ;;
    esac
  fi
  ps_orch="sudo ${INSTALL_DIR}/nurproxy install --port 8080${ps_proxy}"
  ps_agent="sudo ${INSTALL_DIR}/nurproxy-agent install --orchestrator <URL> --fqdn <host.zone>${ps_proxy}"
  if [ "$COMPONENT" = "both" ]; then
    echo "  Binaries installed to ${INSTALL_DIR}. Register a service with, e.g.:"
    echo "    ${ps_orch}"
    echo "    ${ps_agent}"
  elif [ "$NO_SERVICE" -eq 1 ] && [ -n "$ps_proxy" ]; then
    echo "  No service registered (--no-service). Pass --proxy when you register it, e.g.:"
    if [ "$COMPONENT" = "orchestrator" ]; then echo "    ${ps_orch}"; else echo "    ${ps_agent}"; fi
  fi
}

resolve_release

# sudo for writing INSTALL_DIR if we can't ourselves.
SUDO=""
if [ ! -w "$INSTALL_DIR" ] && [ ! -w "$(dirname "$INSTALL_DIR")" ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; else err "cannot write to ${INSTALL_DIR} and sudo not found"; fi
fi
$SUDO mkdir -p "$INSTALL_DIR"

# sudo for the (root-only) service install step.
RUNROOT=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then RUNROOT="sudo"; fi
fi

case "$COMPONENT" in
  orchestrator)
    install_binary "nurproxy"
    [ "$NO_SERVICE" -eq 1 ] || run_service_install "nurproxy"
    ;;
  agent)
    install_binary "nurproxy-agent"
    [ "$NO_SERVICE" -eq 1 ] || run_service_install "nurproxy-agent"
    ;;
  both)
    install_binary "nurproxy"
    install_binary "nurproxy-agent"
    ;;
esac

echo
info "done."
print_next_steps
