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
#   --no-service      install the binary only, skip service registration
#   --component <c>   deprecated alias for the positional component
#   -h, --help        show this help
#
# Env overrides: REPO, VERSION, CHANNEL, INSTALL_DIR.

set -eu

REPO="${REPO:-NurRobin/NurProxy}"
VERSION="${VERSION:-latest}"
CHANNEL="${CHANNEL:-stable}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
COMPONENT=""
NO_SERVICE=0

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
    --no-service) NO_SERVICE=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do append_pass "$1"; shift; done ;;
    *) append_pass "$1"; shift ;;
  esac
done

[ -n "$COMPONENT" ] || COMPONENT="both"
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

# --- resolve release -------------------------------------------------------
if [ "$CHANNEL" = "nightly" ]; then
  # The releases list is newest first; nightly tags carry "-nightly.".
  info "looking up the newest nightly of ${REPO}"
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=50" \
    | grep -o '"tag_name": *"[^"]*-nightly\.[^"]*"' \
    | head -n1 \
    | sed -E 's/.*"([^"]*)"$/\1/')" || true
  [ -n "$VERSION" ] || err "no nightly release found for ${REPO}"
fi
if [ "$VERSION" = "latest" ]; then
  api="https://api.github.com/repos/${REPO}/releases/latest"
else
  api="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
fi
info "fetching release metadata (${VERSION}) for ${REPO}"
release_json="$(curl -fsSL "$api")" || err "could not fetch release metadata"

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

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# fetch_checksums — downloads the release's checksums.txt into $tmp (once).
fetch_checksums() {
  [ -f "${tmp}/checksums.txt" ] && return 0
  sums_url="$(printf '%s' "$release_json" \
    | grep -o '"browser_download_url": *"[^"]*"' \
    | sed -E 's/.*"(https[^"]*)".*/\1/' \
    | grep -E '/checksums\.txt$' \
    | head -n1)"
  [ -n "$sums_url" ] || err "release ${VERSION} publishes no checksums.txt — cannot verify downloads"
  curl -fsSL "$sums_url" -o "${tmp}/checksums.txt" || err "could not download checksums.txt"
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
install_binary() {
  comp="$1"
  url="$(printf '%s' "$release_json" \
    | grep -o '"browser_download_url": *"[^"]*"' \
    | sed -E 's/.*"(https[^"]*)".*/\1/' \
    | grep -E "/${comp}_[^/]*_${os}_${arch}\.tar\.gz$" \
    | head -n1)"
  [ -n "$url" ] || err "no ${comp} asset for ${os}/${arch} in release ${VERSION}"
  asset="${url##*/}"

  info "downloading ${comp} (${os}/${arch})"
  curl -fsSL "$url" -o "${tmp}/${asset}" || err "download failed: $url"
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
  $RUNROOT "$bin" install "$@"
}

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
if [ "$COMPONENT" = "both" ]; then
  echo "  Binaries installed to ${INSTALL_DIR}. Register a service with, e.g.:"
  echo "    sudo ${INSTALL_DIR}/nurproxy install --port 8080"
  echo "    sudo ${INSTALL_DIR}/nurproxy-agent install --orchestrator <URL> --fqdn <host.zone>"
fi
