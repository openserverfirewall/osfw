#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run as root" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BIN_SRC="${1:-}"
EXPECTED_SHA="${2:-}"

if [[ -z "$BIN_SRC" || ! -f "$BIN_SRC" ]]; then
  echo "usage: $0 <path-to-nlkfw-binary> <expected-sha256|--allow-unverified>" >&2
  exit 1
fi
if [[ "$EXPECTED_SHA" != "--allow-unverified" ]]; then
  if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "error: provide a 64-hex SHA-256 digest (or explicit --allow-unverified)" >&2
    exit 1
  fi
  ACTUAL_SHA="$(sha256sum "$BIN_SRC" | awk '{print tolower($1)}')"
  WANT_SHA="$(echo "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
  if [[ "$ACTUAL_SHA" != "$WANT_SHA" ]]; then
    echo "error: sha256 mismatch (got $ACTUAL_SHA want $WANT_SHA)" >&2
    exit 1
  fi
fi

install -d -m 0750 /etc/nlkfw /var/lib/nlkfw /var/log/nlkfw
install -m 0755 "$BIN_SRC" /usr/local/bin/nlkfw
if [[ ! -f /etc/nlkfw/nlkfw.yaml ]]; then
  install -m 0600 "${REPO_ROOT}/configs/nlkfw.example.yaml" /etc/nlkfw/nlkfw.yaml
fi

echo "--- Host discovery (Ubuntu / Debian / AlmaLinux / Rocky / CentOS / Alpine) ---"
/usr/local/bin/nlkfw discover || true
/usr/local/bin/nlkfw config validate --config /etc/nlkfw/nlkfw.yaml

if command -v systemctl >/dev/null 2>&1; then
  install -m 0644 "${SCRIPT_DIR}/nlkfw.service" /etc/systemd/system/nlkfw.service
  systemctl daemon-reload
  echo "Installed systemd unit nlkfw.service (dry_run=true by default)."
elif command -v rc-service >/dev/null 2>&1; then
  echo "OpenRC detected (Alpine); configure /etc/init.d/nlkfw before enabling."
fi
echo "Review /etc/nlkfw/nlkfw.yaml and warnings above before switching dry_run to false."
