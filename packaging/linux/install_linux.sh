#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./nlkfw-linux-amd64}"
EXPECTED_SHA="${2:-}"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "error: binary not found at $BIN_SRC" >&2
  exit 1
fi
if [[ -n "$EXPECTED_SHA" ]]; then
  ACTUAL_SHA="$(sha256sum "$BIN_SRC" | awk '{print $1}')"
  if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    echo "error: sha256 mismatch (got $ACTUAL_SHA want $EXPECTED_SHA)" >&2
    exit 1
  fi
fi

install -d -m 0750 /etc/nlkfw /var/lib/nlkfw /var/run/nlkfw /var/log/nlkfw
install -m 0755 "$BIN_SRC" /usr/local/bin/nlkfw
if [[ ! -f /etc/nlkfw/nlkfw.yaml ]]; then
  install -m 0600 ./configs/nlkfw.example.yaml /etc/nlkfw/nlkfw.yaml
fi

/usr/local/bin/nlkfw config validate --config /etc/nlkfw/nlkfw.yaml
install -m 0644 ./packaging/linux/nlkfw.service /etc/systemd/system/nlkfw.service
systemctl daemon-reload
echo "nlkfw installed (dry_run=true by default). Review /etc/nlkfw/nlkfw.yaml before enabling."
