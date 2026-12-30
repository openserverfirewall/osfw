#!/bin/sh
set -eu

mkdir -p /etc/nlkfw /var/lib/nlkfw /var/log/nlkfw
chmod 0750 /etc/nlkfw /var/lib/nlkfw /var/log/nlkfw

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

echo "Open Server Firewall (OSFW) installed with dry_run=true by default."
echo "Next steps:"
echo "  1. osfw discover"
echo "  2. osfw audit check"
echo "  3. Review /etc/nlkfw/nlkfw.yaml (add admin IPs to whitelist.static_ips)"
echo "  4. osfw self-check --config /etc/nlkfw/nlkfw.yaml"
echo "  5. systemctl enable --now osfw.service"
