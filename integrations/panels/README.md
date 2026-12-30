# Hosting Panel Integration Templates

TrustWall exposes a single local Unix IPC socket (`/var/run/nlkfw/admin.sock`, `SO_PEERCRED`-verified) and an optional TLS 1.3+ IP-locked REST/MCP API (`/v1/status`, `/v1/bans`, `/v1/events`, `/v1/confirm`, `/metrics`, `/mcp`).

All hosting panel plugins reuse the exact same API contract — never invoking shell firewall commands directly from PHP/Python web scripts.

## Supported Panel Blueprints

| Panel | Directory | Transport |
|---|---|---|
| **DirectAdmin** | `directadmin/` | Local root-helper via `integrations/python/nlkfw_client.py` or TLS 1.3 API token |
| **cPanel / WHM** | `cpanel/` | WHM AppConfig root helper -> Unix IPC socket |
| **Plesk** | `plesk/` | Plesk extension calling TLS 1.3 API (`allowed_ips: ["127.0.0.1/32"]`) |
| **CyberPanel** | `cyberpanel/` | Django view using `nlkfw_client.py` |
| **nlkAi Security Auditor** | `../python/nlkfw_client.py` | Drop-in Unix socket client |

## Design Tokens (Matching Built-In Web Panel)
- Dark background: `#0b1017`, Card: `#131a24`, Border: `#243041`
- Status colors: Emerald `#10b981` (OK / Enforcing), Amber `#f59e0b` (Dry-Run / Verify Backport), Red `#ef4444` (Critical CVE / Perm Ban)
- Monospace font for IP addresses, scores, and upgrade commands.

## Security Rules for Panel Integrators
1. Never run `nft`, `iptables`, or `netsh` from panel web workers.
2. Always route bans through TrustWall (`WhitelistGuard` protects loopback, Docker, K8s, and active admin sessions).
3. Use `read`-scoped tokens for dashboards; never expose `admin` tokens to browser JavaScript.
