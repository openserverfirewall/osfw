<p align="left">
  <img src="docs/assets/osfw-logo.svg" alt="Open Server Firewall (OSFW)" width="260">
</p>

# Open Server Firewall (`OSFW`)

**Cross-platform (Linux & Windows Server), open-source (`Apache-2.0`), supply-chain-hardened stateful firewall, IPS, self-hosted WAAP, CVE advisory tracker, and hosting security suite.**

Inspired by **ConfigServer Security & Firewall (`CSF`)**, **CrowdSec**, **Fail2Ban**, and modern edge WAAP platforms — built cleanly from scratch in Go (`CGO_ENABLED=0`, zero mandatory runtime dependencies, single static binary).

> **Note:** CLI binary is transitioning from `nlkfw` to `osfw`. Internal schema/table identifiers (`nlkfw.config.v1`, `table inet nlkfw`, `/var/run/nlkfw/admin.sock`) remain unchanged for backwards compatibility during the `v1.0` transition.

## Core Capabilities

- **Multi-OS Stateful Firewall Drivers:**
  - **Linux `nftables`** (`inet nlkfw`, atomic transactions, never `flush ruleset`): `native`, `block_only`, `k8s_safe`, pure-SYN `synflood`, dynamic IPv4/IPv6 `portflood` & `connlimit`, DHCP/DHCPv6 & ICMPv6, **validated in CI with live `sudo nft -c -f -`**.
  - **Linux `iptables` legacy + `ipset`** (CentOS 7 / kernel `< 5.4`, never runs `iptables -F`).
  - **CSF Coexistence** (`csf_coexist` + `csget` auto-updater risk detector).
  - **Windows Server** (`netsh` scoped `nlkfw-block-*` + userspace TTL reconciler, native `wevtapi.dll` Event Log reader, `AdminPipeSDDL`-locked Named Pipe IPC).
- **Zero-Config Docker & Kubernetes Protection:** Automatically discovers `docker0`, `docker_gwbridge`, `br-<12hex>`, and `/etc/docker/daemon.json` subnets (refreshed every 30s). Bridge-scoped `@docker_subnets` prevent external spoofing; `chain forward` drops banned/feed IPs hitting published ports without `oifname` bypass and without touching `DOCKER-USER`.
- **Detection, Correlation & Fail2Ban-Style Jails:**
  - CrowdSec-style **discrete-leak buckets** (`ip`, `ip+ja4`), base 36-char **`JA4`** (BSD-3-Clause only).
  - Cross-layer exponential escalation $M(L) = 1.0 + 0.6 (L-1)^{1.25}$, 30-min half-life decay, recidivism, `/24`/`/64` *score-only* default.
  - Declarative **Fail2Ban-style `jails`** (`sshd`, `nginx-http-auth`, `wp-login`, `dovecot`, `postfix-sasl`, `modsec-crs`) with `bantime.increment` exponential backoff and safe **`import fail2ban`** importer.
  - **Full ModSecurity / OWASP CRS** support (Apache 2.4 error logs + ModSecurity v3 JSON audit logs, CRS attack categories, noisy-rule `SecRuleRemoveById` tuner).
- **Self-Hosted WAAP & Hosting Shield:**
  - **API Discovery & BOLA / ID Enumeration** detector (`/api/*`, `/v1/*`, `/graphql`, `/wp-json/*`) + **FCrDNS verified good-bot vs spoofed-bot** classifier + strict YAML **Custom WAAP Rules**.
  - **Read-only PHP/Webshell scanner** with SHA-256 and hosting `tenant` extraction (never follows symlinks or deletes files).
  - **RBL IP Reputation checker** (Spamhaus `127.255.255.x` error-code guard).
- **Runtime Inventory, CVE Tracking & Supply-Chain Hardening:**
  - Multi-PHP (DirectAdmin, cPanel, Plesk, LiteSpeed, Alt-PHP, Remi, XAMPP/WAMP) & Nginx/Apache/Caddy/OpenSSH/OpenSSL/Exim/Postfix/Dovecot/MariaDB/PostgreSQL/Redis/Docker inventory.
  - Curated + **signed HTTPS / OSV.dev CVE matching** with distro-backport confidence (`affected` vs `verify_backport`), OS-specific upgrade hints, and **virtual-patch tightening** for EoL/vulnerable hosts.
  - **Dual-channel updates:** Channel 1 (data-only RE2/CIDR/CVE feeds, `DisallowUnknownFields()`). Channel 2 (**M-of-N Ed25519**, monotonic `seq`, `expires_at`, client-persisted `first_seen_at` 72h soak, crash-safe `nlkfw-swap`).
- **Observability, Visuals & SaaS API:**
  - **Security Posture Score (`0–100`, `A+..F`) & Recommendations** (`osfw audit check`).
  - **Shadow Mode Log Replay** (`osfw replay`), **`osfw top` (ANSI TUI)**, **embedded dark/light mobile Web Panel** (`osfw ui`, zero-CDN, loopback-locked, CSP/XFO), **dead-man's switch**, and SHA-256 hash-chained audit logs.
  - **TLS 1.3+ REST + Streamable HTTP MCP API** ([docs/openapi.yaml](docs/openapi.yaml)), Prometheus **`/metrics`**, rate-limited **JSON webhooks**, and zero-dependency **Node.js / PHP / Python** SaaS SDKs (`integrations/sdks/`).

## Quickstart

```bash
# Discover OS, firewalls, Docker bridges/subnets, and log sources
osfw discover

# Security posture score (0-100) with actionable recommendations
osfw audit check

# Runtime inventory & CVE update advisories
osfw advisory check

# Migrate from CSF or Fail2Ban safely
osfw import csf --dir /etc/csf --out /etc/nlkfw/nlkfw.yaml
osfw import fail2ban --dir /etc/fail2ban --out /etc/nlkfw/jails.yaml

# Shadow-test a policy against real logs (zero firewall side effects)
osfw replay --log /var/log/nginx/access.log --service httpd

# WAAP API discovery / BOLA, read-only webshell scan, and RBL check
osfw waap analyze --log /var/log/nginx/access.log
osfw malware scan --dir /var/www
osfw rbl check --ip 203.0.113.5

# ModSecurity status & CRS tuning suggestions
osfw modsec status
osfw modsec tune --log /var/log/modsec_audit.log

# Terminal dashboard & embedded loopback-locked Web Panel
osfw top
osfw ui --listen 127.0.0.1:9444
```

## Build & Test

```bash
go vet ./...
go test -race -count=1 ./...
python3 -m unittest discover -s integrations/python
python3 -B -m unittest discover -s integrations/sdks/python_http
make build-all
```

## Documentation
- [OpenAPI 3.1 Spec](docs/openapi.yaml)
- [Threat Model](docs/threat-model.md)
- [Migration from CSF](docs/migration-from-csf.md)
- [Hosting Panel Templates](integrations/panels/README.md)

Licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).
