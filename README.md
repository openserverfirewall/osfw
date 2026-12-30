# TrustWall (`nlkfw`)

**Cross-platform (Linux & Windows Server), open-source (`Apache-2.0`), supply-chain-hardened stateful firewall & IPS inspired by ConfigServer Security & Firewall (CSF).**

Zero runtime dependencies (`CGO_ENABLED=0` static Go binaries, ~5–6 MB), clean layered YAML configuration, automatic OS & application discovery, CrowdSec-style leaky-bucket detection, base `JA4` (BSD-3-Clause) bot correlation hook, cross-layer scoring, and dual-channel M-of-N Ed25519 updates.

## Supported Operating Systems & Stacks

| Platform | Default Driver | Auto-Discovered Apps |
|---|---|---|
| **AlmaLinux / Rocky / CentOS Stream / CloudLinux / Oracle Linux** | `nftables` (`inet nlkfw`) | `sshd`, `httpd`, `nginx`, `litespeed`, `modsecurity`, `coraza`, `exim`, `dovecot`, `directadmin`, `cpanel`, `plesk`, `cyberpanel`, `docker`, `k8s` |
| **Ubuntu / Debian** | `nftables` (`block_only` warning if `ufw` active) | `auth.log`, `apache2`, `nginx`, `caddy`, `traefik`, `coraza`, `exim4`, `mail.log`, `hestiacp`, `docker`, `k8s` |
| **CentOS 7 / Legacy Kernel (`< 5.4`)** | `iptables_legacy` (`NLKFW_BAN_IN`/`OUT` + `ipset`) | Same RHEL paths (never runs `iptables -F`) |
| **Alpine Linux (`OpenRC`)** | `nftables` | Standard OpenRC paths |
| **Windows Server 2019 / 2022 / 2025** | `windows_netfw` (`nlkfw-block-*`, userspace TTL) | Security `4625`/`4740`/`4771`, RDP `1149`, IIS `W3SVC` |

## Quickstart

```bash
# Discover OS, active firewalls, container stacks, and log paths
nlkfw discover

# Import an existing CSF configuration safely (always defaults to dry_run: true)
nlkfw import csf --dir /etc/csf --out nlkfw.yaml

# Validate, inspect provenance, and preview changes
nlkfw config validate --config nlkfw.yaml
nlkfw config explain --config nlkfw.yaml
nlkfw config diff --config old.yaml --other new.yaml

# Run in observe mode first, then switch dry_run: false
nlkfw daemon --config /etc/nlkfw/nlkfw.yaml
```

## Security Model

- **Zero-tolerance `WhitelistGuard`:** Protects loopback, admin IPs, K8s Pod/Service/Node CIDRs, and canonicalizes IPv4-mapped IPv6 (`::ffff:...`).
- **Dual-channel updates:** Channel 1 (data-only deny-CIDR/RE2 feeds; `DisallowUnknownFields()` rejects allowlists/profiles/code). Channel 2 (binary updates: **M-of-N Ed25519**, monotonic `seq`, `expires_at`, client-persisted `first_seen_at` 72h soak period, crash-safe `nlkfw-swap`).
- **Safe defaults:** `dry_run: true`, `bans.direction: both`, `bans.subnet_auto_ban: false`, `updates.binary.mode: notify_and_stage`, `api.enabled: false`.
- **Docs:** [Threat Model](docs/threat-model.md) · [Migration from CSF](docs/migration-from-csf.md) · [Design Spec](docs/superpowers/specs/2026-12-30-nlkfw-cross-platform-firewall-design.md)

## Build & Test

```bash
go vet ./...
go test ./... -count=1
make build-all
```

Licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).
