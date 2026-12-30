# nlkfw Threat Model

## Assets & Trust Boundaries
1. **Host Availability:** Misconfigured rules or bad feeds must never lock out SSH/RDP, loopback, DHCP/DHCPv6, Docker `DOCKER-USER`, or Kubernetes CNI/kube-proxy networks.
2. **Root / SYSTEM Execution Integrity:** The daemon runs privileged to manage kernel packet filters.
3. **Update Supply Chain:** Compromising a single maintainer account, GitHub repo, or CDN mirror must not push arbitrary executable code to production servers.

## Mitigations

| Threat | Mitigation in `nlkfw` |
|---|---|
| Single compromised GitHub/maintainer key | M-of-N Ed25519 quorum (`2-of-3` default) via `internal/updater/trust.go` & air-gapped `nlkfw-sign` |
| Duplicate `key_id` signature inflation | `VerifyThreshold` deduplicates `key_id` in both `allowed` list and incoming signatures |
| Rollback / freeze attack on binary or feed | Monotonic `seq`/`version` + mandatory `expires_at` + canonical JSON without HTML escaping |
| Backdated release defeating soak window | `soak_period` (72h) computed strictly from client-persisted `first_seen_at` in `internal/store` |
| Malicious feed injecting allowlist/exec | `FeedBundle` decoded with `DisallowUnknownFields()` + RE2 linear-time regex + `>50%` delta guard |
| Crash/hang on binary self-update | Detached `nlkfw-swap` streams SHA-256, preserves `.prev`, runs health probe, auto-rolls back |
| IPv4-mapped IPv6 bypass (`::ffff:127.0.0.1`) | `protocol.CanonicalPrefix` & `whitelist.Guard` unmap and check wide `::ffff:0:0/96` overlap |
| Spoofed `X-Forwarded-For` on Remote API/MCP | `internal/api` checks direct TCP socket peer IP only; `api.enabled: false` default; TLS 1.3+ & scoped Bearer tokens |
| Spoofed `X-Forwarded-For` in ingress/IIS logs | Proxy headers trusted only when direct peer matches configured `trusted_proxies` |
| Unprivileged web user hitting local IPC | Linux Unix socket `0660` + `SO_PEERCRED`; Windows Named Pipe SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` |
| Startup log replay ban storm | Live daemon uses `AttachSourcesAtEnd` (`SeekToEnd`) |
| Dead-man's switch bypassed on restart | Pending confirmation deadline persisted in `store.State.PendingConfirm` |

## Licensing Boundaries
- Clean-room Apache-2.0 implementation; zero GPLv3 code copied from CSF.
- Base **JA4** client TLS fingerprint parsing only (BSD-3-Clause); FoxIO License 1.1 variants (`JA4H`, `JA4T`, `JA4S`) are excluded.
