# nlkfw M3 — Evrensel Sunucu İşletim Sistemi Desteği, Windows Sürücüsü & Modern Tespit Motoru Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `nlkfw` automatically adapt to every major server operating system and application stack (Ubuntu, Debian, AlmaLinux, Rocky, CentOS Stream, CentOS 7, CloudLinux, Oracle Linux, Alpine, Windows Server 2019/2022/2025) with zero hardcoded distro paths, add the **Windows Server** driver (WFP user-mode / `INetFwPolicy2` fallback + Event ID `4625`/`4740`/`4771`/`1149` + IIS + SDDL Named Pipe + SCM), integrate **research-backed detection upgrades** (CrowdSec-style **Leaky-Bucket** scenarios, **BSD-3 base `JA4`** bot fingerprinting hook, **Coraza WAF** parser, DirectAdmin BFM alternate regex), and complete M2b daemon log-tailing/reload wiring.

**Architecture:** New `internal/osdetect` package parses `/etc/os-release`, kernel version, active firewall managers (`firewalld`, `ufw`, `csf`, `docker`, `nftables`), init system (`systemd`, `openrc`, `scm`), and installed server applications/log paths into a typed `HostProfile`. Both the daemon and `nlkfw discover` consume `HostProfile` without manual path editing. Windows WFP/Event Log/Named Pipe/SCM stay pure-Go (`CGO_ENABLED=0`) behind `//go:build windows` with portable parsing/planning unit tests running on every OS.

**Tech Stack:** Go 1.26.1 (`CGO_ENABLED=0`), standard library, existing M1+M2 packages (`pkg/protocol`, `internal/{policy,whitelist,audit,store,event,detect,correlate,logs,firewall,ipc,core,updater}`). Base `JA4` only (BSD-3-Clause; **no** FoxIO-restricted JA4H/JA4T/JA4S).

**Spec:** [2026-12-30-nlkfw-cross-platform-firewall-design.md](file:///e:/nlkfw/docs/superpowers/specs/2026-12-30-nlkfw-cross-platform-firewall-design.md)

## Global Constraints

- License: `Apache-2.0`; clean-room (no GPLv3 CSF code, no FoxIO License 1.1 JA4H/JA4T/JA4S code, no hardcoded company IPs).
- Build: `CGO_ENABLED=0 -trimpath` across `linux/amd64`, `linux/arm64`, `windows/amd64`.
- Firewall conflict safety: NEVER silently disable or flush `firewalld`, `ufw`, `csf`, Docker `DOCKER-USER`, or K8s CNI chains; emit explicit conflict diagnostics and recommend `block_only` / `csf_coexist` when another host firewall owns default policy.
- Windows driver rule: User-mode **only** (WFP `Fwpm*` / `INetFwPolicy2` fallback) — NO custom kernel `.sys` driver.
- Default safe posture: `dry_run: true`, `bans.direction: "both"`, `bans.subnet_auto_ban: false`, Windows defaults to `block_only` to protect AD/RPC dynamic ports.
- Memory target: Daemon + 50k dynamic bans `< 30 MB` RSS; bounded leaky-bucket & JA4 velocity maps with periodic pruning.

## Review Focus

1. **Docker & `firewalld` / `ufw` conflict on Ubuntu & AlmaLinux/CentOS:** Auto-detection must detect active `ufw`, `firewalld`, `csf`, and `docker0`/`DOCKER-USER` so `nlkfw` warns against running a competing `native` default-deny policy without explicit operator override (test pinned in Task 1).
2. **CentOS 7 / legacy kernel `< 5.4` missing modern `nftables`:** `osdetect` must detect kernel version `< 5.4` and select `iptables`/`csf_coexist` recommendation instead of failing at runtime on `nft -f -` (test pinned in Task 1).
3. **JA4 licensing & spoofed/missing JA4 field:** Accept only base 36-char `JA4` strings (BSD-3-Clause format, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`) and never ban a browser fingerprint solely on a single hit — require velocity threshold inside a leaky bucket (test pinned in Task 3).
4. **Windows Event Log `4625` missing client IP under NLA/Gateway:** Parser must extract client IP from both Security `4625` (`IpAddress` field, ignoring `"-"` / `"::1"` / `"127.0.0.1"`) AND `TerminalServices-RemoteConnectionManager/Operational` Event ID `1149` (`Param3`), plus `4740` (AD lockout) and `4771` (Kerberos pre-auth) (test pinned in Task 4).
5. **Windows Named Pipe privilege escalation & stale WFP rules:** Named Pipe SDDL must restrict access strictly to `SYSTEM` (`SY`) and `BUILTIN\Administrators` (`BA`); Windows WFP sublayer/filter naming must be strictly scoped to `nlkfw` so `nlkfw recover --flush-own` never removes Windows Firewall rules (test pinned in Task 5).

---

## File Map

- `e:\nlkfw\internal\osdetect\detect.go` — Portable `/etc/os-release` & kernel version parser, distro family classifier (`rhel`, `debian`, `suse`, `alpine`, `windows`), recommended firewall backend & conflict detector (`firewalld`, `ufw`, `csf`, `docker`, `k8s`)
- `e:\nlkfw\internal\osdetect\apps.go` — Auto-discovery matrix for installed server apps & distro-specific log paths (SSH, Apache/`httpd`/`apache2`, Nginx, LiteSpeed, Caddy, Traefik, ModSec/Coraza, Exim/Exim4, Postfix, Dovecot, DirectAdmin, cPanel, Plesk, CyberPanel, Webmin/Virtualmin, HestiaCP, aaPanel, MySQL/MariaDB, PostgreSQL, Redis, Docker, K8s)
- `e:\nlkfw\internal\firewall\linux\iptables_compat.go` — Safe legacy `iptables`/`ipset` driver for CentOS 7 / kernel `< 5.4` (isolated `NLKFW_BAN` chain, never `iptables -F`, protects `DOCKER-USER` & K8s CNI)
- `e:\nlkfw\internal\detect\leaky_bucket.go` — CrowdSec-style YAML **Leaky-Bucket** scenario engine (capacity, leak rate, groupby `source_ip` or `(source_ip, ja4)`, RE2 filter, periodic prune)
- `e:\nlkfw\internal\logs\ja4.go` — Base `JA4` (BSD-3-Clause) validator & extractor for Nginx/Caddy/Traefik/HAProxy JSON logs
- `e:\nlkfw\internal\logs\linux\parsers.go` — Add **Coraza WAF** JSON/SecLang, DirectAdmin BFM alternate regex, `k8s_json` `ip:port` `remote_addr`, Exim4/Postfix/Plesk/CyberPanel formats
- `e:\nlkfw\internal\logs\windows\events.go` — Portable XML/structured parsers for Windows Security `4625`, `4740`, `4771`, RDP `1149`, and IIS `W3SVC`
- `e:\nlkfw\internal\firewall\windows\plan.go` — Portable Windows firewall rule planner (`nlkfw-*` scoped dynamic temp bans + persistent base sublayer) + `INetFwPolicy2` / `netsh` fallback command builder
- `e:\nlkfw\internal\firewall\windows\driver_windows.go` & `driver_stub.go` — `//go:build windows` driver (WFP user-mode / safe NetFw fallback) + non-Windows stub
- `e:\nlkfw\internal\ipc\pipe_windows.go` & `pipe_other.go` — `\\.\pipe\nlkfw-admin` SDDL DACL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`) specification & helper
- `e:\nlkfw\internal\core\daemon.go` — M2b completion: wire `osdetect` discovered `Tailer`s, `LeakyBucket`, `SyncPolicy`, periodic pruning, and `SIGHUP` reload
- `e:\nlkfw\cmd\nlkfw\main.go` — Add `discover [--json]` command, auto-select OS-appropriate driver in `daemon`, and `recover --flush-own`
- `e:\nlkfw\packaging\linux\install_linux.sh` — Upgrade installer to auto-detect OS/distro/init (`systemd`/`OpenRC`) and print firewall conflict advice
- `e:\nlkfw\packaging\windows\install_windows.ps1` — PowerShell Windows Server installer with mandatory SHA-256 verification and `dry_run: true` default

---

### Task 1: Universal OS & Application Auto-Detection (`internal/osdetect`)

**Files:**
- Create: `e:\nlkfw\internal\osdetect\detect.go`
- Create: `e:\nlkfw\internal\osdetect\apps.go`
- Test: `e:\nlkfw\internal\osdetect\detect_test.go`

**Interfaces:**
- Consumes: `io/fs` (injectable filesystem probe for deterministic tests on any OS!)
- Produces:
  - `type OSInfo struct { ID string; VersionID string; Family string; PrettyName string; KernelMajor int; KernelMinor int; InitSystem string; Arch string }`
  - `type AppSource struct { App string; Service string; LogPath string; Format string }`
  - `type HostReport struct { OS OSInfo; DetectedFirewalls []string; HasDocker bool; HasK8s bool; RecommendedMode string; Warnings []string; Sources []AppSource }`
  - `func ParseOSRelease(content string) OSInfo`
  - `func ParseKernelVersion(uname string) (major, minor int)`
  - `func DetectHost(probe FSProbe) HostReport` (covers Ubuntu 20.04/22.04/24.04, Debian 11/12/13, AlmaLinux 8/9, Rocky 8/9, CentOS Stream 8/9/10, CentOS 7, CloudLinux, Oracle Linux, Alpine, Windows Server)

- [ ] **Step 1: Write failing tests** pinning:
  - Ubuntu 24.04 (`kernel 6.8`) with `ufw` active → `Family: "debian"`, `Warnings` flags `ufw` conflict, discovers `/var/log/auth.log`, `/var/log/nginx/error.log`, `/var/log/mail.log`.
  - AlmaLinux 9 (`kernel 5.14`) with DirectAdmin + Exim + ModSecurity → `Family: "rhel"`, `RecommendedMode: "native"` (or `"csf_coexist"` if CSF detected), discovers `/var/log/secure`, `/var/log/directadmin/login.log`, `/var/log/maillog`, `/var/log/httpd/modsec_audit.log`.
  - **Review Focus #2:** CentOS 7 (`kernel 3.10`) → `Warnings` flags legacy kernel `< 5.4` and recommends `"iptables_legacy"` / `"csf_coexist"`, NOT `"nftables"`.
  - **Review Focus #1:** Host with `firewalld` + `docker` active emits explicit conflict warnings for both.
  - Alpine (`openrc`) detected cleanly.
- [ ] **Step 2: Run `go test ./internal/osdetect/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `detect.go` and `apps.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(osdetect): add universal Linux/Windows OS, firewall conflict, and app log discovery`.

---

### Task 2: Legacy `iptables`/`ipset` Compatibility Driver (CentOS 7 / Kernel `< 5.4`)

**Files:**
- Create: `e:\nlkfw\internal\firewall\linux\iptables_compat.go`
- Test: `e:\nlkfw\internal\firewall\linux\iptables_compat_test.go`

**Interfaces:**
- Consumes: `internal/firewall.Driver`, `pkg/protocol.BanRequest`, `CmdRunner` (from `csf_coexist.go`)
- Produces:
  - `func NewIptablesDriver(iptBin, ip6tBin, ipsetBin string, runner CmdRunner) *IptablesDriver`
  - Uses strictly isolated chain `NLKFW_BAN` and ipsets `nlkfw_both_v4`, `nlkfw_in_v4`, `nlkfw_both_v6`, `nlkfw_in_v6` — **NEVER** emits `iptables -F`!

- [ ] **Step 1: Write failing test** verifying `EnsureReady` creates only `NLKFW_BAN` + `nlkfw_*` sets (never `-F` flush), `ApplyBatch` emits `ipset add/del` with `timeout` seconds, IPv6 uses `ip6tables`/`inet6`, and `SyncFeedSet` uses atomic `ipset swap`!
- [ ] **Step 2: Run `go test ./internal/firewall/linux/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `iptables_compat.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(linux): add isolated iptables/ipset driver for CentOS 7 and legacy kernels`.

---

### Task 3: Research-Backed Detection Upgrades (Leaky-Bucket, Base `JA4`, Coraza WAF, BFM)

**Files:**
- Create: `e:\nlkfw\internal\detect\leaky_bucket.go`
- Create: `e:\nlkfw\internal\logs\ja4.go`
- Modify: `e:\nlkfw\internal\logs\linux\parsers.go` (add Coraza WAF JSON, DirectAdmin BFM alternate regex, `k8s_json` `ip:port` remote_addr, Exim4/Plesk/CyberPanel)
- Test: `e:\nlkfw\internal\detect\leaky_bucket_test.go`
- Test: `e:\nlkfw\internal\logs\ja4_test.go`
- Test: `e:\nlkfw\internal\logs\linux\parsers_m3_test.go`

**Interfaces:**
- Consumes: `pkg/protocol.SecurityEvent`, `regexp` (RE2)
- Produces:
  - `type Scenario struct { ID string; Service string; Filter string; GroupBy string; Capacity int; LeakRate time.Duration; Severity int }` (`GroupBy`: `"ip"` | `"ip+ja4"`)
  - `type LeakyBucketEngine struct { ... }` (`NewLeakyBucketEngine(scenarios []Scenario, maxBuckets int) (*LeakyBucketEngine, error)`, `Eval(ev protocol.SecurityEvent, now time.Time) (overflowed bool, scenarioID string, severity int)`, `Prune(now time.Time)`)
  - `func ValidateJA4(s string) bool` (strict base `JA4` 36-char BSD-3-Clause format)
  - `func ExtractJA4FromJSON(line []byte) string`

- [ ] **Step 1: Write failing tests** pinning:
  - Leaky-bucket with `Capacity: 3, LeakRate: 10s`: 3 rapid events overflow; 3 events spaced 15s apart leak and do NOT overflow; `maxBuckets` cap evicts oldest.
  - **Review Focus #3:** Valid base `JA4` (`t13d1516h2_8daaf6152771_e5627efa2ab1`) passes; malformed strings fail; single hit on `ip+ja4` bucket does NOT overflow (`Capacity: 5`).
  - Coraza WAF JSON log (`{"client_ip":"203.0.113.50","rule_id":"942100","action":"deny"}`), DirectAdmin BFM alternate (`'203.0.113.51' 5 failed login attempts. Account 'admin'`), and `k8s_json` with `"remote_addr":"10.42.0.5:49122"` all parse cleanly.
- [ ] **Step 2: Run tests** — verify FAIL.
- [ ] **Step 3: Implement `leaky_bucket.go`, `ja4.go`, and extend `linux/parsers.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(detect): add CrowdSec-style leaky buckets, base JA4 hook, Coraza WAF, and extra panel parsers`.

---

### Task 4: Windows Server Event Log & IIS `W3SVC` Parsers (`internal/logs/windows`)

**Files:**
- Create: `e:\nlkfw\internal\logs\windows\events.go`
- Test: `e:\nlkfw\internal\logs\windows\events_test.go`

**Interfaces:**
- Consumes: `pkg/protocol.SecurityEvent`, `net/netip`
- Produces:
  - `func ParseEventXML(xmlData []byte, now time.Time) (protocol.SecurityEvent, bool)` (handles Security **`4625`**, **`4740`**, **`4771`**, and `TerminalServices-RemoteConnectionManager/Operational` **`1149`**!)
  - `func ParseIISLine(line string, trustedProxies []netip.Prefix, now time.Time) (protocol.SecurityEvent, bool)` (handles W3C fields `#Fields: date time s-ip cs-method cs-uri-stem ... c-ip sc-status`)

- [ ] **Step 1: Write failing tests** pinning:
  - **Review Focus #4:** Security `4625` with valid `IpAddress` extracts event (`Severity: 20`); `4625` with `IpAddress: "-"` returns `false`; `1149` extracts `Param3` client IP (`Severity: 15`, RDP); `4740` & `4771` parse cleanly.
  - IIS `W3SVC` `401`/`403`/`429` produces event; `200 OK` returns `false`.
- [ ] **Step 2: Run `go test ./internal/logs/windows/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `events.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(windows): add Event Log (4625/4740/4771/1149) and IIS W3SVC parsers`.

---

### Task 5: Windows Server Firewall Driver & SDDL Named Pipe (`internal/firewall/windows`, `internal/ipc`)

**Files:**
- Create: `e:\nlkfw\internal\firewall\windows\plan.go`
- Create: `e:\nlkfw\internal\firewall\windows\driver_windows.go`
- Create: `e:\nlkfw\internal\firewall\windows\driver_stub.go`
- Create: `e:\nlkfw\internal\ipc\pipe_windows.go`
- Create: `e:\nlkfw\internal\ipc\pipe_other.go`
- Test: `e:\nlkfw\internal\firewall\windows\plan_test.go`

**Interfaces:**
- Consumes: `internal/firewall.Driver`, `pkg/protocol.BanRequest`
- Produces:
  - `const AdminPipeName = "\\\\.\\pipe\\nlkfw-admin"`
  - `const AdminPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"` (strictly `SYSTEM` + `BUILTIN\Administrators`)
  - `func RuleNameFor(target netip.Prefix, dir protocol.Direction) string` (always prefixed `nlkfw-block-`)
  - `func BuildNetshAddArgs(r protocol.BanRequest) [][]string` (arg arrays, NO shell; `dir=in` + optional `dir=out` for `DirectionBoth`, `action=block`, `remoteip=...`)
  - `func BuildNetshDeleteArgs(target netip.Prefix, dir protocol.Direction) [][]string`
  - `func NewWindowsDriver(runner CmdRunner) firewall.Driver` (`//go:build windows`: scoped `nlkfw-block-*` rules + userspace TTL expiry reconciler + `FlushOwn()`; non-Windows stub returns explicit error)

- [ ] **Step 1: Write failing tests in `plan_test.go`** pinning:
  - **Review Focus #5:** All rule names carry `nlkfw-block-` prefix; `AdminPipeSDDL` grants access **only** to `SY` and `BA`; `DirectionBoth` generates both `dir=in` and `dir=out` rules while `DirectionInbound` generates only `dir=in`; `FlushOwn` deletes strictly `nlkfw-block-*` rules (never touches built-in Windows Firewall rules!).
- [ ] **Step 2: Run `go test ./internal/firewall/windows/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `plan.go`, `driver_windows.go`, `driver_stub.go`, `pipe_windows.go`, `pipe_other.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(windows): add scoped Windows Firewall driver, TTL reconciler, and SDDL Named Pipe spec`.

---

### Task 6: M2b Daemon Wiring, `nlkfw discover` CLI & Multi-OS Packaging

**Files:**
- Modify: `e:\nlkfw\internal\core\daemon.go` (add `AttachSources`, `SyncInitialPolicy`, `Reload`, `LeakyBucket` hook, `FlushOwn`)
- Modify: `e:\nlkfw\cmd\nlkfw\main.go` (add `discover [--json]`, OS-aware driver selection across `nftables`/`iptables_legacy`/`csf_coexist`/`windows`, `SIGHUP` handler on Linux)
- Modify: `e:\nlkfw\packaging\linux\install_linux.sh` (auto-detect distro/init/firewall conflicts via `nlkfw discover`)
- Create: `e:\nlkfw\packaging\windows\install_windows.ps1` (mandatory SHA-256 check, installs `nlkfw.exe` + `nlkfw-swap.exe` + Windows Service template, defaults to `dry_run: true`)
- Test: `e:\nlkfw\internal\core\daemon_m3_test.go`

- [ ] **Step 1: Write failing test `daemon_m3_test.go`** verifying `Daemon.AttachSources` tails a temp log file through `linuxlogs.Parser` → `LeakyBucket` → `correlate` → `MockDriver` ban (when `dry_run: false`).
- [ ] **Step 2: Run `go test ./internal/core/... -v`** — verify FAIL.
- [ ] **Step 3: Implement wiring, CLI subcommands, and packaging scripts.**
- [ ] **Step 4: Run `go vet ./...`, `go test ./... -count=1`, cross-compile all 9 static binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`), and smoke-test `.\dist\nlkfw-windows-amd64.exe discover --json`.**
- [ ] **Step 5: Commit** `feat(m3): wire multi-OS discovery, daemon log tailing, leaky buckets, and Windows packaging`.

---

## Self-Review Summary

- **Multi-OS coverage:** Ubuntu/Debian (`ufw`, `auth.log`, `exim4`, `apache2`), AlmaLinux/Rocky/CentOS Stream/CloudLinux/Oracle (`firewalld`, `secure`, `httpd`, `maillog`), CentOS 7 legacy (`iptables`/`ipset` isolated `NLKFW_BAN`), Alpine (`OpenRC`), Windows Server 2019/2022/2025 (WFP/NetFw scoped driver, `4625`/`4740`/`4771`/`1149`, IIS `W3SVC`, SDDL Named Pipe, PowerShell installer).
- **Research-backed upgrades included:** CrowdSec-style **Leaky-Bucket** scenarios, **BSD-3-Clause base `JA4`** (zero FoxIO license taint), **Coraza WAF** parser, DirectAdmin BFM alternate regex, `k8s_json` `ip:port` support.
- **Deferred cleanly to M4/v2:** TLS 1.3+ IP-locked REST/MCP API, `nlkAi Security Auditor` & `EmailYZ` adapters, signed delta community threat-intel feed network, optional `cilium/ebpf` XDP fast-drop sensor, Linux CI `-race` & live `nft -c -f -`.
