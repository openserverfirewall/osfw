# nlkfw M2 — Tespit, Korelasyon & Linux Sürücüleri Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the OS-agnostic detection & cross-layer correlation engine (`internal/event`, `internal/detect`, `internal/correlate`), Linux firewall drivers (`native` `nftables` stateful default-deny, `block_only`, `csf_coexist`, `k8s_safe`), Linux rotation-resilient log ingestion (`sshd`, DirectAdmin/cPanel, Exim/Dovecot/Postfix, Apache/Nginx, ModSecurity, K8s JSON with `trusted_proxies`), `SO_PEERCRED` Unix domain socket IPC, persistent dead-man's switch daemon loop, and `systemd` packaging — all cross-compiling cleanly with `CGO_ENABLED=0`.

**Architecture:** All ruleset compilation, parsing, correlation math, and IPC framing live in portable pure-Go packages so every logic path and security invariant is deterministically unit-tested on both Windows and Linux. Thin `//go:build linux` adapters bind those cores to `nftables` (`inet nlkfw` atomic transactions via `nft -f -` or netlink), `/usr/sbin/csf` coexistence, `iptables`/`ipset` K8s chain, `SO_PEERCRED` Unix socket credentials, and `systemd` signals.

**Tech Stack:** Go 1.26.1 (`CGO_ENABLED=0`), standard library (`net/netip`, `regexp` RE2, `encoding/json`, `os/exec`, `syscall`, `sync`), existing M1 packages (`pkg/protocol`, `internal/{whitelist,audit,store,policy,firewall,updater}`). Zero new mandatory third-party deps needed (optional `github.com/google/nftables` can be added in M2b if direct netlink beats `nft -f -` atomically).

**Spec:** [2026-12-30-nlkfw-cross-platform-firewall-design.md](file:///e:/nlkfw/docs/superpowers/specs/2026-12-30-nlkfw-cross-platform-firewall-design.md)

## Global Constraints

- License: `Apache-2.0`; clean-room (no GPLv3 CSF code, no hardcoded company IPs).
- Build: `CGO_ENABLED=0 -trimpath` across `linux/amd64`, `linux/arm64`, `windows/amd64`.
- Linux kernel minimum: `>= 5.4` (`nftables` native); legacy hosts use `csf_coexist`.
- **Forbidden operations:** `iptables -F`, `nft flush ruleset`, or modifying/deleting K8s CNI (`cni0`, `flannel.*`, `cali*`, `cilium_*`, `kube-ipvs0`) or `kube-proxy` chains.
- Default safe posture: `bans.direction: "both"`, `dry_run: true`, `bans.subnet_auto_ban: false`, `k8s` hooks `input` by default (`prerouting` strictly opt-in).
- IPC security: Unix domain socket `0660`, group configurable (`root` / `diradmin`), verified via kernel `SO_PEERCRED` — never accessible to customer web/PHP-FPM UIDs.
- Memory target: Daemon + 50k dynamic bans `< 30 MB` RSS; bounded circular ring buffer for ingested events; feed CIDRs stored metadata-free in kernel sets (`SyncFeedSet`).
- Dead-man's switch: Deadline persisted in `internal/store.State.PendingConfirm` so rollback triggers even after a daemon crash/restart.

## Review Focus

1. **Spoofed `X-Forwarded-For` / `CF-Connecting-IP` in HTTP/Nginx/ModSecurity/K8s JSON logs:** Client IP extraction must **only** trust proxy headers when the direct TCP remote peer is inside configured `trusted_proxies` CIDRs; otherwise attackers can frame `127.0.0.1` or innocent customers (test pinned in Task 3).
2. **Copytruncate & rotated log files with shrinking size or reused inode:** Tailer must detect `(dev, inode)` change and `size < offset` truncation without skipping the first lines of the new file or busy-looping on missing files (test pinned in Task 3).
3. **Unintended `csf.conf` or `nftables` lockout during `native` default-deny policy compile:** Compiled `inet nlkfw` ruleset must **always** emit `lo` accept, `ct state established,related accept`, ICMP/ICMPv6 ND/PMTUD, DHCP, and configured `whitelist` **before** any `drop` or `policy drop` statement — and never emit `flush ruleset` (test pinned in Task 4).
4. **Subnet `/24`/`/64` false-positive blast radius on CGNAT/shared hosting:** With `subnet_auto_ban: false` (default), distributed spray across a `/24` must only raise individual attacker scores — never emit a `/24` `BanRequest` (test pinned in Task 2).
5. **Dead-man's switch lost across daemon crash/restart:** If `nlkfw` restarts while `PendingConfirm.Deadline` is in the past, startup recovery must immediately execute `Rollback()` from `SnapshotPath`, clear `PendingConfirm`, and record an audit entry (test pinned in Task 7).

---

## File Map

- `e:\nlkfw\internal\event\ring.go` — Bounded thread-safe circular ring buffer for `protocol.SecurityEvent` with drop counters
- `e:\nlkfw\internal\detect\engine.go` — Rate-window / brute-force / RE2 feed-rule detection engine (`CompiledRule` ingestion from M1 `internal/updater`)
- `e:\nlkfw\internal\correlate\engine.go` — Cross-layer threat accumulator (exponential half-life decay, cross-layer multiplier `M(L) = 1.0 + 0.6*(L-1)^1.25`, recidivism escalation) + `/24` & `/64` `SubnetTracker`
- `e:\nlkfw\internal\logs\tailer.go` — Portable rotation/copytruncate-resilient log tailer (`offset` + fingerprint/inode tracking via build-tagged helper)
- `e:\nlkfw\internal\logs\linux\parsers.go` — Parsers for `sshd`, DirectAdmin BFM, cPanel, Exim/Dovecot/Postfix, Apache/Nginx, ModSecurity single-line/serial, and K8s container JSON (with strict `trusted_proxies` XFF handling)
- `e:\nlkfw\internal\firewall\linux\nft_render.go` — Portable atomic `nftables` `inet nlkfw` ruleset/batch renderer (native default-deny + `block_only` + `k8s_safe` + `portflood`/`connlimit`/`synflood` + metadata-free `feed_*` interval sets + inbound/outbound `block_v4`/`block_v6`)
- `e:\nlkfw\internal\firewall\linux\nft_driver_linux.go` & `nft_driver_stub.go` — Linux `nft -f -` atomic transaction driver (`//go:build linux`) + non-Linux stub
- `e:\nlkfw\internal\firewall\linux\csf_coexist.go` — Safe `/usr/sbin/csf` coexistence driver (arg-array execution, no shell, `/var/lib/csf/lock` exponential backoff, `csget` status check warning)
- `e:\nlkfw\internal\firewall\linux\k8s_safe.go` — Isolated `SECURITY_NLKFW_BAN` chain/ipset guard (`input` default, opt-in `prerouting`, auto-protected CNI/Pod/Service CIDRs)
- `e:\nlkfw\internal\ipc\protocol.go` & `unix_linux.go` & `unix_stub.go` — Framed JSON IPC implementing `SubmitEvent`, idempotent `ApplyBan`, `RemoveBan`, `Status`, `ConfirmPolicy`, `ExplainConfig` with kernel `SO_PEERCRED` UID/GID verification
- `e:\nlkfw\internal\core\daemon.go` — Daemon orchestrator tying `tailer` → `ring` → `detect` → `correlate` → `SafeDriver`/`ActionQueue` → `store` → `audit` + persistent dead-man's switch recovery + `SIGHUP`/`SIGTERM` reload
- `e:\nlkfw\cmd\nlkfw\main.go` — Add `daemon`, `ban`, `unban`, `status`, `confirm`, `csf check-csget` subcommands
- `e:\nlkfw\packaging\linux\nlkfw.service` & `install_linux.sh` — Hardened `systemd` unit + AlmaLinux 8/9 / Debian / Ubuntu installer (defaults to `dry_run: true`)

---

### Task 1: Hygiene + Bounded Event Ring Buffer (`internal/event`)

**Files:**
- Modify: `e:\nlkfw\Makefile` (add `nlkfw-sign` to Linux targets)
- Modify: `e:\nlkfw\internal\firewall\mock.go` (lock `m.mu` in `HealthCheck`)
- Create: `e:\nlkfw\internal\event\ring.go`
- Test: `e:\nlkfw\internal\event\ring_test.go`

**Interfaces:**
- Consumes: `pkg/protocol.SecurityEvent`
- Produces:
  - `type RingBuffer struct { ... }`
  - `func NewRingBuffer(capacity int) *RingBuffer`
  - `func (r *RingBuffer) Push(ev protocol.SecurityEvent) (dropped bool)` (non-blocking; overwrites oldest or drops newest and increments `Dropped()`)
  - `func (r *RingBuffer) Pop() (protocol.SecurityEvent, bool)`
  - `func (r *RingBuffer) PopBatch(max int) []protocol.SecurityEvent`
  - `func (r *RingBuffer) Len() int` / `Cap() int` / `Dropped() uint64`

- [ ] **Step 1: Write failing test `internal/event/ring_test.go`** — test FIFO order, overflow increments `Dropped()`, concurrent producer/consumer safety, and `PopBatch(max)` bounds.
- [ ] **Step 2: Run `go test ./internal/event/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `internal/event/ring.go` + apply `MockDriver.HealthCheck` lock + `Makefile` Linux `nlkfw-sign` + `go mod tidy`.**
- [ ] **Step 4: Run `go test ./internal/event/... ./internal/firewall/... -v`** — verify PASS.
- [ ] **Step 5: Commit** `feat(event): add bounded ring buffer and M1 minor fixes`.

---

### Task 2: Detection Engine & Cross-Layer Correlation (`internal/detect`, `internal/correlate`)

**Files:**
- Create: `e:\nlkfw\internal\detect\engine.go`
- Create: `e:\nlkfw\internal\correlate\engine.go`
- Create: `e:\nlkfw\internal\correlate\subnet.go`
- Test: `e:\nlkfw\internal\detect\engine_test.go`
- Test: `e:\nlkfw\internal\correlate\engine_test.go`

**Interfaces:**
- Consumes: `pkg/protocol`, `internal/updater.CompiledRule`, `internal/whitelist.Guard`
- Produces:
  - `detect.Engine`: `NewEngine(cfg detect.Config) *Engine`, `SetFeedRules(rules []updater.CompiledRule)`, `MatchLine(service, line string) (int, string, bool)`, `CheckRate(ip netip.Addr, service string, now time.Time) (triggered bool)`
  - `correlate.Config`: `HalfLife time.Duration` (default `30m`), `TempBanThreshold float64` (default `70`), `PermBanThreshold float64` (default `95`), `TempBanTTL time.Duration`, `SubnetAutoBan bool` (default `false`), `SubnetThreshold float64`, `Direction protocol.Direction`
  - `correlate.Decision`: `Action string` (`"none"`, `"temp_ban"`, `"perm_ban"`), `Request *protocol.BanRequest`, `Score float64`, `Layers int`
  - `correlate.Engine`: `New(cfg Config, guard *whitelist.Guard) *Engine`, `Process(ev protocol.SecurityEvent, now time.Time) Decision`, `ExportTop(now time.Time, limit int) []IPSummary`, `Prune(now time.Time)` (keeps RAM bounded at `<= 50k` tracked IPs)

- [ ] **Step 1: Write failing tests** covering:
  - RE2 feed rule matching and hot-swap via `SetFeedRules`.
  - Cross-layer escalation: HTTP probe + SSH failure yields `M(2) = 1.0 + 0.6 * (2-1)^1.25 = 1.6` multiplier, triggering `temp_ban` faster than single-layer events.
  - Exponential decay halves score after `30m` half-life.
  - Recidivism escalates repeat offender to `perm_ban`.
  - **Review Focus #4:** Distributed spray across 20 IPs in `203.0.113.0/24` with `SubnetAutoBan: false` amplifies individual scores and returns `/32` `BanRequest`, NEVER `/24`; with `SubnetAutoBan: true` emits `/24`.
  - `WhitelistGuard`-protected IP always returns `Action == "none"`.
  - Memory cap: inserting 60k distinct IPs prunes oldest/lowest-score entries to cap.
- [ ] **Step 2: Run `go test ./internal/detect/... ./internal/correlate/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `detect/engine.go`, `correlate/subnet.go`, `correlate/engine.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(correlate): add RE2 detection, cross-layer correlation, and subnet tracker`.

---

### Task 3: Rotation-Resilient Tailer & Linux Log Parsers (`internal/logs`, `internal/logs/linux`)

**Files:**
- Create: `e:\nlkfw\internal\logs\tailer.go`
- Create: `e:\nlkfw\internal\logs\fileid_linux.go`
- Create: `e:\nlkfw\internal\logs\fileid_other.go`
- Create: `e:\nlkfw\internal\logs\linux\parsers.go`
- Test: `e:\nlkfw\internal\logs\tailer_test.go`
- Test: `e:\nlkfw\internal\logs\linux\parsers_test.go`

**Interfaces:**
- Consumes: `pkg/protocol.SecurityEvent`, `net/netip`
- Produces:
  - `logs.Tailer`: `NewTailer(path string, maxLineBytes int) *Tailer`, `Poll() ([]string, error)` (handles missing file gracefully, detects size `<` offset copytruncate, detects fileID/first-line fingerprint change on rename rotation, clamps oversized lines to `maxLineBytes`)
  - `linuxlogs.Parser`: `NewParser(trustedProxies []netip.Prefix) *Parser`, `ParseLine(serviceHint, line string, now time.Time) (protocol.SecurityEvent, bool)` covering: `sshd`, `directadmin` (BFM login log), `cpanel`, `mail` (Exim/Dovecot/Postfix), `httpd` (Apache/Nginx), `modsecurity` (error_log single-line), and `k8s_json` (container JSON log line)
  - `linuxlogs.ExtractClientIP(directPeer netip.Addr, xffHeader string, trusted []netip.Prefix) netip.Addr`

- [ ] **Step 1: Write failing tests** covering:
  - **Review Focus #2:** `Tailer.Poll()` reads new lines, handles `copytruncate` (file truncated and refilled with smaller content — does NOT miss new lines), handles rename rotation (old deleted/renamed, new created), handles missing file with `(nil, nil)`, clamps a 256 KB single line safely.
  - **Review Focus #1:** `ExtractClientIP` ignores spoofed `X-Forwarded-For: 127.0.0.1` when `directPeer` is untrusted (`203.0.113.9`), and extracts the right-most untrusted hop when `directPeer` is inside `trusted_proxies` (`10.42.0.5`).
  - Fixture lines for `sshd` (incl. `sshd-session` OpenSSH 9.8+/10.x), DirectAdmin failed login, Dovecot/Exim auth fail, ModSecurity `[id "..."] [client ...]`, and K8s JSON log.
- [ ] **Step 2: Run `go test ./internal/logs/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `tailer.go`, `fileid_*.go`, and `linux/parsers.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(logs): add rotation-resilient tailer and Linux service/K8s parsers`.

---

### Task 4: Portable Atomic `nftables` Ruleset Renderer & Linux Driver

**Files:**
- Create: `e:\nlkfw\internal\firewall\linux\nft_render.go`
- Create: `e:\nlkfw\internal\firewall\linux\nft_driver_linux.go`
- Create: `e:\nlkfw\internal\firewall\linux\nft_driver_stub.go`
- Test: `e:\nlkfw\internal\firewall\linux\nft_render_test.go`

**Interfaces:**
- Consumes: `internal/firewall.Driver`, `internal/policy.Policy`, `pkg/protocol.BanRequest`
- Produces:
  - `func RenderNftRuleset(p policy.Policy, whitelist []netip.Prefix, activeBans []protocol.BanRequest, feeds map[string][]netip.Prefix, filterPrerouting bool) (string, error)` (emits strictly scoped `table inet nlkfw` — **NEVER** `flush ruleset`!)
  - `func RenderNftBatch(add []protocol.BanRequest, remove []netip.Prefix) (string, error)` (incremental atomic element add/delete for `block_v4`/`block_v6`/`block_in_v4`/`block_in_v6` with `timeout` support)
  - `func RenderNftFeedSwap(feedName string, cidrs []netip.Prefix) (string, error)` (atomic `flush set` + `add element` inside `inet nlkfw` for metadata-free 100k+ CIDRs)
  - `func NewNftDriver(nftBin string, mode string, filterPrerouting bool) firewall.Driver`

- [ ] **Step 1: Write failing tests in `nft_render_test.go`** pinning:
  - **Review Focus #3:** Output **never** contains `flush ruleset`; contains `table inet nlkfw`, deletes/recreates only `table inet nlkfw`.
  - In `native` mode: `iifname "lo" accept`, `ct state established,related accept`, ICMP/ICMPv6 ND/PMTUD, DHCP, and `whitelist_v4`/`whitelist_v6` accept appear **strictly before** `block_v4`/`block_v6` drop and `policy drop`.
  - In `block_only` mode: chain policy is `accept`, NO `policy drop` emitted.
  - `bans.direction: "both"` populates `input` AND `output` block drops; `"inbound"` only drops in `input`.
  - `portflood`, `connlimit`, `synflood` meters rendered when configured.
  - `k8s_safe` mode hooks `input` by default; `filterPrerouting: true` adds `prerouting` hook with explicit CNI interface exclusions (`cni0`, `flannel.*`, `cali*`, `cilium_*`, `kube-ipvs0`).
  - `RenderNftBatch` emits IPv4/IPv6 elements with exact timeouts (`1h`, etc.).
- [ ] **Step 2: Run `go test ./internal/firewall/linux/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `nft_render.go`, `nft_driver_linux.go` (`exec.CommandContext(ctx, nftBin, "-f", "-")`), and `nft_driver_stub.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(linux): add atomic nftables ruleset renderer and driver`.

---

### Task 5: CSF Coexistence Driver, `csget` Check & K8s Safe Helper

**Files:**
- Create: `e:\nlkfw\internal\firewall\linux\csf_coexist.go`
- Create: `e:\nlkfw\internal\firewall\linux\k8s_safe.go`
- Test: `e:\nlkfw\internal\firewall\linux\csf_coexist_test.go`

**Interfaces:**
- Consumes: `internal/firewall.Driver`, `pkg/protocol.BanRequest`
- Produces:
  - `type CmdRunner func(ctx context.Context, bin string, args ...string) (string, error)`
  - `type CsfDriver struct { ... }` (`NewCsfDriver(csfBin, lockFile string, runner CmdRunner) *CsfDriver` — validates strict arg arrays, exponential backoff on `/var/lib/csf/lock` contention, no shell invocation)
  - `func CheckCsgetStatus(csfDir string) (active bool, warning string)` (inspects `/etc/cron.d/csget`, `/etc/csf/csget` without modifying CSF files)
  - `func DefaultK8sProtectedCIDRs() []netip.Prefix` (`10.42.0.0/16`, `10.43.0.0/16`, `172.16.0.0/12`)
  - `func IsProtectedCNIInterface(name string) bool` (`cni0`, `flannel.*`, `cali*`, `cilium_*`, `kube-ipvs0`, `lo`)

- [ ] **Step 1: Write failing tests** covering:
  - `CsfDriver.ApplyBatch` invokes `["-td", ip, "3600", reason]` for temp bans, `["-d", ip, reason]` for permanent bans, `["-tr", ip]` / `["-dr", ip]` for unbans, and retries with backoff when runner reports `/var/lib/csf/lock` contention.
  - `CsfDriver` rejects shell metacharacters / flags injected in `Reason` safely (pure arg array, length capped, control chars stripped).
  - `CheckCsgetStatus` warns when `csget` cron/file exists and returns `active=false` otherwise.
  - `IsProtectedCNIInterface` matches all CNI names and rejects `eth0`/`ens3`.
- [ ] **Step 2: Run `go test ./internal/firewall/linux/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `csf_coexist.go` and `k8s_safe.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(linux): add CSF coexistence driver, csget warning check, and K8s CNI helpers`.

---

### Task 6: Privileged Local IPC (`SO_PEERCRED` Unix Socket)

**Files:**
- Create: `e:\nlkfw\internal\ipc\protocol.go`
- Create: `e:\nlkfw\internal\ipc\server.go`
- Create: `e:\nlkfw\internal\ipc\peercred_linux.go`
- Create: `e:\nlkfw\internal\ipc\peercred_other.go`
- Test: `e:\nlkfw\internal\ipc\server_test.go`

**Interfaces:**
- Consumes: `pkg/protocol`, `internal/audit`, `internal/whitelist`
- Produces:
  - `type Request struct { ID string; Op string; Event *protocol.SecurityEvent; Ban *protocol.BanRequest; Target string; IdempotencyKey string }` (ops: `"submit_event"`, `"apply_ban"`, `"remove_ban"`, `"status"`, `"confirm_policy"`)
  - `type Response struct { ID string; OK bool; Error string; Data any }`
  - `type Handler interface { Handle(ctx context.Context, req Request) Response }`
  - `func IsAuthorizedPeer(uid, gid uint32, allowedUIDs, allowedGIDs []uint32) bool`
  - `type Server struct { ... }` (`NewServer(addr string, handler Handler, allowedUIDs, allowedGIDs []uint32) *Server`)

- [ ] **Step 1: Write failing tests in `server_test.go`** covering:
  - `IsAuthorizedPeer` allows UID 0 (`root`) and configured group GID (`diradmin`), rejects unprivileged web UID `1001`.
  - Round-trip JSON framing for `submit_event`, `apply_ban`, `remove_ban`, `status`, `confirm_policy` over an in-memory `net.Pipe()`.
  - Oversized request (`> 1 MiB`) is rejected safely without panicking.
  - Idempotent duplicate `IdempotencyKey` returns cached success without re-executing `apply_ban`.
- [ ] **Step 2: Run `go test ./internal/ipc/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `protocol.go`, `server.go`, `peercred_linux.go` (`syscall.GetsockoptUcred`), and `peercred_other.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(ipc): add framed JSON IPC server with SO_PEERCRED auth and idempotency`.

---

### Task 7: Daemon Orchestrator & Persistent Dead-Man's Switch

**Files:**
- Create: `e:\nlkfw\internal\core\daemon.go`
- Test: `e:\nlkfw\internal\core\daemon_test.go`

**Interfaces:**
- Consumes: `internal/{policy,whitelist,audit,store,event,detect,correlate,firewall,ipc}`
- Produces:
  - `type Daemon struct { ... }`
  - `func NewDaemon(eff *policy.EffectivePolicy, driver firewall.Driver, st *store.Store, al *audit.Log, opts DaemonOpts) (*Daemon, error)`
  - `func (d *Daemon) Start(ctx context.Context) error` (recovers overdue `PendingConfirm` immediately on boot, initializes `SafeDriver`, starts `ActionQueue`, runs event processing loop)
  - `func (d *Daemon) ConfirmPolicy(id string) error` (clears `PendingConfirm` and writes audit entry)
  - `func (d *Daemon) ApplyPolicyWithConfirm(next policy.Policy, confirmTimeout time.Duration, snapshotBytes []byte) error`
  - `func (d *Daemon) Handle(ctx context.Context, req ipc.Request) ipc.Response` (implements `ipc.Handler`)

- [ ] **Step 1: Write failing tests in `daemon_test.go`** pinning:
  - **Review Focus #5:** Starting a `Daemon` when `store.State.PendingConfirm` has `Deadline` in the past immediately calls `driver.Rollback()` with snapshot bytes, clears `PendingConfirm`, and appends an audit entry.
  - Calling `ConfirmPolicy(id)` before deadline cancels rollback and clears `PendingConfirm`.
  - Submitting correlated `SecurityEvent`s through `daemon.Handle(submit_event)` produces a verified ban in `MockDriver` (when `dry_run: false`) and leaves `MockDriver` untouched (when `dry_run: true`).
  - `apply_ban` on a protected IP via IPC returns `OK: false` with 0 driver calls.
- [ ] **Step 2: Run `go test ./internal/core/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `internal/core/daemon.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(core): add daemon orchestrator and crash-resilient dead-man's switch`.

---

### Task 8: CLI Integration, `systemd` Packaging & Cross-Compile Gate

**Files:**
- Modify: `e:\nlkfw\cmd\nlkfw\main.go` (add `daemon`, `confirm`, `csf check-csget` subcommands)
- Create: `e:\nlkfw\packaging\linux\nlkfw.service`
- Create: `e:\nlkfw\packaging\linux\install_linux.sh`

- [ ] **Step 1: Add CLI wiring (`daemon`, `confirm`, `csf check-csget`)** in `cmd/nlkfw/main.go`.
- [ ] **Step 2: Create hardened `packaging/linux/nlkfw.service`** (`Restart=on-failure`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/nlkfw /var/run/nlkfw /var/log/nlkfw`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH CAP_CHOWN`).
- [ ] **Step 3: Create `packaging/linux/install_linux.sh`** (detects arch, verifies SHA-256 checksum before installing, deploys example config with `dry_run: true`, enables `nlkfw.service` only after config validation).
- [ ] **Step 4: Verify full suite + `go vet` + 3-platform cross-compile:**
  ```powershell
  go vet ./...
  go test ./... -count=1
  make build-all # or explicit PowerShell GOOS/GOARCH loops
  ```
  Expected: ALL packages PASS, all Linux (`amd64`, `arm64`) and Windows (`amd64`) binaries build with exit code 0.
- [ ] **Step 5: Commit** `feat(linux): wire daemon CLI and add systemd/install packaging`.

---

## Self-Review Summary

- **Spec coverage (M2):** Bounded event ring buffer, RE2 feed-rule matching, cross-layer correlation (`M(L) = 1.0 + 0.6*(L-1)^1.25`, `30m` decay, recidivism, `/24`/`/64` score-only default), rotation/copytruncate log tailer, Linux parsers (`sshd`, DirectAdmin, cPanel, mail, Apache/Nginx, ModSecurity, K8s JSON + `trusted_proxies`), atomic `nftables` `inet nlkfw` (`native`, `block_only`, `k8s_safe` + `portflood`/`connlimit`/`synflood` + metadata-free `feed_*` sets + `both`/`inbound`), `csf_coexist` + `csget` check, `SO_PEERCRED` Unix socket IPC with idempotency, persistent dead-man's switch daemon, `systemd` unit.
- **Type consistency:** Reuses M1 `protocol.BanRequest`, `protocol.SecurityEvent`, `protocol.Direction`, `whitelist.Guard`, `firewall.Driver`, `firewall.SafeDriver`, `firewall.ActionQueue`, `store.Store`, `audit.Log`, `updater.CompiledRule`.
- **Review Focus:** All 5 high-risk edge cases (spoofed `XFF`, copytruncate/rotation, `nftables` lockout/flush safety, CGNAT `/24` auto-ban guard, dead-man's switch crash recovery) have pinned tests inside their owning tasks (Tasks 2, 3, 4, 7).
- **Deferred to M3/M4:** Windows WFP/`INetFwPolicy2`, Event Log `4625`/`4740`/`4771`/`1149`, IIS `W3SVC`, Named Pipe SDDL, Windows Service SCM (M3); TLS 1.3+ IP-locked REST/MCP API + `nlkAi Security Auditor` & `EmailYZ` adapters + `threat-model.md` (M4).
