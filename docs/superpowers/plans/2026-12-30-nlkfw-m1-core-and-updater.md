# nlkfw M1 — Çekirdek & Güvenli Güncelleyici Temeli Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the clean-room, Apache-2.0 Go 1.26+ core of `nlkfw` (config/policy layer with profile inheritance + CSF importer, zero-tolerance `WhitelistGuard`, hash-chained `audit` log, atomic `store`, `SafeDriver` + FIFO queue, dual-channel M-of-N Ed25519 `updater` with `nlkfw-sign` & crash-safe `nlkfw-swap`, and M1 `nlkfw` CLI) cross-compiling cleanly for `linux/amd64`, `linux/arm64`, and `windows/amd64`.

**Architecture:** Clean OS-agnostic Go packages under `internal/` and shared wire contracts under `pkg/protocol`, with zero runtime dependencies and `CGO_ENABLED=0`. M1 focuses on the core invariants and supply-chain-safe updater using mock firewall drivers so every security invariant is proven by deterministic tests before M2 (Linux `nftables` + `csf_coexist` + `k8s_safe` + correlation) and M3 (Windows WFP + Event Log + SCM) attach real OS drivers.

**Tech Stack:** Go 1.26.1 (`CGO_ENABLED=0`), standard library (`crypto/ed25519`, `crypto/sha256`, `net/netip`, `regexp` RE2, `encoding/json`), `gopkg.in/yaml.v3` (only external dependency in M1 — pure Go, Apache-2.0/MIT).

**Spec:** [2026-12-30-nlkfw-cross-platform-firewall-design.md](file:///e:/nlkfw/docs/superpowers/specs/2026-12-30-nlkfw-cross-platform-firewall-design.md)

> **Scope Note (Multi-Milestone Plan Sequence):** Per the spec's 4 milestones, this plan covers **M1** end-to-end as an independently testable, cross-compiled deliverable. After M1 passes, separate focused plans will be written for:
> - **M2:** `internal/detect`, `internal/correlate`, `internal/firewall/linux` (`nftables`, `csf_coexist`, `k8s_safe`), `internal/logs/linux`, `internal/ipc` (Unix `SO_PEERCRED`), `systemd`.
> - **M3:** `internal/firewall/windows` (WFP user-mode + `INetFwPolicy2` fallback), `internal/logs/windows` (`4625`/`4740`/`4771`/`1149` + IIS), `internal/ipc` (Named Pipe SDDL), Windows Service (SCM).
> - **M4:** `internal/api` (TLS 1.3+, IP-locked REST JSON + Streamable HTTP MCP), `nlkAi Security Auditor` & `EmailYZ` adapters, reproducible release pipeline, `threat-model.md`, `migration-from-csf.md`.

## Global Constraints

- License: `Apache-2.0` (`LICENSE` file at repo root); clean-room implementation (no GPLv3 code from `Aetherinox/csf-firewall`, no hardcoded company IPs such as `194.36.87.173` from `e:\firewall`).
- Toolchain & build: Go `1.26+`, `CGO_ENABLED=0`, cross-compiles cleanly to `linux/amd64`, `linux/arm64`, `windows/amd64` with `-trimpath`.
- Default safe posture: `bans.direction: "both"` (inbound + outbound), `dry_run: true`, `bans.subnet_auto_ban: false`, `updates.binary.mode: "notify_and_stage"`, `updates.binary.allow_emergency_bypass: false`.
- Supply-chain invariants: Channel 1 (feeds) accepts **only** deny-CIDRs and RE2 detection signatures (rejects allowlists, exemptions, profile weakenings, or executable code); Channel 2 (binary) enforces M-of-N Ed25519 (default `2-of-3`), monotonic `seq`, `expires_at`, client-persisted `first_seen_at` (`soak_period: 72h`), and SHA-256 hash; emergency bypass requires `N-of-N` only when explicitly enabled.
- Memory target: Daemon + up to 50k tracked dynamic bans `< 30 MB` RSS; external feed CIDRs (100k+) carry no per-entry `Reason`/`Source` metadata structs.
- Zero external script execution: No `eval`, shell interpolation, or `curl | sh` anywhere in policy, importer, or updater.
- Minimum OS targets (for M2/M3 compatibility boundaries): Linux kernel `>= 5.4`, Windows Server `2019/2022/2025`.

## Review Focus

1. **IPv4-mapped IPv6 bypass (`::ffff:127.0.0.1`, `::ffff:192.0.2.0/120`, wide `::ffff:0:0/96`):** `WhitelistGuard` must canonicalize mapped addresses and wide overlapping prefixes so protected IPv4 ranges cannot be banned via IPv6 notation (test pinned in Task 2).
2. **Duplicate `key_id` signature inflation in M-of-N:** Submitting two valid signatures from the same `key_id` must count as `1`, never satisfying `2-of-3` (test pinned in Task 7).
3. **Canonical JSON mismatch across tools/OSes:** Reordered JSON keys or whitespace differences must produce the exact same signing bytes so `nlkfw-sign` partial signatures merge and verify reliably across platforms (test pinned in Task 7).
4. **Windows `CRLF`, UTF-8 BOM, inline comments, and unknown directives in CSF import:** Importing messy real-world `csf.conf`/`csf.allow` files must not panic or silently lose rules, and must list unsupported directives in the migration report (test pinned in Task 5).
5. **Feed delta-ratio edge cases (`0 -> N` bootstrap, `> 50%` spike, single bad/whitelisted CIDR):** Initial load works under `max_entries` cap without divide-by-zero; spike or any single invalid/protected CIDR rejects the entire feed atomically (test pinned in Task 8).

---

## File Map

- `e:\nlkfw\LICENSE` — Apache-2.0 license text
- `e:\nlkfw\go.mod`, `e:\nlkfw\Makefile` — Go module & cross-compile/test targets
- `e:\nlkfw\pkg\protocol\types.go` — Shared wire types (`Direction`, `BanRequest`, `SecurityEvent`, `FeedEntry`, `UpdateStatus`)
- `e:\nlkfw\configs\nlkfw.example.yaml` — Commented example config
- `e:\nlkfw\configs\embed.go` — `//go:embed profiles/*.yaml` exporting `Profiles embed.FS` (avoids `..` embed restriction)
- `e:\nlkfw\configs\profiles\{hosting,corporate,ecommerce,rancher_k8s,windows_server}.yaml` — Built-in profile presets
- `e:\nlkfw\internal\whitelist\guard.go` — Zero-tolerance O(1)/prefix `WhitelistGuard` with canonical IPv4-mapped IPv6 handling, `last-known-good`/`fail-closed` refresh, and authenticated session guard
- `e:\nlkfw\internal\audit\log.go` — SHA-256 hash-chained append-only JSONL audit log with `Verify()`
- `e:\nlkfw\internal\store\store.go` — Atomic write-temp-fsync-rename state store (pending dead-man's switch deadline, updater `first_seen_at`, monotonic `seq`, `root_version`, dynamic ban checkpoint)
- `e:\nlkfw\internal\policy\{schema,loader,csf_import}.go` — Structured YAML policy schema, profile inheritance (`extends`), `Validate()`, `Explain()`, `Diff()`, and clean-room `ImportCSF()`
- `e:\nlkfw\internal\firewall\{driver,safe_driver,queue,mock}.go` — `Driver` interface, `SafeDriver` whitelist wrapper, serialized FIFO/debounce queue, `MockDriver`
- `e:\nlkfw\internal\updater\{canonical,trust,manifest,feed,verifier,state}.go` — Canonical JSON, M-of-N Ed25519 trust roots & rotation, delegated feed verification, binary soak/rollback/emergency verifier
- `e:\nlkfw\cmd\nlkfw-sign\main.go` — Air-gapped maintainer signing CLI (`init`, `sign`, `merge`, `verify`)
- `e:\nlkfw\cmd\nlkfw-swap\main.go` — Detached crash-safe binary swapper & 60s health-gate rollback helper
- `e:\nlkfw\cmd\nlkfw\main.go` — M1 CLI (`version`, `config validate|explain|diff`, `import csf`, `audit verify`, `update check|stage|status`)

---

### Task 1: Repository Scaffold & Shared Protocol Types

**Files:**
- Create: `e:\nlkfw\LICENSE`
- Create: `e:\nlkfw\go.mod`
- Create: `e:\nlkfw\Makefile`
- Create: `e:\nlkfw\pkg\protocol\types.go`
- Test: `e:\nlkfw\pkg\protocol\types_test.go`

**Interfaces:**
- Consumes: Go stdlib (`net/netip`, `time`)
- Produces:
  - `protocol.Direction` (`DirectionBoth = "both"`, `DirectionInbound = "inbound"`)
  - `protocol.BanRequest` (`Target netip.Prefix`, `Direction Direction`, `Duration time.Duration`, `Reason string`, `Source string`, `CreatedAt time.Time`)
  - `protocol.SecurityEvent` (`ID string`, `SourceIP netip.Addr`, `Service string`, `EventType string`, `Severity int`, `RawLine string`, `Timestamp time.Time`, `Fields map[string]string`)
  - `protocol.FeedSignatureRule` (`ID string`, `Service string`, `Pattern string`, `Severity int`)
  - `protocol.UpdateStatus` (`Channel string`, `CurrentSeq uint64`, `StagedSeq uint64`, `StagedVersion string`, `FirstSeenAt time.Time`, `ReadyToApply bool`)
  - `(d Direction) Valid() bool`
  - `(r BanRequest) Normalize() (BanRequest, error)` (defaults empty `Direction` to `DirectionBoth`, rejects invalid prefix or invalid direction, canonicalizes IPv4-mapped IPv6 prefix)

- [ ] **Step 1: Initialize git repo and Go module**

Run in `e:\nlkfw`:
```powershell
git init
go mod init github.com/nlksoft/nlkfw
go get gopkg.in/yaml.v3
```
*(Module path can be renamed before GitHub publication.)*

- [ ] **Step 2: Write Apache-2.0 `LICENSE` and `Makefile`**

Include standard Apache-2.0 license text in `LICENSE`. In `Makefile`, define targets: `test`, `build-linux-amd64`, `build-linux-arm64`, `build-windows-amd64`, `build-all` (all using `CGO_ENABLED=0` and `-trimpath`).

- [ ] **Step 3: Write failing test `e:\nlkfw\pkg\protocol\types_test.go`**

Assert:
- `BanRequest{Target: netip.MustParsePrefix("203.0.113.5/32")}.Normalize()` sets `Direction == DirectionBoth`.
- `BanRequest{Target: netip.MustParsePrefix("::ffff:203.0.113.5/128")}.Normalize()` canonicalizes `Target` to `203.0.113.5/32`.
- `BanRequest{Target: netip.MustParsePrefix("203.0.113.5/32"), Direction: "outbound"}.Normalize()` returns an error.
- Zero `Target` returns an error.
- `DirectionBoth.Valid() == true`, `DirectionInbound.Valid() == true`, `Direction("invalid").Valid() == false`.

- [ ] **Step 4: Run test to verify it fails**

Run: `go test ./pkg/protocol/... -v`
Expected: FAIL (undefined types).

- [ ] **Step 5: Implement `e:\nlkfw\pkg\protocol\types.go`**

Implement the exact exported types and methods from Interfaces. Use `netip.Prefix.Masked()` and unmap IPv4-mapped IPv6 prefixes where `prefix.Addr().Is4In6() && prefix.Bits() >= 96`.

- [ ] **Step 6: Run test to verify it passes**

Run: `go test ./pkg/protocol/... -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```powershell
git add LICENSE go.mod go.sum Makefile pkg/protocol/
git commit -m "chore: scaffold nlkfw module and shared protocol types"
```

---

### Task 2: Zero-Tolerance `WhitelistGuard`

**Files:**
- Create: `e:\nlkfw\internal\whitelist\guard.go`
- Test: `e:\nlkfw\internal\whitelist\guard_test.go`

**Interfaces:**
- Consumes: `net/netip`, `sync/atomic`
- Produces:
  - `type Guard struct { ... }`
  - `type Config struct { StaticIPs []string; StaticCIDRs []string; IncludeLoopback bool; IncludePrivate bool; K8sProtectedCIDRs []string }`
  - `func New(cfg Config) (*Guard, error)`
  - `func (g *Guard) IsProtectedAddr(addr netip.Addr) (bool, string)`
  - `func (g *Guard) IsProtectedPrefix(prefix netip.Prefix) (bool, string)` (returns `true` if `prefix` equals, is inside, or **overlaps** any protected address/CIDR — including `0.0.0.0/0`, `::/0`, and `::ffff:0:0/96`)
  - `func (g *Guard) SetDynamic(source string, entries []netip.Prefix) error` (atomic snapshot swap; empty/nil error keeps last-known-good)
  - `func (g *Guard) MarkDynamicInitFailed(source string)` / `func (g *Guard) FailClosed() bool` (returns `true` if a required dynamic source has never loaded)
  - `func (g *Guard) SetActiveSessions(addrs []netip.Addr)` / `func (g *Guard) ClearActiveSessions()` (used only during policy/port changes; exposed separately via `IsProtectedForPolicyChange(prefix netip.Prefix) (bool, string)`)
  - `func (g *Guard) Snapshot() []netip.Prefix`

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\whitelist\guard_test.go`**

Pin these cases:
- Loopback (`127.0.0.1`, `127.5.6.7`, `::1`) always protected when `IncludeLoopback: true`.
- **Review Focus #1:** `::ffff:127.0.0.1/128`, `::ffff:198.51.100.0/120` (overlapping static `198.51.100.10`), and wide prefix `::ffff:0:0/96` all return `protected == true`.
- Wide prefixes `0.0.0.0/0`, `::/0`, and `10.42.0.0/15` overlapping K8s `10.42.0.0/16` return `protected == true`.
- Dynamic refresh failure keeps `last-known-good` entries; calling `MarkDynamicInitFailed("k8s")` when never loaded sets `FailClosed() == true`.
- Active authenticated session IP is protected by `IsProtectedForPolicyChange` but NOT unconditionally blocking auto-bans via `IsProtectedPrefix`.
- Unprotected public IP `203.0.113.42/32` returns `false, ""`.
- Zero hardcoded company IPs anywhere in `guard.go`.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/whitelist/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `e:\nlkfw\internal\whitelist\guard.go`**

Use an immutable `snapshot` struct swapped via `atomic.Pointer[snapshot]`. Normalize IPv4-mapped IPv6 addresses (`addr.Unmap()`) and mapped prefixes (`bits >= 96`); treat any IPv6 prefix overlapping `::ffff:0:0/96` with `bits < 96` as covering the entire IPv4 space (protected if any IPv4 entry exists).

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -race ./internal/whitelist/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/whitelist/
git commit -m "feat(whitelist): add zero-tolerance WhitelistGuard with IPv4-mapped IPv6 protection"
```

---

### Task 3: Hash-Chained Append-Only Audit Log

**Files:**
- Create: `e:\nlkfw\internal\audit\log.go`
- Test: `e:\nlkfw\internal\audit\log_test.go`

**Interfaces:**
- Consumes: `crypto/sha256`, `encoding/json`, `os`, `sync`
- Produces:
  - `type Entry struct { Seq uint64; Timestamp time.Time; Category string; Action string; Actor string; Target string; Detail map[string]any; PrevHash string; Hash string }`
  - `type Log struct { ... }`
  - `func Open(path string) (*Log, error)` (creates parent dir if needed; resumes `Seq` and `lastHash` from existing valid tail)
  - `func (l *Log) Append(category, action, actor, target string, detail map[string]any) (Entry, error)` (fsync after write)
  - `func (l *Log) Close() error`
  - `func Verify(path string) (int, error)` (returns verified entry count or error citing exact broken line number on tampering, truncation, or seq gap)

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\audit\log_test.go`**

Pin:
- Writing 3 entries, closing, reopening, writing entry 4 keeps unbroken `Seq` 1..4 and `Verify()` returns `(4, nil)`.
- Modifying 1 byte inside line 2 causes `Verify()` to return an error mentioning line 2.
- Deleting line 2 causes `Verify()` to fail on `PrevHash`/seq mismatch.
- Empty file or missing file behavior tested explicitly.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/audit/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `e:\nlkfw\internal\audit\log.go`**

Compute `Hash = hex(sha256(canonical JSON of Entry without Hash))`, genesis `PrevHash = strings.Repeat("0", 64)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/audit/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/audit/
git commit -m "feat(audit): add SHA-256 hash-chained append-only audit log"
```

---

### Task 4: Atomic State Store

**Files:**
- Create: `e:\nlkfw\internal\store\store.go`
- Test: `e:\nlkfw\internal\store\store_test.go`

**Interfaces:**
- Consumes: `encoding/json`, `os`, `path/filepath`, `sync`, `time`, `pkg/protocol`
- Produces:
  - `type UpdaterMeta struct { CurrentBinarySeq uint64; CurrentRootVersion uint64; FeedVersions map[string]uint64; FirstSeen map[string]time.Time; StagedBinarySeq uint64; StagedVersion string; StagedPath string }`
  - `type PendingConfirm struct { ID string; Deadline time.Time; SnapshotPath string; Reason string }`
  - `type State struct { Schema string; UpdatedAt time.Time; Updater UpdaterMeta; PendingConfirm *PendingConfirm; DynamicBans []protocol.BanRequest }`
  - `type Store struct { ... }`
  - `func Open(path string) (*Store, error)` (missing file initializes clean `State{Schema: "nlkfw.state.v1"}`)
  - `func (s *Store) Get() State` (returns deep copy)
  - `func (s *Store) Update(fn func(*State) error) error` (mutex-protected, writes temp file in same dir, `fsync`, atomic rename)

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\store\store_test.go`**

Pin:
- `FirstSeen`, `CurrentBinarySeq`, `PendingConfirm`, and `DynamicBans` survive `Close`/`Open` reopen.
- If `fn` returns an error, in-memory state and disk file remain unchanged.
- Mutating the returned copy from `Get()` does not mutate internal store state.
- Corrupted JSON file returns an explicit error (never silently wipes state to empty).

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/store/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `e:\nlkfw\internal\store\store.go`**

Use temp file + `Sync()` + `Close()` + `os.Rename()` (on Windows, ensure target handle is closed; `os.Rename` replaces existing file cleanly in Go on Windows).

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -race ./internal/store/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/store/
git commit -m "feat(store): add atomic state checkpointing store"
```

---

### Task 5: Structured Policy Layer, Built-in Profiles & CSF Importer

**Files:**
- Create: `e:\nlkfw\configs\nlkfw.example.yaml`
- Create: `e:\nlkfw\configs\embed.go`
- Create: `e:\nlkfw\configs\profiles\hosting.yaml`
- Create: `e:\nlkfw\configs\profiles\corporate.yaml`
- Create: `e:\nlkfw\configs\profiles\ecommerce.yaml`
- Create: `e:\nlkfw\configs\profiles\rancher_k8s.yaml`
- Create: `e:\nlkfw\configs\profiles\windows_server.yaml`
- Create: `e:\nlkfw\internal\policy\schema.go`
- Create: `e:\nlkfw\internal\policy\loader.go`
- Create: `e:\nlkfw\internal\policy\csf_import.go`
- Test: `e:\nlkfw\internal\policy\policy_test.go`
- Test: `e:\nlkfw\internal\policy\csf_import_test.go`

**Interfaces:**
- Consumes: `gopkg.in/yaml.v3`, `embed`, `pkg/protocol`
- Produces:
  - `type Policy struct { Schema string; Extends string; Mode string; DryRun bool; Ports PortsConfig; Whitelist WhitelistConfig; Bans BansConfig; Limits LimitsConfig; GeoIP GeoIPConfig; Updates UpdatesConfig; Logging LoggingConfig; IPC IPCConfig; API APIConfig }`
  - `type FieldSource struct { Path string; Value string; Origin string }` (`"default"`, `"profile:<name>"`, `"file:<path>"`)
  - `type EffectivePolicy struct { Policy Policy; Sources map[string]FieldSource }`
  - `func Load(path string) (*EffectivePolicy, error)`
  - `func LoadBytes(data []byte, origin string) (*EffectivePolicy, error)`
  - `func (p *Policy) Validate() error` (rejects invalid schema/mode/direction, port out of 1..65535, invalid CIDR, `soak_period < 0`, unknown profile, `api.enabled: true` with empty `allowed_ips` or missing TLS paths)
  - `func (e *EffectivePolicy) Explain() []FieldSource` (sorted deterministically)
  - `func Diff(prev, next *Policy) []string` (human-readable rule change lines)
  - `type ImportReport struct { Policy Policy; Mapped []string; Warnings []string; ManualReview []string }`
  - `func ImportCSF(csfDir string) (*ImportReport, error)` (reads `csf.conf`, `csf.allow`, `csf.deny`, `csf.ignore`; sets `DryRun: true`, `Mode: "native"`, `Bans.Direction: "both"`)

- [ ] **Step 1: Create `configs/profiles/*.yaml`, `configs/embed.go`, and `configs/nlkfw.example.yaml`**

Export `//go:embed profiles/*.yaml` as `var Profiles embed.FS` from `configs/embed.go` so `internal/policy` imports `github.com/nlksoft/nlkfw/configs` (Go forbids `//go:embed` with `..` paths). Include clean defaults: `dry_run: true`, `bans.direction: both`, `bans.subnet_auto_ban: false`, `updates.binary.mode: notify_and_stage`, `updates.binary.soak_period: 72h`, `updates.binary.allow_emergency_bypass: false`, `api.enabled: false`. Note `rancher_k8s.yaml` protects `10.42.0.0/16` and `10.43.0.0/16`; `windows_server.yaml` defaults `mode: block_only` with safe AD/RPC note.

- [ ] **Step 2: Write failing tests in `policy_test.go` and `csf_import_test.go`**

Pin:
- Loading `extends: hosting` with `ports.inbound.tcp: [22, 80, 443, 2222]` preserves inherited `updates.binary.mode == "notify_and_stage"` and records `Explain()` origins accurately.
- `Validate()` rejects `api.enabled: true` without `allowed_ips`, rejects port `70000`, rejects invalid `mode: "magic"`.
- `Diff(old, new)` reports added/removed inbound TCP ports and `dry_run` flip.
- **Review Focus #4:** `ImportCSF()` parses a fixture with UTF-8 BOM, `\r\n` CRLF endings, quoted values, `TCP_IN = "22,80,443,8080:8090"`, `PORTFLOOD = "443;tcp;40;5"`, `CONNLIMIT = "80;100"`, `SYNFLOOD = "1"`, `CC_DENY = "XX,YY"`, `csf.allow` pipe syntax (`tcp|in|d=22|s=198.51.100.10`), inline `# comment`, AND unsupported directives (`PT_USERMEM`, `URLGET`, `csf.redirect`), returning `DryRun: true`, mapped fields, and populating `ManualReview` with zero panics.

- [ ] **Step 3: Run tests to verify they fail**

Run: `go test ./internal/policy/... -v`
Expected: FAIL.

- [ ] **Step 4: Implement `schema.go`, `loader.go`, and `csf_import.go`**

Strip UTF-8 BOM and `\r` during CSF parsing; parse port ranges (`8080:8090`), `PORTFLOOD`, `CONNLIMIT`, `SYNFLOOD`, `CC_DENY`/`CC_ALLOW`, `LF_*` hints, and `csf.allow`/`csf.deny`/`csf.ignore`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test ./internal/policy/... -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```powershell
git add configs/ internal/policy/
git commit -m "feat(policy): add layered YAML policy, built-in profiles, and CSF importer"
```

---

### Task 6: `FirewallDriver`, `SafeDriver` Whitelist Gate & Serialized FIFO Queue

**Files:**
- Create: `e:\nlkfw\internal\firewall\driver.go`
- Create: `e:\nlkfw\internal\firewall\safe_driver.go`
- Create: `e:\nlkfw\internal\firewall\queue.go`
- Create: `e:\nlkfw\internal\firewall\mock.go`
- Test: `e:\nlkfw\internal\firewall\safe_driver_test.go`

**Interfaces:**
- Consumes: `pkg/protocol`, `internal/whitelist`
- Produces:
  - `type Driver interface` (`Name() string`, `EnsureReady(ctx context.Context) error`, `ApplyBatch(ctx context.Context, add []protocol.BanRequest, remove []netip.Prefix) error`, `SyncFeedSet(ctx context.Context, feedName string, cidrs []netip.Prefix) error`, `SyncPolicy(ctx context.Context, policyBytes []byte) error`, `ListActive(ctx context.Context) ([]protocol.BanRequest, error)`, `HealthCheck(ctx context.Context) error`, `Rollback(ctx context.Context, snapshot []byte) error`)
  - `type SafeDriver struct { ... }` (`func NewSafeDriver(inner Driver, guard *whitelist.Guard, dryRun bool) *SafeDriver`)
  - `func (s *SafeDriver) RejectedCount() uint64`
  - `type ActionQueue struct { ... }` (`func NewActionQueue(driver Driver, debounce time.Duration) *ActionQueue`, `Start(ctx context.Context)`, `EnqueueBan(req protocol.BanRequest) error`, `EnqueueUnban(prefix netip.Prefix) error`, `Flush(ctx context.Context) error`, `Stop()`)
  - `type MockDriver struct { ... }` (thread-safe in-memory state + call log + injectable failure)

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\firewall\safe_driver_test.go`**

Pin:
- Protected IP (`127.0.0.1/32`), mapped IP (`::ffff:127.0.0.1/128`), and overlapping CIDR (`0.0.0.0/0`) are rejected by `SafeDriver.ApplyBatch` with **0 calls** to `MockDriver.ApplyBatch`, incrementing `RejectedCount()`.
- When `guard.FailClosed() == true`, `SafeDriver.ApplyBatch` refuses all new bans.
- When `dryRun == true`, `SafeDriver.ApplyBatch` logs/records intent without invoking `MockDriver.ApplyBatch`.
- `SafeDriver.SyncFeedSet` rejects any feed containing a protected CIDR atomically (**0 entries applied**).
- `ActionQueue` deduplicates rapid duplicate ban requests within the debounce window and executes in FIFO order on a single worker.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/firewall/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `driver.go`, `safe_driver.go`, `queue.go`, and `mock.go`**

Enforce `req.Normalize()` inside `SafeDriver` before calling `guard.IsProtectedPrefix`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -race ./internal/firewall/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/firewall/
git commit -m "feat(firewall): add Driver interface, SafeDriver whitelist gate, and FIFO queue"
```

---

### Task 7: Canonical JSON, M-of-N Ed25519 Trust Roots & `nlkfw-sign` CLI

**Files:**
- Create: `e:\nlkfw\internal\updater\canonical.go`
- Create: `e:\nlkfw\internal\updater\trust.go`
- Create: `e:\nlkfw\cmd\nlkfw-sign\main.go`
- Test: `e:\nlkfw\internal\updater\trust_test.go`

**Interfaces:**
- Consumes: `crypto/ed25519`, `encoding/json`, `encoding/base64`
- Produces:
  - `type Signature struct { KeyID string; Alg string; Sig string }`
  - `type KeyEntry struct { KeyID string; PublicKey string }` (base64 Ed25519 pubkey)
  - `type TrustRoot struct { Schema string; Version uint64; Threshold int; EmergencyThreshold int; RootKeys []KeyEntry; FeedThreshold int; FeedKeys []KeyEntry; ExpiresAt time.Time; Signatures []Signature }`
  - `func CanonicalJSONWithoutSignatures(v any) ([]byte, error)` (recursively sorted object keys, no extraneous whitespace, strips top-level `"signatures"` field)
  - `func VerifyThreshold(payload []byte, sigs []Signature, allowed []KeyEntry, threshold int) error` (rejects unknown keys, invalid alg, invalid sig, **duplicate `KeyID`**)
  - `func (r *TrustRoot) VerifySelf() error`
  - `func RotateTrustRoot(current, next *TrustRoot, now time.Time) error` (`next.Version > current.Version`, `next.ExpiresAt.After(now)`, signed by `current` M-of-N AND self-signed by `next` M-of-N)
  - `func SignPayload(payload []byte, keyID string, priv ed25519.PrivateKey) (Signature, error)`
  - `cmd/nlkfw-sign` subcommands: `init` (generate keypair), `sign` (append partial signature to JSON file), `merge` (merge partial sig files into target JSON), `verify` (verify against `trust_roots.json`)

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\updater\trust_test.go`**

Pin:
- Valid `2-of-3` Ed25519 signatures pass `VerifyThreshold`.
- **Review Focus #2:** Two valid signatures from the **same** `KeyID` (`maintainer-a` twice) FAIL `2-of-3`.
- **Review Focus #3:** Identical JSON object with reordered keys and extra indentation/newlines produces byte-identical output from `CanonicalJSONWithoutSignatures` and verifies cleanly.
- `RotateTrustRoot` accepts `v1 -> v2` signed by both `v1` and `v2`, and rejects `v2 -> v1` downgrade or expired `v2`.
- Single-key signature fails `2-of-3`.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/updater/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `canonical.go`, `trust.go`, and `cmd/nlkfw-sign/main.go`**

Use `encoding/json` decoding into generic ordered maps/sorted-key recursive marshaler so signatures remain 100% deterministic across Go versions and OSes.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/updater/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/updater/canonical.go internal/updater/trust.go internal/updater/trust_test.go cmd/nlkfw-sign/
git commit -m "feat(updater): add canonical JSON, M-of-N Ed25519 trust roots, and nlkfw-sign"
```

---

### Task 8: Dual-Channel Verifier (Binary Soak/Emergency + Feed Guard)

**Files:**
- Create: `e:\nlkfw\internal\updater\manifest.go`
- Create: `e:\nlkfw\internal\updater\feed.go`
- Create: `e:\nlkfw\internal\updater\verifier.go`
- Test: `e:\nlkfw\internal\updater\verifier_test.go`

**Interfaces:**
- Consumes: `internal/updater/{canonical,trust}`, `internal/whitelist`, `internal/store`, `pkg/protocol`, `regexp`, `crypto/sha256`
- Produces:
  - `type Artifact struct { OS string; Arch string; URL string; SHA256 string; Size int64; ReproChecksumRef string }`
  - `type BinaryManifest struct { Schema string; Channel string; Track string; Seq uint64; Version string; PublishedAt time.Time; ExpiresAt time.Time; MinCompatibleSeq uint64; EmergencyBypass bool; Artifacts []Artifact; Signatures []Signature }`
  - `type FeedBundle struct { Schema string; FeedName string; Version uint64; PublishedAt time.Time; ExpiresAt time.Time; DenyCIDRs []string; Signatures []protocol.FeedSignatureRule; CryptoSigs []Signature }` (uses `DisallowUnknownFields()` so any injected `allowlist`, `exemptions`, `profile`, or `exec` field **fails decoding immediately**!)
  - `type BinaryPolicy struct { SoakPeriod time.Duration; AllowEmergencyBypass bool; Track string }`
  - `type FeedPolicy struct { MaxEntries int; MaxDeltaRatio float64; MaxRegexLen int; MaxSignatures int }`
  - `func VerifyBinaryManifest(m *BinaryManifest, root *TrustRoot, pol BinaryPolicy, currentSeq uint64, firstSeenAt time.Time, now time.Time) (ready bool, err error)`
  - `func VerifyArtifactBytes(data []byte, expected Artifact) error` (checks exact `Size` and `SHA256`)
  - `func VerifyFeedBundle(rawJSON []byte, root *TrustRoot, guard *whitelist.Guard, pol FeedPolicy, prevVersion uint64, prevEntryCount int, now time.Time) (*VerifiedFeed, error)`

- [ ] **Step 1: Write failing tests in `e:\nlkfw\internal\updater\verifier_test.go`**

Pin:
- Binary manifest: rejects `seq <= currentSeq` (rollback), rejects `now.After(ExpiresAt)` (freeze), rejects single sig (`< 2-of-3`), returns `(ready=false, err=nil)` when `now.Sub(firstSeenAt) < 72h` **even if `PublishedAt` is 30 days in the past** (backdating attack!).
- Emergency bypass: ignored/stays unready when `AllowEmergencyBypass == false`; when `true`, rejected with only `2-of-3` and accepted only with `3-of-3` (`EmergencyThreshold`).
- `VerifyArtifactBytes` rejects mismatched size or SHA-256.
- Feed bundle: rejects unknown field `"allowlist": ["1.2.3.4/32"]` or `"profile": "disabled"` (strict `DisallowUnknownFields()`); rejects invalid regex or regex longer than `MaxRegexLen`.
- **Review Focus #5:** Initial empty feed (`prevEntryCount == 0`, 500 entries, `MaxEntries == 10000`) succeeds without divide-by-zero; populated feed jumping from `1000` to `1600` (`> 50%`) fails; feed containing 1 protected IP (`127.0.0.1/32`) or 1 malformed CIDR fails atomically.
- Feed signed by an untrusted key (not in `root.FeedKeys`) fails.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/updater/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `manifest.go`, `feed.go`, and `verifier.go`**

Use `json.NewDecoder` with `DisallowUnknownFields()` for `FeedBundle`. Validate every CIDR with `netip.ParsePrefix` and `guard.IsProtectedPrefix`, and compile every signature pattern with Go RE2 `regexp.Compile`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/updater/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add internal/updater/manifest.go internal/updater/feed.go internal/updater/verifier.go internal/updater/verifier_test.go
git commit -m "feat(updater): add dual-channel binary soak/emergency and strict feed verifiers"
```

---

### Task 9: Crash-Safe `nlkfw-swap`, M1 `nlkfw` CLI & Cross-Compile Gate

**Files:**
- Create: `e:\nlkfw\cmd\nlkfw-swap\main.go`
- Create: `e:\nlkfw\cmd\nlkfw\main.go`
- Test: `e:\nlkfw\cmd\nlkfw-swap\swap_test.go`

**Interfaces:**
- Consumes: `internal/policy`, `internal/audit`, `internal/store`, `internal/updater`, `internal/whitelist`, `internal/firewall`
- Produces:
  - `swap.Execute(opts SwapOptions) error` (exported helper tested directly in `swap_test.go`: verifies SHA-256 of staged binary, renames live binary to `.prev` for Windows-safe locked-file handling, installs staged binary, runs health probe with timeout, rolls back `.prev` -> live binary on failure or crash)
  - `nlkfw` M1 CLI commands: `version`, `config validate`, `config explain`, `config diff`, `import csf`, `audit verify`, `update status`, `update verify` (supports `--config`, `--json`)

- [ ] **Step 1: Write failing tests in `e:\nlkfw\cmd\nlkfw-swap\swap_test.go`**

Pin:
- Successful swap moves old binary to `.prev`, installs new binary, and returns `nil` when `HealthCheck` returns `nil`.
- Failing `HealthCheck` (or non-zero exit) automatically restores `.prev` byte-for-byte back to the target path and returns an error.
- Mismatched SHA-256 aborts **before** touching the live binary.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./cmd/nlkfw-swap/... -v`
Expected: FAIL.

- [ ] **Step 3: Implement `cmd/nlkfw-swap/main.go` and `cmd/nlkfw/main.go`**

Keep `cmd/nlkfw-swap` tiny with zero network code — purely local SHA-256 verify, PID wait (with timeout), rename-aside `.prev`, swap, health-check wait, and automatic rollback.

- [ ] **Step 4: Run full test suite + cross-compile all 3 targets**

Run:
```powershell
go test -race ./...
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"; go build -trimpath -o dist/nlkfw-linux-amd64 ./cmd/nlkfw
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="arm64"; go build -trimpath -o dist/nlkfw-linux-arm64 ./cmd/nlkfw
$env:CGO_ENABLED="0"; $env:GOOS="windows"; $env:GOARCH="amd64"; go build -trimpath -o dist/nlkfw-windows-amd64.exe ./cmd/nlkfw
$env:CGO_ENABLED="0"; $env:GOOS="windows"; $env:GOARCH="amd64"; go build -trimpath -o dist/nlkfw-swap.exe ./cmd/nlkfw-swap
$env:CGO_ENABLED="0"; $env:GOOS="windows"; $env:GOARCH="amd64"; go build -trimpath -o dist/nlkfw-sign.exe ./cmd/nlkfw-sign
```
Expected: ALL tests PASS and all 5 binaries build with exit code 0. (Add `dist/` to `.gitignore`.)

- [ ] **Step 5: Commit**

```powershell
git add cmd/nlkfw-swap/ cmd/nlkfw/ .gitignore
git commit -m "feat(cli): add crash-safe nlkfw-swap helper and M1 nlkfw CLI"
```

---

## Self-Review Summary

- **Spec coverage (M1):** Apache-2.0 license, Go 1.26+ `CGO_ENABLED=0`, `pkg/protocol`, `WhitelistGuard` (incl. IPv4-mapped IPv6, `fail-closed`, `last-known-good`, policy-change active-session guard), hash-chained `audit`, atomic `store`, structured YAML + profile inheritance + `validate`/`explain`/`diff` + `import csf`, `SafeDriver` + FIFO queue, canonical JSON + M-of-N Ed25519 + `root.json` rotation + `nlkfw-sign` air-gapped CLI, dual-channel verifier (`first_seen_at` soak, emergency bypass `N-of-N`, deny-only RE2 feed with `DisallowUnknownFields()` and delta cap), `nlkfw-swap`, M1 `nlkfw` CLI, 3-target cross-compile.
- **Type consistency:** Checked `protocol.Direction`, `protocol.BanRequest`, `protocol.FeedSignatureRule`, `whitelist.Guard`, `updater.TrustRoot`, `updater.Signature`, `firewall.Driver` across Tasks 1–9.
- **Review Focus:** All 5 uncovered failure modes have pinned tests inside their owning tasks (Tasks 2, 5, 7, 8).
- **Deferred cleanly to M2/M3/M4 plans:** OS-specific Linux `nftables`/`csf_coexist`/`k8s_safe` drivers, correlation engine, Windows WFP/`1149`/SCM drivers, remote TLS API/MCP.
