# nlkfw M4 — TLS REST/MCP API, Windows Canlı Çalışma Katmanı, Entegrasyon & v0.1.0 Yayın Hazırlığı Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete `nlkfw` **v0.1.0** release readiness: add the **disabled-by-default TLS 1.3+ IP-locked REST JSON + Streamable HTTP MCP API** with scoped Bearer tokens (`read`, `ban`, `admin`), finish **Linux `SIGHUP` reload + `recover --flush-own` + IIS `#Fields:` + `osdetect` polish**, add **Windows Service (SCM) & live Event Log/Named Pipe adapters** behind clean build-tagged interfaces, ship drop-in **Python integration adapters** for `nlkAi Security Auditor` & `EmailYZ` (without mutating those repos), publish **`docs/threat-model.md`**, **`docs/migration-from-csf.md`**, **`.github/workflows/ci.yml`** (with Linux `go test -race` and `nft -c -f -` check), and restore the complete verbatim **Apache-2.0 `LICENSE`**.

**Architecture:** All HTTP/MCP auth, RBAC scoping, IIS `#Fields:` parsing, and Python client logic stay strictly portable and unit-tested with zero new third-party Go dependencies (`CGO_ENABLED=0`). Platform-specific Windows SCM / Named Pipe / Event Log bindings stay isolated behind `//go:build windows` files implementing clean interfaces.

**Tech Stack:** Go 1.26.1 (`crypto/tls`, `crypto/subtle`, `net/http`, `encoding/json`), Python 3 stdlib (`integrations/python/nlkfw_client.py` + `pytest`/`unittest`), GitHub Actions YAML, existing M1–M3 packages.

**Spec:** [2026-12-30-nlkfw-cross-platform-firewall-design.md](file:///e:/nlkfw/docs/superpowers/specs/2026-12-30-nlkfw-cross-platform-firewall-design.md)

## Global Constraints

- License: Verbatim **Apache License 2.0** (`LICENSE`, zero placeholders). Clean-room only.
- Build: `CGO_ENABLED=0 -trimpath` across `linux/amd64`, `linux/arm64`, `windows/amd64`.
- Remote API defaults: **`api.enabled: false`**; when enabled: **TLS 1.3 minimum**, operator-supplied certs only (no ACME/self-signed generator), **direct TCP socket peer IP** allowlist (`X-Forwarded-For` NEVER trusted for API auth!), constant-time SHA-256 Bearer token check with explicit scope (`read`, `ban`, `admin`), and `admin` policy mutations MUST arm the persistent dead-man's switch.
- Do NOT modify `e:\firewall` or `e:\emailyz` directly; ship drop-in client adapter inside `e:\nlkfw\integrations\python\`.

## Review Focus

1. **Spoofed `X-Forwarded-For` on Remote API/MCP:** Requests from a disallowed socket peer IP carrying `X-Forwarded-For: <allowed-ip>` MUST be rejected with `403 Forbidden` (test pinned in Task 1).
2. **Scope escalation & timing side-channel on Bearer tokens:** A `read`-scoped token calling `POST /v1/bans` or MCP `apply_ban` MUST return `403 Forbidden`; invalid/missing token MUST return `401 Unauthorized` using constant-time comparison (test pinned in Task 1).
3. **`api.enabled: true` with weak TLS or missing `allowed_ips`:** Server constructor MUST refuse to start unless TLS 1.3+ cert/key, non-empty `allowed_ips`, and at least one scoped token are supplied (test pinned in Task 1).
4. **Malformed/reordered IIS `#Fields:` header:** `ParseIISHeader` + `ParseIISLineWithFields` must parse real client IPs accurately even when `cs(Referer)` is disabled or columns are reordered, and honor `trustedProxies` when `X-Forwarded-For` is present (test pinned in Task 2).
5. **Reproducible CI & Linux `nft -c -f -` gate:** GitHub Actions must run `go test -race ./...`, compile all 3 platforms with `CGO_ENABLED=0 -trimpath`, emit SHA-256 checksums, and validate `RenderNftRuleset` syntax with real `nft -c -f -` on Linux (pinned in Task 5).

---

## File Map

- `e:\nlkfw\internal\api\auth.go` — IP allowlist middleware (socket peer IP only), constant-time scoped Bearer token validator (`read`, `ban`, `admin`), TLS 1.3+ config builder
- `e:\nlkfw\internal\api\server.go` — REST JSON endpoints (`/v1/status`, `/v1/bans`, `/v1/events`, `/v1/confirm`) + Streamable HTTP MCP JSON-RPC endpoint (`/mcp`: `initialize`, `tools/list`, `tools/call`) delegating directly to `ipc.Handler`
- `e:\nlkfw\internal\api\server_test.go` — Security & functional tests (Review Focus #1, #2, #3)
- `e:\nlkfw\internal\logs\windows\events.go` — Add `ParseIISHeader` & `ParseIISLineWithFields` with `trustedProxies` XFF support (Review Focus #4)
- `e:\nlkfw\internal\osdetect\detect.go` — Tighten Docker `br-<12hex>` regex & `/etc/ufw/ufw.conf` `ENABLED=no` check
- `e:\nlkfw\internal\core\reload.go` — Safe `Reload(next *policy.EffectivePolicy)` updating `dry_run`, whitelist, and correlation knobs without dropping active state
- `e:\nlkfw\internal\core\service_windows.go` & `service_other.go` — Build-tagged Windows SCM service wrapper (`//go:build windows`) + portable stub
- `e:\nlkfw\internal\ipc\pipe_server_windows.go` & `pipe_server_other.go` — Build-tagged Windows Named Pipe server contract referencing `AdminPipeName`/`AdminPipeSDDL`
- `e:\nlkfw\cmd\nlkfw\main.go` — Wire `recover --flush-own`, Linux `SIGHUP` reload, and optional `api` server startup (`api.enabled: true` only)
- `e:\nlkfw\integrations\python\nlkfw_client.py` & `test_nlkfw_client.py` — Drop-in stdlib Python IPC client for `nlkAi Security Auditor` (`NlkfwRunner`) and `EmailYZ`
- `e:\nlkfw\docs\threat-model.md` — Supply-chain, privilege-separation, anti-lockout, and JA4 licensing threat model
- `e:\nlkfw\docs\migration-from-csf.md` — Practical migration guide (AlmaLinux/DirectAdmin/cPanel/Ubuntu/CentOS 7)
- `e:\nlkfw\.github\workflows\ci.yml` — CI pipeline (`go test -race`, `go vet`, `nft -c -f -` check, 3-platform static build + SHA-256)
- `e:\nlkfw\LICENSE` — Complete verbatim official Apache License 2.0 text

---

### Task 1: TLS 1.3+ IP-Locked REST JSON & Streamable HTTP MCP API (`internal/api`)

**Files:**
- Create: `e:\nlkfw\internal\api\auth.go`
- Create: `e:\nlkfw\internal\api\server.go`
- Test: `e:\nlkfw\internal\api\server_test.go`

**Interfaces:**
- Consumes: `internal/ipc.{Handler, Request, Response}`, `net/netip`, `crypto/tls`, `crypto/subtle`, `crypto/sha256`
- Produces:
  - `type Scope string` (`ScopeRead = "read"`, `ScopeBan = "ban"`, `ScopeAdmin = "admin"`)
  - `type TokenEntry struct { Name string; SHA256Hex string; Scopes []Scope }`
  - `type Config struct { Enabled bool; Listen string; TLSCertFile string; TLSKeyFile string; AllowedIPs []netip.Prefix; Tokens []TokenEntry }`
  - `func NewServer(cfg Config, handler ipc.Handler) (*Server, error)` (rejects empty `AllowedIPs`, missing TLS files, or empty `Tokens` when `Enabled: true`)
  - `func (s *Server) Handler() http.Handler`
  - `func (s *Server) TLSConfig() *tls.Config` (`MinVersion: tls.VersionTLS13`)

- [ ] **Step 1: Write failing tests in `internal/api/server_test.go`** pinning Review Focus #1 (spoofed XFF rejected `403`), #2 (`read` token rejected `403` on `/v1/bans` and MCP `apply_ban`; bad token `401`), #3 (`NewServer` refuses missing `AllowedIPs`/`TLS`/tokens), plus valid `GET /v1/status`, `POST /v1/bans`, and MCP `tools/list` + `tools/call` (`status`, `apply_ban`).
- [ ] **Step 2: Run `go test ./internal/api/... -v`** — verify FAIL.
- [ ] **Step 3: Implement `auth.go` and `server.go`.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(api): add TLS 1.3+ IP-locked REST JSON and Streamable HTTP MCP server`.

---

### Task 2: IIS `#Fields:` Parser, `osdetect` Polish, `SIGHUP` Reload & `recover --flush-own`

**Files:**
- Modify: `e:\nlkfw\internal\logs\windows\events.go` (add `ParseIISHeader` + `ParseIISLineWithFields` with `trustedProxies`)
- Modify: `e:\nlkfw\internal\osdetect\detect.go` (strict Docker `br-<12hex>` regex + `/etc/ufw/ufw.conf` `ENABLED=no` check)
- Create: `e:\nlkfw\internal\core\reload.go` (`Reload(eff *policy.EffectivePolicy) error`)
- Modify: `e:\nlkfw\cmd\nlkfw\main.go` (add `recover --flush-own` and `SIGHUP` handler on Linux via build-tagged helper)
- Create: `e:\nlkfw\cmd\nlkfw\signals_linux.go` & `signals_other.go`
- Test: `e:\nlkfw\internal\logs\windows\iis_fields_test.go`
- Test: `e:\nlkfw\internal\core\reload_test.go`

- [ ] **Step 1: Write failing tests** for reordered IIS `#Fields:` (without `cs(Referer)` and with `X-Forwarded-For` from trusted proxy), `br-lan` non-Docker bridge, disabled `ufw.conf`, and `Daemon.Reload` flipping `dry_run` + updating `WhitelistGuard`.
- [ ] **Step 2: Run tests** — verify FAIL.
- [ ] **Step 3: Implement changes.**
- [ ] **Step 4: Run tests** — verify PASS.
- [ ] **Step 5: Commit** `feat(m4): add dynamic IIS fields, osdetect polish, SIGHUP reload, and recover CLI`.

---

### Task 3: Windows Service / Named Pipe Hooks & Drop-In Python Integration Adapter

**Files:**
- Create: `e:\nlkfw\internal\core\service_windows.go` & `service_other.go`
- Create: `e:\nlkfw\integrations\python\nlkfw_client.py`
- Create: `e:\nlkfw\integrations\python\test_nlkfw_client.py`

- [ ] **Step 1: Write Python unit test `integrations/python/test_nlkfw_client.py`** testing `submit_event`, `apply_ban`, `remove_ban`, `status`, idempotency key forwarding, and error handling against a local mock socket/stream.
- [ ] **Step 2: Implement `nlkfw_client.py` (stdlib only, zero external pip deps) and `service_*.go`.**
- [ ] **Step 3: Run `python -m unittest e:\nlkfw\integrations\python\test_nlkfw_client.py` (if Python available) and `go test ./...`.**
- [ ] **Step 4: Commit** `feat(integrations): add drop-in Python IPC client for nlkAi/EmailYZ and Windows service hooks`.

---

### Task 4: Threat Model, CSF Migration Guide, Verbatim Apache-2.0 `LICENSE`, & CI Pipeline

**Files:**
- Modify: `e:\nlkfw\LICENSE` (complete verbatim official Apache License 2.0 text including full Section 8 & Appendix)
- Create: `e:\nlkfw\docs\threat-model.md`
- Create: `e:\nlkfw\docs\migration-from-csf.md`
- Create: `e:\nlkfw\.github\workflows\ci.yml`
- Create: `e:\nlkfw\README.md` (concise open-source landing page: features, OS matrix, quickstart, security model, license)

- [ ] **Step 1: Write `LICENSE` (verbatim Apache-2.0), `docs/threat-model.md`, `docs/migration-from-csf.md`, `README.md`, and `.github/workflows/ci.yml`.**
- [ ] **Step 2: Run full verification:** `go vet ./...`, `go test ./... -count=1`, cross-compile all 9 binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`), verify `git status` is clean (including `docs/`!).
- [ ] **Step 3: Commit** `docs(v0.1.0): add README, threat model, CSF migration guide, CI workflow, and full Apache-2.0 license`.

---

## Self-Review Summary

- **Spec coverage (M4):** TLS 1.3+ IP-locked REST + Streamable HTTP MCP API, `read`/`ban`/`admin` scopes, `SIGHUP` reload, `recover --flush-own`, dynamic IIS `#Fields:` + XFF, `osdetect` refinements, `nlkAi`/`EmailYZ` drop-in Python adapter (leaving `e:\firewall` & `e:\emailyz` untouched), `threat-model.md`, `migration-from-csf.md`, complete verbatim `LICENSE`, Linux CI `-race` + `nft -c -f -` pipeline, `README.md`.
- **Review Focus:** All 5 high-risk cases pinned in Tasks 1, 2, 4.
- **v2 Roadmap (post-`v0.1.0`):** Optional `cilium/ebpf` XDP fast-drop sensor, signed delta community threat-intel hub, live Windows `wevtapi.dll` `EvtSubscribe` + `WFP Fwpm*` backend, hardware/KMS signing plugins for `nlkfw-sign`.
