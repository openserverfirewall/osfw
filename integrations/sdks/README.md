# Open Server Firewall (OSFW) — Client SDKs & Integration Guide

> **Security Rule (Zero-Trust Client Integration)**
> Never put an OSFW Bearer token inside browser JavaScript, mobile apps, or public repos.
> Always route requests through your backend:
> `Browser -> Your SaaS Backend (auth + rate limit) -> OSFW TLS 1.3+ API (allowed_ips + scoped token)`

## OpenAPI 3.1 Contract
- Live spec: `https://openserverfirewall.com/openapi.yaml`
- Repo file: [`docs/openapi.yaml`](../../docs/openapi.yaml)

## Available Zero-Dependency SDKs

| Language | Client | Example | Notes |
|---|---|---|---|
| **Node.js 18+ / TS** | [`node/trustwall.mjs`](node/trustwall.mjs) | [`node/express_example.mjs`](node/express_example.mjs) | Includes TypeScript types (`trustwall.d.ts`) and `node --test` suite |
| **PHP 8.1+** | [`php/TrustWallClient.php`](php/TrustWallClient.php) | [`php/laravel_example.php`](php/laravel_example.php) | Strict TLS verification (`CURLOPT_SSL_VERIFYPEER=true`) |
| **Python 3.9+ (HTTPS)** | [`python_http/trustwall_api.py`](python_http/trustwall_api.py) | [`python_http/fastapi_example.py`](python_http/fastapi_example.py) | Stdlib `urllib`, zero pip dependencies |
| **Python (Local IPC)** | [`python/nlkfw_client.py`](python/nlkfw_client.py) | — | Unix socket / Named Pipe local daemon client |

## Quick cURL Examples

```bash
export OSFW_API_URL="https://fw.example.com:9443"
export OSFW_BAN_TOKEN="your-scoped-ban-token"

# Status (recon fields redacted unless admin scope)
curl -sS -H "Authorization: Bearer $OSFW_BAN_TOKEN" "$OSFW_API_URL/v1/status"

# Single idempotent ban (WhitelistGuard-checked)
curl -sS -X POST "$OSFW_API_URL/v1/bans" \
  -H "Authorization: Bearer $OSFW_BAN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: req-42" \
  -d '{"target":"203.0.113.5","direction":"both","duration":"2h","reason":"credential stuffing"}'

# Batch ban (1..100 targets)
curl -sS -X POST "$OSFW_API_URL/v1/bans/batch" \
  -H "Authorization: Bearer $OSFW_BAN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: batch-42" \
  -d '{"bans":[{"target":"203.0.113.5","duration":"2h","reason":"abuse"}]}'

# Explain correlation score & whitelist status
curl -sS -H "Authorization: Bearer $OSFW_BAN_TOKEN" "$OSFW_API_URL/v1/explain?ip=203.0.113.5"

# Remove ban
curl -sS -X DELETE -H "Authorization: Bearer $OSFW_BAN_TOKEN" "$OSFW_API_URL/v1/bans?target=203.0.113.5"
```

## Token Scope Matrix

| Scope | Allowed Endpoints |
|---|---|
| `read` | `GET /v1/status` (redacted), `GET /v1/bans`, `GET /v1/explain`, `GET /metrics` |
| `ban` | `POST /v1/bans`, `POST /v1/bans/batch`, `DELETE /v1/bans`, `POST /v1/events` |
| `admin` | Full `/v1/status` recon fields, `POST /v1/confirm` (dead-man's switch) |
