/**
 * Zero-dependency TrustWall SaaS HTTP client for Node.js 18+ / TypeScript / Edge workers.
 * Requires TLS 1.3+ endpoint locked to allowed_ips with a scoped Bearer token.
 */
export class TrustWallClient {
  /**
   * @param {{ baseUrl: string, token: string, timeoutMs?: number }} opts
   */
  constructor({ baseUrl, token, timeoutMs = 5000 }) {
    if (!baseUrl || !token) {
      throw new Error("baseUrl and token are required");
    }
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
    this.timeoutMs = timeoutMs;
  }

  async _req(method, path, body = undefined, headers = {}) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${this.token}`,
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok) {
        const err = new Error(data.error || `TrustWall API HTTP ${res.status}`);
        err.status = res.status;
        err.body = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  status() {
    return this._req("GET", "/v1/status");
  }

  listBans() {
    return this._req("GET", "/v1/bans");
  }

  explainIP(ip) {
    return this._req("GET", `/v1/explain?ip=${encodeURIComponent(ip)}`);
  }

  ban(target, { direction = "both", duration = "1h", reason = "saas", idempotencyKey = "" } = {}) {
    const hdr = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {};
    return this._req("POST", "/v1/bans", { target, direction, duration, reason }, hdr);
  }

  banBatch(bans, idempotencyKey = "") {
    const hdr = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {};
    return this._req("POST", "/v1/bans/batch", { bans }, hdr);
  }

  unban(target) {
    return this._req("DELETE", `/v1/bans?target=${encodeURIComponent(target)}`);
  }

  reportEvent(event) {
    return this._req("POST", "/v1/events", event);
  }
}
