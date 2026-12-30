/**
 * Open Server Firewall (OSFW) — Express / Fastify / Next.js Route Example.
 *
 * Security rule: NEVER expose OSFW_BAN_TOKEN to browser JavaScript.
 * Browser -> Your SaaS Backend -> OSFW TLS 1.3+ API (locked to allowed_ips).
 */
import crypto from "node:crypto";
import { TrustWallClient as OSFWClient } from "./trustwall.mjs";

const osfw = new OSFWClient({
  baseUrl: process.env.OSFW_API_URL || "https://127.0.0.1:9443",
  token: process.env.OSFW_BAN_TOKEN || "replace-with-scoped-ban-token",
  timeoutMs: 3000,
});

/**
 * Call after a failed login or API abuse event.
 * Fails open so a temporary firewall API outage never takes down user sign-in.
 */
export async function reportAuthFailure({ clientIp, username, failedCount }) {
  try {
    await osfw.reportEvent({
      source: "saas-auth",
      service: "web",
      ip: clientIp,
      severity: failedCount >= 5 ? "high" : "medium",
      message: `failed login (${failedCount}) user=${username}`,
    });

    if (failedCount >= 10) {
      const idemKey = `auth-${crypto.createHash("sha256").update(`${clientIp}:${Math.floor(Date.now() / 600000)}`).digest("hex").slice(0, 16)}`;
      return await osfw.ban(clientIp, {
        duration: "2h",
        direction: "both",
        reason: `credential stuffing (${failedCount} failures)`,
        idempotencyKey: idemKey,
      });
    }
  } catch (err) {
    // 403/409 = WhitelistGuard protected an admin/active SSH IP — safe to ignore.
    console.warn("[osfw] fail-open:", err.status || "net", err.message);
  }
  return null;
}

/**
 * Express middleware example:
 *   app.post("/api/login", async (req, res) => { ... await reportAuthFailure(...); });
 */
export function createExplainHandler(readClient) {
  return async (req, res) => {
    try {
      const ip = String(req.query.ip || req.ip || "");
      const info = await readClient.explainIP(ip);
      res.json({ ok: true, data: info });
    } catch (err) {
      res.status(err.status || 502).json({ ok: false, error: err.message });
    }
  };
}
