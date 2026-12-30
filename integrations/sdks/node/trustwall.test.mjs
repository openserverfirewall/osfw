import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { TrustWallClient } from "./trustwall.mjs";

test("TrustWallClient ban, batch, explainIP and unban round-trip", async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      seen.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        idem: req.headers["idempotency-key"],
        body: raw ? JSON.parse(raw) : null,
      });
      res.setHeader("Content-Type", "application/json");
      if (req.headers.authorization !== "Bearer test-token") {
        res.statusCode = 401;
        res.end(JSON.stringify({ ok: false, error: "unauthorized" }));
        return;
      }
      res.statusCode = 200;
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const client = new TrustWallClient({
    baseUrl: `http://127.0.0.1:${port}`,
    token: "test-token",
    timeoutMs: 3000,
  });

  try {
    const b = await client.ban("203.0.113.5", {
      duration: "2h",
      reason: "brute",
      idempotencyKey: "req-1",
    });
    assert.equal(b.ok, true);

    await client.banBatch(
      [{ target: "198.51.100.9", duration: "1h", reason: "bola" }],
      "batch-1"
    );
    await client.explainIP("203.0.113.5");
    await client.unban("203.0.113.5");

    assert.equal(seen.length, 4);
    assert.equal(seen[0].idem, "req-1");
    assert.equal(seen[0].body.target, "203.0.113.5");
    assert.equal(seen[1].url, "/v1/bans/batch");
    assert.equal(seen[1].idem, "batch-1");
    assert.equal(seen[2].url, "/v1/explain?ip=203.0.113.5");
    assert.equal(seen[3].method, "DELETE");
  } finally {
    server.close();
  }
});
