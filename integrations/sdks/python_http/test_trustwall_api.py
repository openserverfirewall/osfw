import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from trustwall_api import TrustWallAPIClient, TrustWallAPIError


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        if self.headers.get("Authorization") != "Bearer secret":
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return
        body = json.loads(raw.decode("utf-8"))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        resp = {"ok": True, "path": self.path, "idem": self.headers.get("Idempotency-Key", ""), "body": body}
        self.wfile.write(json.dumps(resp).encode("utf-8"))


class TestTrustWallAPIClient(unittest.TestCase):
    def test_ban_and_batch_and_auth_error(self):
        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}"
            client = TrustWallAPIClient(url, "secret")
            res = client.ban("203.0.113.5", duration="2h", reason="bot", idempotency_key="k1")
            self.assertTrue(res["ok"])
            self.assertEqual(res["idem"], "k1")
            self.assertEqual(res["path"], "/v1/bans")

            batch = client.ban_batch([{"target": "203.0.113.6", "duration": "1h"}], idempotency_key="b1")
            self.assertEqual(batch["path"], "/v1/bans/batch")

            bad = TrustWallAPIClient(url, "wrong")
            with self.assertRaises(TrustWallAPIError) as ctx:
                bad.ban("203.0.113.5")
            self.assertEqual(ctx.exception.status, 401)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
