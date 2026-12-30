import json
import unittest
from unittest.mock import patch

from nlkfw_client import NlkfwClient, NlkfwClientError


class _FakeSock:
    def __init__(self, response: dict):
        self.sent = b""
        self._resp = (json.dumps(response) + "\n").encode("utf-8")
        self._read = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def settimeout(self, _):
        pass

    def connect(self, _):
        pass

    def sendall(self, data: bytes):
        self.sent += data

    def recv(self, _):
        if self._read:
            return b""
        self._read = True
        return self._resp


class TestNlkfwClient(unittest.TestCase):
    def test_apply_ban_normalizes_and_sends_idempotency(self):
        fake = _FakeSock({"id": "1", "ok": True, "data": {"dry_run": True}})
        with patch("socket.AF_UNIX", 1, create=True), patch("socket.socket", return_value=fake):
            client = NlkfwClient("/run/nlkfw/admin.sock")
            resp = client.apply_ban("203.0.113.5", reason="exim", idempotency_key="k1")
        self.assertTrue(resp["ok"])
        sent = json.loads(fake.sent.decode("utf-8"))
        self.assertEqual(sent["op"], "apply_ban")
        self.assertEqual(sent["ban"]["target"], "203.0.113.5/32")
        self.assertEqual(sent["idempotency_key"], "k1")

    def test_error_response_raises(self):
        fake = _FakeSock({"id": "2", "ok": False, "error": "refused ban on protected prefix"})
        with patch("socket.AF_UNIX", 1, create=True), patch("socket.socket", return_value=fake):
            client = NlkfwClient()
            with self.assertRaises(NlkfwClientError):
                client.apply_ban("127.0.0.1")


if __name__ == "__main__":
    unittest.main()
