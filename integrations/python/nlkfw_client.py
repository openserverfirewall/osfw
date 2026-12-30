"""Drop-in stdlib Python client for nlkfw framed JSONL IPC.

Designed for nlkAi Security Auditor (`NlkfwRunner`) and EmailYZ (`maildir_handler.py`)
without introducing external dependencies.
"""

from __future__ import annotations

import json
import socket
import uuid
from typing import Any, Dict, Optional


class NlkfwClientError(RuntimeError):
    """Raised when nlkfw IPC returns an error or transport failure."""


class NlkfwClient:
    """Thread-safe framed JSONL client for nlkfw's Unix Domain Socket IPC."""

    def __init__(self, socket_path: str = "/run/nlkfw/admin.sock", timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def _send(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        req_id = payload.setdefault("id", uuid.uuid4().hex[:12])
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise NlkfwClientError("Unix domain sockets (AF_UNIX) are not supported on this platform")
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            sock.sendall(raw)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        if not buf:
            raise NlkfwClientError(f"empty IPC response for request {req_id}")
        resp = json.loads(buf.decode("utf-8"))
        if not resp.get("ok"):
            raise NlkfwClientError(resp.get("error") or "unknown nlkfw IPC error")
        return resp

    def submit_event(
        self,
        source_ip: str,
        service: str,
        event_type: str,
        severity: int = 20,
        raw_line: str = "",
        fields: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        return self._send({
            "op": "submit_event",
            "event": {
                "source_ip": source_ip,
                "service": service,
                "event_type": event_type,
                "severity": int(severity),
                "raw_line": raw_line,
                "fields": fields or {},
            },
        })

    def apply_ban(
        self,
        target: str,
        duration_ns: int = 3600 * 1_000_000_000,
        direction: str = "both",
        reason: str = "nlkai",
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if "/" not in target:
            target = f"{target}/128" if ":" in target else f"{target}/32"
        payload: Dict[str, Any] = {
            "op": "apply_ban",
            "ban": {
                "target": target,
                "direction": direction,
                "duration": int(duration_ns),
                "reason": reason,
                "source": "python_client",
            },
        }
        if idempotency_key:
            payload["idempotency_key"] = idempotency_key
        return self._send(payload)

    def remove_ban(self, target: str) -> Dict[str, Any]:
        return self._send({"op": "remove_ban", "target": target})

    def status(self) -> Dict[str, Any]:
        return self._send({"op": "status"})
