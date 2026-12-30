"""Zero-dependency TrustWall SaaS HTTPS client (Python stdlib urllib)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


class TrustWallAPIError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"TrustWall API error ({status}): {message}")
        self.status = status


class TrustWallAPIClient:
    def __init__(self, base_url: str, token: str, timeout: float = 5.0) -> None:
        if not base_url or not token:
            raise ValueError("base_url and token are required")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token}"}
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                msg = json.loads(raw).get("error", raw)
            except Exception:
                msg = raw
            raise TrustWallAPIError(exc.code, msg) from exc

    def status(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/status")

    def list_bans(self) -> Dict[str, Any]:
        return self._request("GET", "/v1/bans")

    def explain_ip(self, ip: str) -> Dict[str, Any]:
        q = urllib.parse.urlencode({"ip": ip})
        return self._request("GET", f"/v1/explain?{q}")

    def ban(
        self,
        target: str,
        duration: str = "1h",
        direction: str = "both",
        reason: str = "saas",
        idempotency_key: str = "",
    ) -> Dict[str, Any]:
        hdr = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        return self._request(
            "POST",
            "/v1/bans",
            {"target": target, "direction": direction, "duration": duration, "reason": reason},
            hdr,
        )

    def ban_batch(self, bans: List[Dict[str, str]], idempotency_key: str = "") -> Dict[str, Any]:
        hdr = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        return self._request("POST", "/v1/bans/batch", {"bans": bans}, hdr)

    def unban(self, target: str) -> Dict[str, Any]:
        q = urllib.parse.urlencode({"target": target})
        return self._request("DELETE", f"/v1/bans?{q}")

    def report_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", "/v1/events", event)
