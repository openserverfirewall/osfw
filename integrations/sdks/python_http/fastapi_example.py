"""Open Server Firewall (OSFW) — FastAPI / Django / Worker Client Integration Example.

Security rule: keep OSFW_BAN_TOKEN strictly on the backend server (never in frontend JS).
"""

from __future__ import annotations

import os
from typing import Dict, List

from trustwall_api import TrustWallAPIClient, TrustWallAPIError


def build_client() -> TrustWallAPIClient:
    return TrustWallAPIClient(
        base_url=os.environ.get("OSFW_API_URL", "https://127.0.0.1:9443"),
        token=os.environ["OSFW_BAN_TOKEN"],
        timeout=3.0,
    )


def ban_abusers_fail_open(targets: List[Dict[str, str]], batch_id: str) -> dict:
    """Apply a batch of up to 100 WhitelistGuard-checked bans idempotently."""
    client = build_client()
    try:
        return client.ban_batch(targets, idempotency_key=f"py-batch-{batch_id}")
    except TrustWallAPIError as exc:
        # 403/409 means WhitelistGuard protected an admin/active SSH IP.
        return {"ok": False, "status": exc.status, "error": str(exc)}
    except Exception as exc:  # pragma: no cover - network fail-open
        return {"ok": False, "error": str(exc)}


if __name__ == "__main__":
    print(
        ban_abusers_fail_open(
            [{"target": "203.0.113.5", "duration": "2h", "reason": "api abuse"}],
            batch_id="demo-1",
        )
    )
