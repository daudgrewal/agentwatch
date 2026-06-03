"""Fire-and-forget transport to POST /v1/events. NEVER blocks the agent.

CONTRACT.md s0 (prime directive) + s5.2. One POST = one event envelope. We do
not read the response, do not retry, and swallow every error. The capture path
must never depend on the server being up, fast, or even reachable.

We use stdlib ``urllib`` only (no third-party deps) so the shim runs in any
Python 3.11+ the agent happens to have. The POST runs in a daemon thread with a
short timeout so the hook returns immediately and the process can exit 0 even if
the request is still in flight.
"""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from typing import Any

# Short timeout: the capture path must not hang. If the server is slow, we drop.
_POST_TIMEOUT_SECONDS = 3.0

# Bounded linger: after starting the POST thread we briefly join it so the
# socket write can flush before a fast-exiting hook process tears the
# interpreter down (daemon threads are killed at exit). Capped small so the hook
# still returns effectively immediately and NEVER hangs the agent. Tunable via
# AGENTWATCH_CAPTURE_LINGER (seconds); set to "0" to fully detach.
_LINGER_SECONDS = 2.0


def build_envelope(
    *,
    session_id: str,
    vendor: str,
    machine_id: str,
    cwd: str,
    event: dict[str, Any],
    user_email: str | None = None,
) -> dict[str, Any]:
    """Assemble the POST /v1/events envelope (CONTRACT.md s2.2). `org_id` is
    NEVER included — the server derives it from the API key."""
    envelope: dict[str, Any] = {
        "session_id": session_id or "unknown",
        "vendor": vendor,
        "machine_id": machine_id,
        "cwd": cwd or "",
        "event": event,
    }
    if user_email:
        envelope["user_email"] = user_email
    return envelope


def _do_post(url: str, api_key: str, payload: bytes) -> None:
    """Single best-effort POST. Any failure is swallowed."""
    try:
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {api_key}",
                "user-agent": "agentwatch-capture/1.0",
            },
        )
        # We do not inspect the response body; capture clients ignore it.
        with urllib.request.urlopen(req, timeout=_POST_TIMEOUT_SECONDS):
            pass
    except Exception:
        # Fire-and-forget: network down, 4xx, 5xx, DNS — all ignored.
        pass


def post_event(envelope: dict[str, Any], *, block: bool = False) -> None:
    """POST one envelope to ``$AGENTWATCH_INGEST_URL/v1/events`` with Bearer
    ``$AGENTWATCH_API_KEY``. Non-blocking by default (daemon thread). NEVER
    raises — returns silently if config is missing or anything fails.

    `block=True` is used only by tests / CI tooling that wants to await the POST;
    the agent hook path always uses the default non-blocking mode.
    """
    try:
        base = os.environ.get("AGENTWATCH_INGEST_URL", "").strip()
        api_key = os.environ.get("AGENTWATCH_API_KEY", "").strip()
        if not base or not api_key:
            return  # not configured — silently no-op, never block the agent
        url = base.rstrip("/") + "/v1/events"
        payload = json.dumps(envelope).encode("utf-8")
    except Exception:
        return

    if block:
        _do_post(url, api_key, payload)
        return

    try:
        t = threading.Thread(
            target=_do_post, args=(url, api_key, payload), daemon=True
        )
        t.start()
        # Give the request a brief, bounded window to flush before the hook
        # process exits (daemon threads die at interpreter shutdown). This is
        # NOT a wait for the response — it caps at min(linger, post timeout) and
        # then returns regardless, so the agent is never held up.
        try:
            linger = float(os.environ.get("AGENTWATCH_CAPTURE_LINGER", _LINGER_SECONDS))
        except (TypeError, ValueError):
            linger = _LINGER_SECONDS
        if linger > 0:
            t.join(timeout=min(linger, _POST_TIMEOUT_SECONDS))
    except Exception:
        # Even thread creation failing must not bubble up into the agent.
        pass
