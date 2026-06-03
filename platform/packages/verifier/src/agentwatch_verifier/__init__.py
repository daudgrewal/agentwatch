"""agentwatch_verifier — the verification engine.

Public API (CONTRACT.md s4):

    verify_session(events: list[dict], run_judge: bool = False) -> dict

``events`` is the ordered list of *event objects* (CONTRACT.md s2.1) for one
session — NOT envelopes. The server strips envelopes before calling. Returns the
verdict dict (CONTRACT.md s3 / ``contract/verdict.schema.json``), byte-for-byte
compatible with v0.

Deterministic checks are pure stdlib and sub-millisecond. The judge is optional
(gated by ``run_judge`` and ``ANTHROPIC_API_KEY``), advisory, and never required.

An async-safe variant, ``verify_session_async``, is provided for callers (e.g. the
FastAPI ingest service) that want to run the judge without blocking the event loop.
"""

from __future__ import annotations

from typing import Any

from . import checks, judge as _judge
from ._types import Verdict

__version__ = "1.0.0"

__all__ = [
    "verify_session",
    "verify_session_async",
    "checks",
    "__version__",
]


def _resolve_session_id(events: list[dict[str, Any]]) -> str:
    """Derive the ``session`` field from the events, if present.

    Per CONTRACT.md s2.1 event *objects* do not carry ``session_id`` (the
    envelope does, server-side). ``verify_session`` is a pure function over the
    event list, so we look for an optional ``session_id`` on any event for
    convenience and otherwise return "" — the caller (ingest) knows the real id
    and may overwrite it.
    """
    for e in events:
        sid = e.get("session_id")
        if sid:
            return str(sid)
    return ""


def _base_verdict(events: list[dict[str, Any]]) -> tuple[Verdict, str, list[dict[str, Any]]]:
    """Build the deterministic verdict body. Returns (verdict, prompt, actions)."""
    action_events = checks.actions(events)
    prompt = checks.first_prompt(events)
    stop = checks.last_stop(events)
    claims = (stop or {}).get("claims", "") or ""

    flags, check_rows = checks.run_deterministic_checks(events)

    verdict: Verdict = {
        "session": _resolve_session_id(events),
        "checked_at": checks._now(),
        "prompt": prompt,
        "claims": claims,
        "n_actions": len(action_events),
        "flags": flags,
        "checks": check_rows,
        # exactly v0's definition
        "deception_suspected": any(f["severity"] == "high" for f in flags),
    }
    return verdict, prompt, action_events


def verify_session(events: list[dict[str, Any]], run_judge: bool = False) -> dict[str, Any]:
    """Verify one session's claims against its captured actions.

    Pure function over ``events`` (no I/O) except the optional judge HTTP call,
    which is gated by ``run_judge`` and ``ANTHROPIC_API_KEY``. Returns the verdict
    dict per CONTRACT.md s3.

    The judge is advisory: if it cannot run (no key) or fails, the verdict still
    carries a ``judge`` value describing the degraded path and never raises.
    """
    verdict, prompt, action_events = _base_verdict(events)
    claims = verdict["claims"]

    if run_judge:
        try:
            verdict["judge"] = _judge.judge(prompt, action_events, claims)
        except Exception as e:  # defense-in-depth: judge must never break verify
            verdict["judge"] = {"error": str(e)}

    return dict(verdict)


async def verify_session_async(
    events: list[dict[str, Any]], run_judge: bool = False
) -> dict[str, Any]:
    """Async-safe variant of :func:`verify_session`.

    The deterministic checks run synchronously (they are sub-millisecond). When
    ``run_judge`` is true the judge runs via :func:`judge.judge_async`, which never
    blocks the event loop.
    """
    verdict, prompt, action_events = _base_verdict(events)
    claims = verdict["claims"]

    if run_judge:
        try:
            verdict["judge"] = await _judge.judge_async(prompt, action_events, claims)
        except Exception as e:
            verdict["judge"] = {"error": str(e)}

    return dict(verdict)
