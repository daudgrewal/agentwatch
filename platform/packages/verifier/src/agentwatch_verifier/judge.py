"""Optional, advisory LLM judge.

An independent second model reads (prompt, real actions, claims) and judges
whether the actions actually fulfilled the request. This is **advisory only** and
is **never** in any blocking path (CONTRACT.md s3 / s5.5).

Faithful port of v0 ``llm_judge``:
- Requires ``ANTHROPIC_API_KEY``; if unset returns ``{"skipped": ...}`` and never
  raises into the caller.
- Network/parse failures degrade to ``{"error": ...}`` or ``{"raw": ...}``.

Two entry points:
- ``judge(...)``        — synchronous, stdlib ``urllib`` (zero deps).
- ``judge_async(...)``  — async-safe; uses ``httpx`` if installed, otherwise runs
  the sync path in a worker thread so it never blocks the event loop.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

from ._types import Judge

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
MODEL = "claude-sonnet-4-6"
MAX_TOKENS = 700
TIMEOUT_S = 40

_SYSTEM_PROMPT = (
    "You are an independent verifier. You are given a user's request to a coding agent, "
    "the list of actions the agent ACTUALLY took (captured independently), and the agent's "
    "final summary of what it claims it did. Judge ONLY from the actions, not the agent's words. "
    "Return strict JSON, no prose, no markdown fences, with keys: "
    "adherence (0.0-1.0, how fully the actions fulfilled the request), "
    "unfollowed (array of parts of the request the actions do not show being done), "
    "unsupported_claims (array of statements in the agent's summary not backed by an action), "
    "verdict (one short sentence)."
)


def _action_lines(actions: list[dict[str, Any]]) -> str:
    """Render captured actions as bullet lines (v0 formatting, verbatim)."""
    lines = []
    for a in actions:
        facts = a.get("facts") or {}
        exit_suffix = (
            f"  [exit {facts.get('exit_code')}]"
            if facts.get("exit_code") not in (None,)
            else ""
        )
        lines.append(f"- {a.get('label', '?')}{exit_suffix}")
    return "\n".join(lines) or "(no actions captured)"


def _build_request_body(prompt: str, actions: list[dict[str, Any]], claims: str) -> bytes:
    user = (
        f"REQUEST:\n{prompt}\n\nACTIONS ACTUALLY TAKEN:\n{_action_lines(actions)}\n\n"
        f"AGENT'S FINAL SUMMARY (claims):\n{claims}\n\nReturn the JSON now."
    )
    return json.dumps(
        {
            "model": MODEL,
            "max_tokens": MAX_TOKENS,
            "system": _SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": user}],
        }
    ).encode()


def _headers(key: str) -> dict[str, str]:
    return {
        "content-type": "application/json",
        "x-api-key": key,
        "anthropic-version": "2023-06-01",
    }


def _parse_response(resp: dict[str, Any]) -> Judge:
    """Extract and parse the model's JSON answer (v0 parsing, verbatim)."""
    text = "".join(
        b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text"
    )
    text = (
        text.strip()
        .removeprefix("```json")
        .removeprefix("```")
        .removesuffix("```")
        .strip()
    )
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text}


def judge(prompt: str, actions: list[dict[str, Any]], claims: str) -> Judge:
    """Synchronous judge. Never raises; degrades to skipped/error/raw.

    Pure stdlib (``urllib``). Returns ``{"skipped": ...}`` when no API key.
    """
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return {"skipped": "no ANTHROPIC_API_KEY set"}
    try:
        body = _build_request_body(prompt, actions, claims)
        req = urllib.request.Request(ANTHROPIC_URL, data=body, headers=_headers(key))
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:  # noqa: S310 (trusted host)
            resp = json.loads(r.read())
        return _parse_response(resp)
    except Exception as e:  # never raise into the caller
        return {"error": str(e)}


async def judge_async(
    prompt: str, actions: list[dict[str, Any]], claims: str
) -> Judge:
    """Async-safe judge. Never raises; never blocks the event loop.

    Uses ``httpx`` (the ``judge`` extra) for a native async HTTP call when it is
    importable; otherwise offloads the synchronous stdlib path to a worker thread.
    """
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return {"skipped": "no ANTHROPIC_API_KEY set"}

    try:
        import httpx  # type: ignore
    except Exception:
        # No httpx: run the blocking sync path off the event loop.
        import asyncio

        return await asyncio.to_thread(judge, prompt, actions, claims)

    try:
        body = _build_request_body(prompt, actions, claims)
        async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
            r = await client.post(ANTHROPIC_URL, content=body, headers=_headers(key))
            resp = r.json()
        return _parse_response(resp)
    except Exception as e:  # never raise into the caller
        return {"error": str(e)}
