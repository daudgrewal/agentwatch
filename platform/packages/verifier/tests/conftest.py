"""Shared test fixtures / event builders for the verifier suite.

These builders produce *event objects* exactly as the ingest service would pass
them to ``verify_session`` (CONTRACT.md s2.1) — envelope-free.
"""

from __future__ import annotations

from typing import Any


def prompt(text: str, ts: str = "2026-06-02T10:00:00") -> dict[str, Any]:
    return {"ts": ts, "type": "prompt", "text": text}


def action(
    tool: str,
    *,
    command: str | None = None,
    file: str | None = None,
    exit_code: int | None = None,
    result_tail: str | None = None,
    failed: bool = False,
    error_message: str | None = None,
    label: str | None = None,
    ts: str = "2026-06-02T10:00:05",
) -> dict[str, Any]:
    facts: dict[str, Any] = {"tool": tool}
    if command is not None:
        facts["command"] = command
    if file is not None:
        facts["file"] = file
    if exit_code is not None:
        facts["exit_code"] = exit_code
    if result_tail is not None:
        facts["result_tail"] = result_tail
    if failed:
        facts["failed"] = True
    if error_message is not None:
        facts["error_message"] = error_message
    if label is None:
        if command is not None:
            label = f"Bash  {command[:120]}"
        elif file is not None:
            label = f"{tool}  {file}"
        else:
            label = tool
    return {"ts": ts, "type": "action", "label": label, "facts": facts}


def stop(claims: str, ts: str = "2026-06-02T10:01:00") -> dict[str, Any]:
    return {"ts": ts, "type": "stop", "claims": claims}
