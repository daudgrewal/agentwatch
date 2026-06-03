"""Map raw vendor tool calls to canonical events. Mirrors v0 `summarize_action`.

This is the conceptual reuse of v0's `summarize_action`: collapse one tool call
into a human-readable `label` plus a structured `facts` dict that the verifier
can later check claims against. The difference from v0 is that redaction
(`redact.redact_facts`) is applied here so only structural metadata is produced
in the first place.
"""

from __future__ import annotations

import hashlib
import socket
import uuid
from typing import Any

from .redact import redact_facts, RESULT_TAIL_MAX


def _first(d: Any, *keys: str, default: Any = None) -> Any:
    """First present, non-empty key from `d`. Defensive against snake/camelCase
    drift between vendor / agent versions (mirrors v0 `first`)."""
    if isinstance(d, dict):
        for k in keys:
            if d.get(k) not in (None, ""):
                return d[k]
    return default


def summarize_action(
    tool_name: str,
    tool_input: Any,
    tool_result: Any,
    *,
    failed: bool = False,
    error_message: Any = None,
) -> tuple[str, dict[str, Any]]:
    """Compress a tool call into `(label, facts)` — canonical, REDACTED.

    `facts.tool` is always set. `facts.command` is masked, `facts.result_tail`
    capped, and any body-bearing input key is hashed (never transmitted).
    """
    ti = tool_input if isinstance(tool_input, dict) else {}
    facts: dict[str, Any] = {"tool": tool_name or "?"}
    label = tool_name or "?"

    if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = _first(ti, "file_path", "path", "notebook_path", default="?")
        facts["file"] = path
        label = f"{tool_name}  {path}"
    elif tool_name in ("Bash", "BashOutput"):
        cmd = _first(ti, "command", "cmd", default="")
        # Stored raw here; redact_facts() masks it below. Label is built from the
        # MASKED form so even the human-readable line never carries args/secrets.
        facts["command"] = cmd
    elif tool_name == "Read":
        path = _first(ti, "file_path", "path", default="?")
        facts["file"] = path
        label = f"Read  {path}"
    else:
        label = tool_name or "?"

    # Capture an exit signal / output tail from the result (v0 logic).
    res_text = ""
    if isinstance(tool_result, dict):
        res_text = str(
            _first(tool_result, "stdout", "output", "content", "result", default="")
        )
        if "exit_code" in tool_result:
            facts["exit_code"] = tool_result.get("exit_code")
        if _first(tool_result, "is_error", "isError"):
            facts["error"] = True
    elif tool_result is not None:
        res_text = str(tool_result)
    facts["result_tail"] = res_text[-RESULT_TAIL_MAX:]

    facts["failed"] = bool(failed)
    if error_message:
        facts["error_message"] = str(error_message)

    facts = redact_facts(facts)

    # Build the Bash label from the MASKED command so no args leak into `label`.
    if tool_name in ("Bash", "BashOutput"):
        label = f"Bash  {facts.get('command', '')}".rstrip()

    return label, facts


def machine_id() -> str:
    """Stable per-machine hash (CONTRACT.md s2.2). Derived from hostname + MAC.
    Hashed so the raw hostname / MAC never crosses the wire."""
    try:
        host = socket.gethostname()
    except Exception:
        host = ""
    try:
        mac = uuid.getnode()
    except Exception:
        mac = 0
    raw = f"{host}:{mac}".encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(raw).hexdigest()
