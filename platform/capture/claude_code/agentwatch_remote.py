#!/usr/bin/env python3
"""agentwatch remote capture — Claude Code hook entrypoint.

The team/cloud counterpart to v0's local `capture()`. Claude Code pipes each
hook event as JSON on stdin; we map it to a canonical agentwatch event
(CONTRACT.md s2.1), wrap it in the POST envelope (s2.2), redact at source
(s6), and fire it to the ingest API (s5.2) fire-and-forget.

Prime directive (CONTRACT.md s0): this NEVER blocks or slows the agent. It
always exits 0 and swallows every error. Code never leaves the machine — file
bodies are SHA-256 hashed and bash args masked before anything is transmitted.

Hook -> event mapping:
    UserPromptSubmit                     -> prompt
    PostToolUse / PostToolUseFailure     -> action
    Stop / SubagentStop                  -> stop

Usage:
    python3 agentwatch_remote.py install   # write hooks into ~/.claude/settings.json
    python3 agentwatch_remote.py capture   # (called by hooks; reads JSON on stdin)

Environment (CONTRACT.md s7):
    AGENTWATCH_INGEST_URL   base URL of the ingest API (required to transmit)
    AGENTWATCH_API_KEY      org-scoped Bearer token   (required to transmit)
    AGENTWATCH_USER_EMAIL   optional best-effort human identity
If the env is unset, capture silently no-ops (still exits 0).
"""

from __future__ import annotations

import datetime
import json
import os
import sys

# Make the shared package importable whether this file is run directly (as a
# hook command) or imported. The package lives one directory up.
_HERE = os.path.dirname(os.path.abspath(__file__))
_CAPTURE_ROOT = os.path.dirname(_HERE)
if _CAPTURE_ROOT not in sys.path:
    sys.path.insert(0, _CAPTURE_ROOT)

try:
    from agentwatch_capture import (
        summarize_action,
        machine_id,
        build_envelope,
        post_event,
    )
except Exception:
    # If the shared package cannot be imported for any reason, define no-op
    # fallbacks so the hook still exits 0 and never blocks the agent.
    summarize_action = None  # type: ignore
    machine_id = None  # type: ignore
    build_envelope = None  # type: ignore
    post_event = None  # type: ignore

VENDOR = "claude_code"


def _now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def _first(d, *keys, default=None):
    if isinstance(d, dict):
        for k in keys:
            if d.get(k) not in (None, ""):
                return d[k]
    return default


def _user_email() -> str | None:
    val = os.environ.get("AGENTWATCH_USER_EMAIL", "").strip()
    return val or None


def capture() -> None:
    """Read one hook event from stdin, map it, and POST it. Always exits 0."""
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.exit(0)  # malformed input: do nothing, never block the agent

    if post_event is None or build_envelope is None:
        sys.exit(0)  # shared package unavailable; no-op

    try:
        hook = _first(data, "hook_event_name", "hookEventName", default="")
        sid = _first(data, "session_id", "sessionId", default="unknown")
        cwd = _first(data, "cwd", "project_dir", "projectDir", default=os.getcwd())

        event = _build_event(hook, data)
        if event is not None:
            envelope = build_envelope(
                session_id=sid,
                vendor=VENDOR,
                machine_id=machine_id() if machine_id else "unknown",
                cwd=cwd,
                event=event,
                user_email=_user_email(),
            )
            post_event(envelope)  # non-blocking, swallows all errors
    except Exception:
        pass  # never let capture break the agent

    sys.exit(0)


def _build_event(hook: str, data: dict) -> dict | None:
    """Map one Claude Code hook payload to a canonical event object, or None if
    the hook is not one we capture."""
    if hook == "UserPromptSubmit":
        return {
            "ts": _now(),
            "type": "prompt",
            "text": _first(data, "prompt", "user_prompt", default=""),
        }

    if hook in ("PostToolUse", "PostToolUseFailure"):
        tool_name = _first(data, "tool_name", "toolName", default="?")
        tool_input = _first(data, "tool_input", "toolInput", default={})
        tool_result = _first(
            data, "tool_response", "tool_result", "toolResponse", default=None
        )
        failed = hook == "PostToolUseFailure"
        # PostToolUseFailure carries the failure detail in `error`, not result.
        err = _first(data, "error", "errorMessage", default=None)
        if failed and tool_result is None and err is not None:
            tool_result = {"is_error": True, "output": err}
        label, facts = summarize_action(
            tool_name, tool_input, tool_result, failed=failed, error_message=err
        )
        return {"ts": _now(), "type": "action", "label": label, "facts": facts}

    if hook in ("Stop", "SubagentStop"):
        msg = _first(
            data,
            "last_assistant_message",
            "lastAssistantMessage",
            "assistant_message",
            default="",
        )
        if isinstance(msg, dict):
            msg = _first(msg, "text", "content", default=json.dumps(msg))
        return {"ts": _now(), "type": "stop", "claims": msg or ""}

    return None


def install() -> None:
    """Write the agentwatch remote hooks into ~/.claude/settings.json.

    Modeled on v0 `install()`. Every hook calls THIS file's `capture` command.
    All hooks (including Stop) are async — unlike v0, the remote shim never needs
    to block to compute a verdict (the server does that on `stop`), so nothing
    here is synchronous. The capture path stays strictly fire-and-forget.
    """
    home = os.path.expanduser("~")
    settings_path = os.path.join(home, ".claude", "settings.json")
    os.makedirs(os.path.dirname(settings_path), exist_ok=True)

    script = os.path.abspath(__file__)
    cmd = f'python3 "{script}" capture'
    block = {"type": "command", "command": cmd, "async": True}

    hooks_cfg = {
        "UserPromptSubmit": [{"hooks": [block]}],
        "PostToolUse": [{"matcher": "*", "hooks": [block]}],
        # Failed tool calls fire here, not PostToolUse.
        "PostToolUseFailure": [{"matcher": "*", "hooks": [block]}],
        # Async too: the verdict is computed server-side on the `stop` event.
        "Stop": [{"hooks": [block]}],
        "SubagentStop": [{"hooks": [block]}],
    }

    settings: dict = {}
    if os.path.exists(settings_path):
        try:
            with open(settings_path) as f:
                settings = json.load(f)
        except Exception:
            print(
                f"! could not parse {settings_path}; "
                "printing the block for you to merge:"
            )
            print(json.dumps({"hooks": hooks_cfg}, indent=2))
            return

    settings.setdefault("hooks", {})
    for ev, arr in hooks_cfg.items():
        settings["hooks"].setdefault(ev, [])
        existing = json.dumps(settings["hooks"][ev])
        # Avoid duplicate install (match on this file's name).
        if "agentwatch_remote.py" not in existing:
            settings["hooks"][ev].extend(arr)

    with open(settings_path, "w") as f:
        json.dump(settings, f, indent=2)

    print(f"✓ installed agentwatch remote hooks into {settings_path}")
    if not os.environ.get("AGENTWATCH_INGEST_URL") or not os.environ.get(
        "AGENTWATCH_API_KEY"
    ):
        print(
            "  ! set AGENTWATCH_INGEST_URL and AGENTWATCH_API_KEY in your "
            "environment so events are transmitted."
        )
    print("  restart Claude Code (or run /hooks) to load them.")


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    if cmd == "capture":
        capture()
    elif cmd == "install":
        install()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
