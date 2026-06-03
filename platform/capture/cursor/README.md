# agentwatch capture — Cursor (STUB)

> **STATUS: STUB.** This documents the integration shape for Cursor and ships a
> reference shim, but Cursor capture is **not part of the v1 shipped surface**
> (CONTRACT.md s8 lists cross-vendor capture beyond Claude Code as a later
> phase). The canonical event model, redaction, and transport it would use are
> already implemented and shared in `../agentwatch_capture/`.

## How Cursor would plug in

Cursor 1.7+ exposes an **agent hooks** mechanism (project- and user-level)
configured via a `hooks.json` (e.g. `.cursor/hooks.json` in the workspace, or
the user-level Cursor settings). Hooks run a local command and receive a JSON
event on **stdin** — the same fire-and-forget shape as Claude Code, which is why
the shared `agentwatch_capture` package drops in cleanly.

Cursor's hook event names differ from Claude Code's. The mapping we target:

| Cursor hook (1.7+)            | agentwatch event | notes |
|-------------------------------|------------------|-------|
| `beforeSubmitPrompt` / `userPromptSubmit` | `prompt` | the user's request opening the turn |
| `afterShellCommand` / `afterToolCall` (success) | `action` | one tool/shell call actually made |
| `afterToolCall` (failure)     | `action` (`facts.failed=true`) | error detail goes to `facts.error_message` |
| `stop` / `afterAgentTurn`     | `stop` | the agent's final natural-language claims |

> Cursor's hook names/payloads are still stabilizing across 1.7.x. Confirm the
> exact event names and field names against the installed Cursor version's hook
> docs before wiring `vendor="cursor"`. The `_first(...)` helper in
> `agentwatch_capture.mapping` already tolerates snake/camelCase drift.

## Reference shim

A Cursor hook entrypoint would look almost identical to
`../claude_code/agentwatch_remote.py`, swapping only:

1. `VENDOR = "cursor"`
2. the hook-name -> event mapping table in `_build_event` (per the table above)
3. the field accessors for Cursor's prompt / tool / result payloads

Everything else — **redaction at source** (`redact_facts`, `mask_command`,
`hash_body`), the canonical `summarize_action` mapping, `machine_id`, and the
non-blocking `post_event` transport — is reused verbatim from
`agentwatch_capture`. **Code never leaves the machine**: file bodies are
SHA-256 hashed and shell args masked before transmit, exactly as for Claude
Code.

```python
# cursor/agentwatch_cursor.py  (sketch — not shipped in v1)
import sys, os, json, datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agentwatch_capture import summarize_action, machine_id, build_envelope, post_event

VENDOR = "cursor"

def capture():
    try:
        data = json.loads(sys.stdin.read() or "{}")
    except Exception:
        sys.exit(0)
    hook = data.get("hook") or data.get("event") or ""
    sid  = data.get("conversation_id") or data.get("session_id") or "unknown"
    cwd  = data.get("workspace_root") or data.get("cwd") or os.getcwd()
    event = _map(hook, data)            # -> prompt | action | stop  (per table)
    if event:
        post_event(build_envelope(
            session_id=sid, vendor=VENDOR, machine_id=machine_id(),
            cwd=cwd, event=event,
            user_email=os.environ.get("AGENTWATCH_USER_EMAIL") or None,
        ))
    sys.exit(0)   # never block the agent
```

## Install (when implemented)

Register the command in Cursor's `hooks.json`, e.g.:

```jsonc
{
  "hooks": {
    "afterShellCommand": [
      { "command": "python3 /abs/path/cursor/agentwatch_cursor.py capture" }
    ]
    // ... plus beforeSubmitPrompt, afterToolCall, stop
  }
}
```

Set `AGENTWATCH_INGEST_URL` and `AGENTWATCH_API_KEY` in the environment Cursor
launches hooks in. If unset, the shim silently no-ops (still exits 0).
