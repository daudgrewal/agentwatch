# agentwatch capture — Codex CLI (STUB)

> **STATUS: STUB.** This documents the two integration paths for OpenAI's Codex
> CLI and ships reference shims, but Codex capture is **not part of the v1
> shipped surface** (CONTRACT.md s8: cross-vendor capture beyond Claude Code is
> a later phase). The shared `agentwatch_capture/` package (redaction,
> canonical mapping, non-blocking transport) is what these shims would build on.

Codex has no single Claude-Code-style "every tool call" hook. There are **two**
complementary capture paths, and which you use depends on whether the run is
**interactive** (a developer at a terminal/IDE) or **CI** (headless,
`codex exec`). Envelopes are posted with `vendor="codex_cli"`.

---

## Path A — Interactive: OTLP (OpenTelemetry) export

Codex CLI can emit **OpenTelemetry** traces/logs for a session (configured in
`~/.codex/config.toml`, e.g. an `[otel]` block pointing at an OTLP/HTTP
endpoint). This is the richest signal for interactive runs: per-turn spans, tool
/ shell invocations, and the final assistant message arrive as OTLP records.

Shape of the integration (sketch, not shipped in v1):

```
codex (interactive)
   └── OTLP/HTTP exporter  ──►  agentwatch OTLP receiver (small local collector)
                                    │ maps spans/logs -> canonical events
                                    │ redacts at source (shared module)
                                    └── post_event(...) -> POST /v1/events
```

Span/log -> agentwatch event mapping:

| Codex OTLP signal                         | agentwatch event | notes |
|-------------------------------------------|------------------|-------|
| user-turn / prompt span attribute          | `prompt` | the request opening the turn |
| `tool.exec` / `shell.command` span (ok)     | `action` | command head kept via `mask_command`, args masked |
| `tool.exec` / `shell.command` span (error)  | `action` (`facts.failed=true`) | exit code -> `facts.exit_code` |
| final assistant message log                 | `stop` | the agent's claims |

The receiver reuses `agentwatch_capture.mapping.summarize_action` to build
`facts` and `agentwatch_capture.redact` to guarantee **file bodies are hashed
and shell args masked before any record leaves the machine**. The OTLP span
attributes for a shell command carry only the command — feed it through
`mask_command`; never forward span events that contain file contents (hash them
with `hash_body`).

> OTLP attribute names in Codex are still evolving; confirm the exact span/log
> attribute keys against the installed Codex version's telemetry docs before
> wiring the receiver. Keep the receiver's emit path fire-and-forget so Codex is
> never slowed by export.

---

## Path B — CI / headless: `notify` hook

For non-interactive runs (`codex exec ...` in CI), Codex supports a **`notify`**
program configured in `~/.codex/config.toml`:

```toml
notify = ["python3", "/abs/path/codex/agentwatch_codex_notify.py"]
```

Codex invokes the notify program with a **JSON argument** (argv) describing
session lifecycle events (e.g. turn completion / agent finished). This is a
coarser signal than OTLP — typically enough to emit the `prompt` and `stop`
events and a summarized action count — and is the right fit for CI, where the
goal is to feed the **policy gate** (`POST /v1/policy/evaluate`).

Reference shim (sketch — not shipped in v1):

```python
# codex/agentwatch_codex_notify.py
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agentwatch_capture import build_envelope, post_event, machine_id

VENDOR = "codex_cli"

def main():
    # Codex passes a JSON blob as argv[1] (not stdin) for notify.
    try:
        data = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
    except Exception:
        sys.exit(0)
    sid  = data.get("session_id") or data.get("conversation_id") or "unknown"
    cwd  = data.get("cwd") or os.getcwd()
    kind = data.get("type") or data.get("event") or ""
    event = None
    if kind in ("agent-turn-complete", "turn-complete"):
        # final claims -> stop
        msg = data.get("last-assistant-message") or data.get("message") or ""
        event = {"type": "stop", "claims": msg}
    # (prompt / action emission requires OTLP — see Path A)
    if event:
        post_event(build_envelope(
            session_id=sid, vendor=VENDOR, machine_id=machine_id(),
            cwd=cwd, event=event,
            user_email=os.environ.get("AGENTWATCH_USER_EMAIL") or None,
        ))
    sys.exit(0)   # never block Codex

if __name__ == "__main__":
    main()
```

> Codex `notify` payload keys (`type`, `last-assistant-message`, etc.) vary by
> version; confirm against the installed Codex docs. In CI, prefer feeding the
> captured/ingested session straight into `POST /v1/policy/evaluate` (warn-only
> first per CONTRACT.md s5.6) rather than blocking the agent.

---

## Shared guarantees (both paths)

- **Code never leaves the machine** — file bodies hashed (`hash_body`), shell
  args masked (`mask_command`), result tails capped (CONTRACT.md s6).
- **Never block the agent** — `post_event` is fire-and-forget; shims exit 0.
- `org_id` is never sent; the server derives it from `AGENTWATCH_API_KEY`.
