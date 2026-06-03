# agentwatch — capture clients

Remote capture shims for the agentwatch platform. They observe an AI coding
agent and POST **canonical, redacted** events to the ingest API
(`POST /v1/events`). This is the team/cloud counterpart of v0's local capture
(`/Users/daudgrewal/Agent Watch/agentwatch.py`).

Two rules govern everything here (CONTRACT.md s0 + s6):

1. **Never block the agent.** Every shim is fire-and-forget, swallows all
   errors, and exits `0`. Observing must never break the thing being observed.
2. **Code never leaves the machine.** File bodies are SHA-256 hashed and bash
   command args are masked *before* anything is transmitted. Only structural
   metadata crosses the wire.

## Layout

```
capture/
  agentwatch_capture/        # shared, vendor-agnostic building blocks
    redact.py                #   redact-at-source: hash bodies, mask args, cap tails (s6)
    mapping.py               #   summarize_action -> canonical facts/label (mirrors v0)
    transport.py             #   non-blocking POST of one envelope to /v1/events (s5.2)
  claude_code/
    agentwatch_remote.py     # Claude Code hook entrypoint (install + capture)   [SHIPPED]
  cursor/
    README.md                # Cursor 1.7+ hooks integration                     [STUB]
  codex/
    README.md                # Codex OTLP (interactive) + notify-hook (CI)       [STUB]
  tests/
    test_redact.py           # asserts bodies/args are NEVER transmitted
    test_claude_hook.py      # hook->event mapping + non-blocking/exit-0 guarantees
```

The Cursor and Codex integrations are **stubs** — cross-vendor capture beyond
Claude Code is a later phase (CONTRACT.md s8). Their READMEs document the exact
hook/telemetry shape and show reference shims that reuse `agentwatch_capture`.

## Claude Code — install & run

```bash
# 1. point the shim at your org's ingest API
export AGENTWATCH_INGEST_URL="https://ingest.agentwatch.io"
export AGENTWATCH_API_KEY="aw_live_..."        # org-scoped Bearer token
export AGENTWATCH_USER_EMAIL="dev@acme.com"     # optional, best-effort identity

# 2. write the hooks into ~/.claude/settings.json
python3 claude_code/agentwatch_remote.py install

# 3. restart Claude Code (or run /hooks) to load them
```

`install` registers async hooks for `UserPromptSubmit`, `PostToolUse`,
`PostToolUseFailure`, `Stop`, and `SubagentStop`, each calling
`agentwatch_remote.py capture`. Unlike v0 (whose `Stop` hook runs synchronously
to compute a local verdict), the remote `Stop` hook is also async — the verdict
is computed **server-side** when the ingest API receives the `stop` event
(CONTRACT.md s5.2). Nothing on the capture path blocks.

If `AGENTWATCH_INGEST_URL` / `AGENTWATCH_API_KEY` are unset, capture silently
no-ops (still exits 0) — safe to install before the platform is provisioned.

### What gets captured (CONTRACT.md s2.1)

| Claude Code hook                  | agentwatch event |
|-----------------------------------|------------------|
| `UserPromptSubmit`                | `prompt`         |
| `PostToolUse` / `PostToolUseFailure` | `action`      |
| `Stop` / `SubagentStop`           | `stop`           |

Each `action` is summarized into `{ label, facts }` via the shared
`summarize_action` (the same mapping as v0). For `Write`/`Edit`/`MultiEdit`/
`NotebookEdit`/`Read` we keep only `facts.file` (the path); for `Bash`/
`BashOutput` we keep the masked `facts.command` head. The verifier only needs
the command head to match claims, so masking args loses no signal.

The POST envelope (CONTRACT.md s2.2) never contains `org_id` — the server
derives it from the API key.

## Redaction at source (CONTRACT.md s6)

`agentwatch_capture.redact` is the single place that decides what crosses the
wire:

- **File bodies** (`content`, `new_string`, `old_string`, `patch`, `diff`, ...)
  are never transmitted; they are SHA-256 hashed into a `body_sha256` marker and
  the original key is dropped. Only the file **path** survives.
- **Bash args**: `facts.command` keeps the program + subcommand head (e.g.
  `git commit`, `pytest -q`); everything after is replaced with `[redacted]`.
  Quotes that would otherwise hide secrets (`-m "..."`, `-H "Authorization: ..."`)
  are dropped with the args.
- **`result_tail`** is capped at 400 chars (v0 behaviour).

The ingest gateway re-applies the same redaction as defense-in-depth; the client
is the first and primary guard.

## Tests

No third-party runtime deps (stdlib `urllib` only). Tests use `pytest`:

```bash
cd "platform/capture"
python3 -m pytest tests/ -q
```

`tests/test_redact.py` proves file bodies and bash args are never present in the
redacted output; `tests/test_claude_hook.py` proves the hook->event mapping and
the non-blocking / exit-0 / no-transmit-when-unconfigured guarantees.

## Environment (CONTRACT.md s7)

| var | meaning |
|---|---|
| `AGENTWATCH_INGEST_URL` | base URL of the ingest API (e.g. `https://ingest.agentwatch.io`) |
| `AGENTWATCH_API_KEY`    | org-scoped Bearer token |
| `AGENTWATCH_USER_EMAIL` | optional best-effort human identity |

If either of the first two is unset, capture transmits nothing and still exits 0.
