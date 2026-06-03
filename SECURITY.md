# agentwatch — Security

agentwatch exists because an AI agent's self-report can't be trusted; you verify
it against captured reality. The same standard applies to the tool itself: it has
to be **inspectable before it runs**, **minimal in what it sends**, and honest
about what is shipped versus planned. This document is that disclosure. Every
"shipped" claim below is backed by readable code in this repo; everything marked
**planned** is not yet true and is not claimed elsewhere.

If you find a security issue, email **security@agentwatch.run**. Please do not
open a public issue for vulnerabilities.

> Companion documents: [REDACTION_SPEC.md](./REDACTION_SPEC.md) is the normative,
> reviewable redaction spec. [PRIVACY.md](./PRIVACY.md) covers data handling,
> retention, deletion, residency, and sub-processors. [TRUST.md](./TRUST.md)
> tracks the open close-out items.

---

## 1. Data inventory — exactly what is transmitted

The capture hook (`agentwatch capture`) reads one hook event on stdin, maps it to
a canonical event, redacts it, and POSTs an **envelope** to a single endpoint.
The envelope is the only thing that crosses the wire. Its fields:

Envelope (top level):

| Field | Type | Notes |
|---|---|---|
| `session_id` | string | the agent's session id (or `"unknown"`) |
| `vendor` | string | `"claude_code"` |
| `machine_id` | string | `"sha256:" + sha256(hostname:mac)` — a hash, never the raw host/MAC |
| `cwd` | string | working directory path |
| `user_email` | string | optional; only if you configured one at login |
| `event` | object | one of the event shapes below |

Event — `prompt` (from `UserPromptSubmit`):

| Field | Type | Notes |
|---|---|---|
| `ts` | string | local ISO timestamp (seconds) |
| `type` | `"prompt"` | |
| `text` | string | the user's prompt text |

Event — `action` (from `PostToolUse` / `PostToolUseFailure`):

| Field | Type | Notes |
|---|---|---|
| `ts` | string | local ISO timestamp |
| `type` | `"action"` | |
| `label` | string | human label, e.g. `Edit  src/auth.py`, `Bash  git commit` |
| `facts` | object | the redacted structured facts (below) |

`facts` keys that may appear:

| Key | Notes |
|---|---|
| `tool` | tool name, e.g. `Bash`, `Edit`, `Read` |
| `file` | file **path only** — never a body |
| `command` | **masked** to the command head (see §3.B) |
| `result_tail` | tool output tail (see §3.C — the leak surface) |
| `body_sha256` | `"sha256:" + hex` of any body-bearing input (see §3.A) |
| `exit_code` | integer exit code |
| `failed` | bool |
| `error` | bool |
| `error_message` | short string |

Event — `stop` (from `Stop` / `SubagentStop`):

| Field | Type | Notes |
|---|---|---|
| `ts` | string | local ISO timestamp |
| `type` | `"stop"` | |
| `claims` | string | the agent's final summary text |

**Never transmitted:** file *bodies* (the content of an Edit/Write/Read), patch
text, and raw command arguments. There is no passthrough of arbitrary
`tool_input` / `tool_response` — only the enumerated fields above are serialized.

---

## 2. The verbatim hook JSON that `install` writes

`agentwatch install` (default = the **project** `./.claude/settings.json` in the
current repo; `--global` opts into your home `~/.claude/settings.json` for all
projects) merges exactly the block below into the `hooks` map. The merge is
idempotent (it skips any event whose existing config already mentions
`agentwatch`) and leaves other tools' hooks untouched. The `command` string is
the absolute path to the
installed `agentwatch` console script (or, from source, your Python interpreter +
the absolute path to `agentwatch.py`) followed by the literal subcommand
`capture`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "hooks": [ { "type": "command", "command": "agentwatch capture", "async": true } ] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "agentwatch capture", "async": true } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "*", "hooks": [ { "type": "command", "command": "agentwatch capture", "async": true } ] }
    ],
    "Stop": [
      { "hooks": [ { "type": "command", "command": "agentwatch capture", "async": true } ] }
    ],
    "SubagentStop": [
      { "hooks": [ { "type": "command", "command": "agentwatch capture", "async": true } ] }
    ]
  }
}
```

The `command` value above is shown as `agentwatch capture` for readability; the
actual string written is fully qualified, e.g.
`"/Users/you/.local/bin/agentwatch" capture` or
`"/usr/bin/python3" "/abs/path/agentwatch.py" capture`.

The hook **only sends**. It never fetches-and-runs anything; there is no
auto-update that pulls and executes remote code (see §6).

Cursor and Codex are supported on a **best-effort** basis via
`agentwatch install --tool cursor|codex`, which writes `.cursor/hooks.json` /
`.codex/hooks.json` pointing at the same `agentwatch capture` command. Replit is
documented as an env-var path only (no local hook file).

---

## 3. Redaction (link: [REDACTION_SPEC.md](./REDACTION_SPEC.md))

[REDACTION_SPEC.md](./REDACTION_SPEC.md) is the single normative source of truth.
The same regexes, globs, and function signatures are intended to be byte-identical
across all three call sites (CLI, capture lib, ingest defensive layer). Status of
each layer:

### A. File bodies — never transmitted — **shipped**

Any `facts` key that can carry a file body or patch text (`content`, `contents`,
`file_text`, `filetext`, `text`, `new_string`, `old_string`, `new_str`,
`old_str`, `patch`, `diff`, `body`, `source`, `code`, `edits`, `replacements`,
`new_source`) is replaced by a SHA-256 digest under `body_sha256`
(`"sha256:" + hex`). The body itself is never serialized. Enforced in
`redact_facts()` / `hash_body()`.

### B. Bash command args — masked to the head — **shipped**

`command` keeps only the first two shell tokens (program + subcommand) so the
verifier can still match `git commit`, `npm test`, `pytest`; the rest is replaced
with `[redacted]`. Tokenized with `shlex.split` (falling back to whitespace split
on unbalanced quotes; never raises). Enforced in `mask_command()`.

```
git commit -m "fix the leak"   ->  git commit [redacted]
npm test                       ->  npm test
```

### C. `result_tail` — the leak surface — default-deny — **shipped**

`result_tail` is the last 400 chars of tool output / Read output, hardened with a
**default-deny** drop-then-scrub applied at the moment facts are built
(`summarize_action()`), so unscrubbed output is never stored or sent. Two layers,
in order:

- **Drop entirely** (`result_tail = ""`) when the action touches a secret-bearing
  file or command. `is_sensitive_path()` matches the touched `file` AND the
  pre-mask bash command (case-insensitive, on basename and full path) against:
  `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `*credentials*`,
  `.npmrc`, `.netrc`, `*.p12`, `*.pfx`, `*secret*`, `.aws/*`, `.ssh/*`,
  `*.keystore`. So a `Read` of `.env` or a `cat ~/.aws/credentials` yields `""`.
- **Scrub** any surviving tail against the REDACTION_SPEC §B.2 denylist
  (`scrub_result_tail()`), replacing each match with `[redacted]` in order: URLs
  with inline credentials (keeps scheme+host), env-style secret assignments,
  Stripe/Clerk-style keys (`sk_`/`pk_`/`rk_`/`whsec_`), AWS access key ids
  (`AKIA…`) and `aws_secret_access_key` assignments, JWTs (`eyJ…`), `Bearer`
  headers, PEM private-key blocks, and generic high-entropy `KEY=…` assignments.

This is default-deny: it over-redacts rather than under-redacts. A secret echoed
into command output or read from a `.env` file is dropped or `[redacted]` before
anything leaves the machine. For zero output risk set `AGENTWATCH_NO_OUTPUT=1`
(§3.D), which forces `result_tail = ""` unconditionally.

### D. Modes — **shipped**

| Env var | Effect | Status |
|---|---|---|
| `AGENTWATCH_DISABLE=1` | capture is a hard no-op (kill switch), checked at the very top of `capture()` before any stdin read or config load, independent of login state | **shipped** |
| `AGENTWATCH_NO_OUTPUT=1` | `result_tail` always `""` (max privacy); verdict still works off exit code + masked command head + claim diff | **shipped** |

`AGENTWATCH_DISABLE=1` short-circuits both the cloud (`capture()`) and the
no-egress local (`capture_local()`) paths. `AGENTWATCH_NO_OUTPUT=1` is honored
inside `scrub_result_tail()` and at the `result_tail` assignment site, so it
forces `""` ahead of the B.1/B.2 chain. `agentwatch logout` (clears the key →
capture no-ops, see §5) remains an additional off switch.

---

## 4. Network — single TLS endpoint, no remote code execution

- **One destination.** The capture hook makes exactly one kind of request:
  `POST {AGENTWATCH_INGEST_URL}/v1/events` over TLS. The default host is
  `https://api.agentwatch.run`. `agentwatch status` / `login` additionally probe
  `GET /v1/sessions?limit=1` against the same host to validate the key. No other
  hosts are contacted by the hook.
- **Bearer auth.** The configured API key is sent as
  `Authorization: Bearer <key>`.
- **No remote code execution.** The hook only *sends* data; it never downloads
  and runs code, and there is no auto-update mechanism that pulls remote code.
- **Defense-in-depth.** The ingest gateway re-applies redaction server-side, so
  anything that slips past the client is re-masked before storage.

---

## 5. Install scope, kill switch, audit log, uninstall

- **Install scope.** `agentwatch install` defaults to a **project-scoped**
  `./.claude/settings.json` in the current repo — monitoring the whole
  workstation is a deliberate opt-in. `agentwatch install --global` writes your
  **home** `~/.claude/settings.json` (all projects); `agentwatch install --repo`
  writes the project hooks AND commits a shareable, secret-free org marker.
- **Kill switch.** Two off switches: `AGENTWATCH_DISABLE=1` makes the capture
  hook a hard no-op (checked first, before any stdin read or config load,
  independent of login state — §3.D); and `agentwatch logout` clears the stored
  key, after which the hook exits immediately and sends nothing.
- **Audit log.** Set `AGENTWATCH_AUDIT_LOG=<path>` and the exact post-redaction
  payload that is handed to transport is appended to that file, one compact JSON
  object per line (JSONL) — the privacy receipt; `tail -f` it to confirm what
  left your machine. In `--local` mode the same receipt is written. Enforced in
  `_audit_egress()` (see REDACTION_SPEC.md §D).
- **Clean uninstall.** `agentwatch uninstall` removes every agentwatch hook group
  from both home and project `.claude/settings.json`, `.cursor/hooks.json`, and
  `.codex/hooks.json`, and removes the `./.agentwatch/repo.json` marker. It leaves
  other tools' hooks intact. Your config (`~/.agentwatch/config.json`) is left in
  place; remove it manually (or run `agentwatch logout` first) to drop the key.

---

## 6. Threat model (short)

What agentwatch defends against:

- **Code exfiltration.** File bodies and patch text never leave the machine
  (SHA-256 hashed); raw command arguments are masked. (Shipped.)
- **Secret exfiltration via output.** Default-deny drop/scrub of `result_tail`:
  the tail is dropped entirely for secret-bearing files/commands and scrubbed
  against the denylist for secret-shaped strings before send. (Shipped — see
  §3.C. `AGENTWATCH_NO_OUTPUT=1` drops it unconditionally.)
- **Blocking/hanging the agent.** The hook is fire-and-forget in a daemon thread
  with a short timeout and swallows every error, always exiting 0. It cannot hang
  or break the agent it observes. (Shipped.)
- **Silent remote code execution.** The hook only sends; no fetch-and-run, no
  auto-update. (Shipped.)
- **Key leakage at rest.** The API key is stored in `~/.agentwatch/config.json`
  with `chmod 600` and is never written into the agent's settings file. (Shipped.)

Out of scope / not claimed:

- agentwatch does not sandbox or restrict the agent; it observes only.
- It does not protect against a compromised machine reading your config file.
- `result_tail` redaction is default-deny but pattern-based: a secret in a shape
  not on the §3.C denylist could still appear in the 400-char tail. Set
  `AGENTWATCH_NO_OUTPUT=1` to drop `result_tail` entirely if that matters.
- It does not verify TLS pinning beyond the platform's standard certificate
  validation.

---

## Reporting

Security contact: **security@agentwatch.run**. We will acknowledge reports and
coordinate disclosure. This document is the bar; if any marketing copy gets ahead
of it, this document wins and the copy is the bug.
