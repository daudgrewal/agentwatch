# agentwatch — Canonical Redaction Spec

Status: NORMATIVE. This is the single source of truth for redaction across all
three call sites. Every implementation MUST be byte-identical:

- CLI: `/Users/daudgrewal/Agent Watch/agentwatch.py`
- Capture lib: `/Users/daudgrewal/Agent Watch/platform/capture/agentwatch_capture/redact.py`
- Ingest defensive layer: `/Users/daudgrewal/Agent Watch/platform/services/ingest/app/redaction.py`

The same regexes, the same globs, the same function signatures, in the same
order. If a value can leak a secret, it is **dropped or scrubbed by default**
(default-deny). This file is the reviewable artifact: an adversarial reviewer
reads exactly this list and nothing else.

---

## A) Already enforced (KEEP — do not regress)

1. **File bodies are never transmitted.** Any `facts` key that can carry a file
   body or patch text is replaced by a SHA-256 digest under `body_sha256`
   (`"sha256:" + hex`). Body-bearing keys (case-sensitive match on the canonical
   `facts` key):

   ```
   content, contents, file_text, filetext, text, new_string, old_string,
   new_str, old_str, patch, diff, body, source, code, edits, replacements,
   new_source
   ```

2. **Bash command args are masked to the head.** Keep the first
   `_COMMAND_HEAD_TOKENS = 2` shell tokens (program + subcommand) so the verifier
   can still match `git commit`, `npm test`, `cargo build`, `pytest`; replace the
   rest with `[redacted]`.

   ```
   git commit -m "fix the leak"   ->  git commit [redacted]
   pytest -q tests/test_auth.py   ->  pytest -q [redacted]
   npm test                       ->  npm test
   curl -H "Authorization: ..."   ->  curl -H [redacted]
   ```

   Tokenize with `shlex.split(cmd, posix=True)`; on `ValueError` (unbalanced
   quotes) fall back to `cmd.split()`. Never raise.

---

## B) NEW — `result_tail` is the leak surface (DEFAULT-DENY)

`result_tail` was previously only length-capped at 400 chars. That is not
enough: a `Read` of `.env` or a `Bash` that echoes a `DATABASE_URL` slips a live
secret into the tail. Harden in three layers, applied IN THIS ORDER:

### B.1 — DROP when the action touches a secret-bearing file/command

If `facts.file` OR the (pre-mask) bash command matches any sensitive
glob/name below, set `result_tail = ""` **entirely**. This is `is_sensitive_path`.
Matching is **case-insensitive** and checks the basename AND the full path.

Sensitive globs / names:

```
.env
.env.*
*.pem
*.key
id_rsa*
id_ed25519*
*credentials*
.npmrc
.netrc
*.p12
*.pfx
*secret*
.aws/*
.ssh/*
*.keystore
```

Notes:
- `.aws/*` and `.ssh/*` match any path that contains those directory segments
  (e.g. `/home/u/.aws/credentials`, `~/.ssh/id_rsa`).
- For a Bash command, run the **whole raw command string** through the same
  matcher (the command may name `.env`, `id_rsa`, `~/.aws/credentials`, etc.).
- Dropping wins: if `is_sensitive_path` is true, `result_tail` becomes `""`
  before any scrub runs (no point scrubbing what we discard).

### B.2 — SCRUB the surviving `result_tail` against a reviewable denylist

For any `result_tail` that was NOT dropped, replace every match below with
`[redacted]` (or the documented capture-group replacement) BEFORE it is stored
or sent. This is `scrub_result_tail`. All patterns are applied in this exact
order. Regexes are Python `re` syntax; flags noted inline (`(?i)` = IGNORECASE).

1. **URLs with inline credentials** (`scheme://user:pass@host`) — keep scheme +
   host, drop the credentials:

   ```
   pattern:      (\w+)://[^:@/\s]+:[^@/\s]+@
   replacement:  \1://[redacted]@
   ```

2. **env-style secret assignments** (`KEY=value` / `KEY: value` where the key
   name contains a secret-ish word):

   ```
   (?i)\b(\w*(password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|session[_-]?secret)\w*)\s*[:=]\s*\S+
   ```

3. **Clerk / Stripe-ish keys**:

   ```
   \b(sk|pk|rk|whsec)_[A-Za-z0-9_]{6,}
   ```

4. **AWS access key id**:

   ```
   \bAKIA[0-9A-Z]{16}\b
   ```

5. **AWS secret access key assignment**:

   ```
   (?i)aws_secret_access_key\s*[:=]\s*\S+
   ```

6. **JWTs** (three base64url segments):

   ```
   \beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+
   ```

7. **Bearer headers**:

   ```
   (?i)bearer\s+[A-Za-z0-9._-]{8,}
   ```

8. **PEM private key blocks** (whole block, multiline; `re.DOTALL` via `[\s\S]`):

   ```
   -----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----
   ```

9. **Generic `KEY=<long high-entropy>`** (uppercase env var = 20+ token chars):

   ```
   \b[A-Z][A-Z0-9_]{3,}=[A-Za-z0-9+/_\-]{20,}
   ```

Each match is replaced with `[redacted]` except pattern 1, which uses the
documented `\1://[redacted]@` replacement so the scheme/host stay readable.

This denylist intentionally **over-redacts** rather than under-redacts. The
canonical adversarial test: a `Read` of `.env` and a `Bash` echoing a
`DATABASE_URL`, an `sk_live_…`, an `AKIA…`, a JWT, and a PEM private key MUST all
come out **dropped or `[redacted]`**.

### B.3 — MODES (env vars)

| Env var                 | Effect                                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------------------- |
| `AGENTWATCH_NO_OUTPUT=1` | `result_tail` is **always `""`** (max privacy). Verdict still works off `exit_code` + masked command head + claim diff. |
| `AGENTWATCH_DISABLE=1`   | Capture is a **hard no-op** (kill switch). Checked FIRST, independent of login/key state.               |

`AGENTWATCH_NO_OUTPUT` is checked inside `scrub_result_tail` (and at every
`result_tail` assignment site) so it short-circuits the whole B.1/B.2 chain to
`""`. `AGENTWATCH_DISABLE` is checked at the very top of `capture()` before any
stdin read or config load.

### B.4 — ALLOWLIST for structured fields (no arbitrary passthrough)

Only the enumerated fields below are ever serialized into an event/envelope. No
raw `tool_input` / `tool_response` is ever passed through.

Permitted serialized fields:

- `tool` — tool name (e.g. `Bash`, `Edit`, `Read`)
- `file` — file path (path only; never a body)
- `exit_code` — integer exit code
- `failed` — bool
- `error` / `error_message` — bool / short string (no body)
- `command` — **masked** command head (see A.2)
- `result_tail` — **dropped/scrubbed** tail (see B.1/B.2/B.3)
- `body_sha256` — SHA-256 of any body-bearing input (see A.1)
- `prompt` / `text` — user prompt text (prompt events)
- `claims` — agent final summary (stop events)
- envelope metadata: `session_id`, `vendor`, `machine_id`, `cwd`, `user_email`, `ts`, `type`, `label`

Anything not on this list is dropped before serialization.

---

## C) Canonical function signatures (byte-identical across all 3 sites)

```python
def is_sensitive_path(path_or_cmd: str) -> bool:
    """True if the given file path OR raw bash command matches any sensitive
    glob/name in B.1 (case-insensitive, matches basename and full path, and
    .aws/* .ssh/* as directory segments). When True, result_tail MUST be ""."""

def scrub_result_tail(text: str) -> str:
    """Default-deny scrub of a result tail before it is stored/sent.
    Order of operations:
      1. if AGENTWATCH_NO_OUTPUT=1 -> return ""
      2. if text is None/empty     -> return ""
      3. truncate to RESULT_TAIL_MAX (400) from the END (text[-400:])
      4. apply every B.2 denylist pattern in order (replace with [redacted],
         pattern 1 uses \\1://[redacted]@)
      5. return the scrubbed string
    NOTE: the B.1 DROP decision (is_sensitive_path) happens at the CALL SITE
    that knows the file/command, BEFORE calling scrub_result_tail. If the path
    is sensitive, the caller sets result_tail = "" and does not call this."""
```

Reference constants (identical everywhere):

```python
RESULT_TAIL_MAX = 400
_COMMAND_HEAD_TOKENS = 2
_REDACTED = "[redacted]"
```

### C.1 — Reference implementation (copy verbatim into all 3 sites)

```python
import os, re, fnmatch

RESULT_TAIL_MAX = 400
_REDACTED = "[redacted]"

# B.1 sensitive globs/names (case-insensitive).
_SENSITIVE_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    "*credentials*", ".npmrc", ".netrc", "*.p12", "*.pfx", "*secret*",
    "*.keystore",
)
# Directory-segment markers (match anywhere in the path).
_SENSITIVE_DIR_SEGMENTS = (".aws/", ".ssh/")

# B.2 denylist: (compiled_regex, replacement). Applied in order.
_SCRUB_PATTERNS = [
    (re.compile(r"(\w+)://[^:@/\s]+:[^@/\s]+@"), r"\1://[redacted]@"),
    (re.compile(r"(?i)\b(\w*(password|passwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|session[_-]?secret)\w*)\s*[:=]\s*\S+"), _REDACTED),
    (re.compile(r"\b(sk|pk|rk|whsec)_[A-Za-z0-9_]{6,}"), _REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), _REDACTED),
    (re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*\S+"), _REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), _REDACTED),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{8,}"), _REDACTED),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), _REDACTED),
    (re.compile(r"\b[A-Z][A-Z0-9_]{3,}=[A-Za-z0-9+/_\-]{20,}"), _REDACTED),
]


def is_sensitive_path(path_or_cmd: str) -> bool:
    if not path_or_cmd:
        return False
    s = str(path_or_cmd)
    low = s.lower()
    # normalize backslashes so .aws\ / .ssh\ also match
    norm = low.replace("\\", "/")
    if any(seg in norm for seg in _SENSITIVE_DIR_SEGMENTS):
        return True
    base = norm.rsplit("/", 1)[-1]
    # match against the basename AND each whitespace-separated token (for commands)
    candidates = [base] + [t.replace("\\", "/").rsplit("/", 1)[-1] for t in low.split()]
    for cand in candidates:
        if any(fnmatch.fnmatch(cand, g) for g in _SENSITIVE_GLOBS):
            return True
    return False


def scrub_result_tail(text: str) -> str:
    if os.environ.get("AGENTWATCH_NO_OUTPUT") == "1":
        return ""
    if not text:
        return ""
    s = text if isinstance(text, str) else str(text)
    s = s[-RESULT_TAIL_MAX:]
    for pat, repl in _SCRUB_PATTERNS:
        s = pat.sub(repl, s)
    return s
```

Call-site rule for `result_tail` (all three sites):

```python
# at the site that maps a tool call -> facts, where file/command are known:
if os.environ.get("AGENTWATCH_NO_OUTPUT") == "1" or is_sensitive_path(facts.get("file") or raw_command or ""):
    facts["result_tail"] = ""
else:
    facts["result_tail"] = scrub_result_tail(raw_result_text)
```

---

## D) Audit log

When `AGENTWATCH_AUDIT_LOG=<path>` is set, append the **exact JSON payload that
was sent** (the serialized envelope, post-redaction) to that file, one compact
JSON object per line (JSONL). This is the privacy receipt: a user can `tail -f`
it and confirm no secret ever crosses the wire. The audit line is written at the
same point the payload is handed to transport (and in `--local` mode, instead of
transport). Failures to write the audit log are swallowed and never block.
