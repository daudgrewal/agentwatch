"""Redact-at-source. Code NEVER leaves the machine.

CONTRACT.md s6 (redaction contract). This module is the *only* place that
decides what crosses the wire. The ingest gateway re-applies the same rules as
defense-in-depth, but the client is the first and primary guard.

Rules:
  - File bodies: never transmitted. Any field that could carry a file body is
    SHA-256 hashed; only the path (`facts.file`), edit range, and exit_code
    survive.
  - Bash args: `facts.command` keeps the program/subcommand head (needed for the
    verifier's claim matching, e.g. `pytest`, `git commit`); trailing args are
    truncated and replaced with a redaction marker. The verifier only matches on
    the command head (see v0 `_ran_command_matching` needles), so masking args
    loses no signal.
  - `result_tail`: capped at RESULT_TAIL_MAX chars (v0 behaviour).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shlex
from typing import Any

# Cap matches v0's `res_text[-400:]`.
RESULT_TAIL_MAX = 400

# How many leading shell tokens to keep before masking the rest. Two is enough
# to preserve the head the verifier matches on: `git commit`, `npm test`,
# `cargo build`, `pytest`, etc.
_COMMAND_HEAD_TOKENS = 2

# Tokens that look like flags/subcommands and are safe to keep — they carry no
# code or secrets and help the verifier (e.g. `git commit -m` head stays).
_REDACTED = "[redacted]"

# --- REDACTION_SPEC.md B.1 / B.2 (CANONICAL — byte-identical across all 3 sites)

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
    (re.compile(r"\b(sk|pk|rk|whsec)_[A-Za-z0-9]{6,}"), _REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), _REDACTED),
    (re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*\S+"), _REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), _REDACTED),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{8,}"), _REDACTED),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), _REDACTED),
    (re.compile(r"\b[A-Z][A-Z0-9_]{3,}=[A-Za-z0-9+/_\-]{20,}"), _REDACTED),
]


def is_sensitive_path(path_or_cmd: str) -> bool:
    """True if the given file path OR raw bash command matches any sensitive
    glob/name in REDACTION_SPEC.md B.1 (case-insensitive, matches basename and
    full path, and .aws/* .ssh/* as directory segments). When True, result_tail
    MUST be ""."""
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
    if os.environ.get("AGENTWATCH_NO_OUTPUT") == "1":
        return ""
    if not text:
        return ""
    s = text if isinstance(text, str) else str(text)
    s = s[-RESULT_TAIL_MAX:]
    for pat, repl in _SCRUB_PATTERNS:
        s = pat.sub(repl, s)
    return s

# Keys whose VALUES are (or may contain) file bodies / patch text and must never
# be transmitted. Mirrors the inputs Claude Code / Cursor tools carry.
_BODY_KEYS = frozenset(
    {
        "content",
        "contents",
        "file_text",
        "filetext",
        "text",
        "new_string",
        "old_string",
        "new_str",
        "old_str",
        "patch",
        "diff",
        "body",
        "source",
        "code",
        "edits",
        "replacements",
        "new_source",
    }
)


def hash_body(value: Any) -> str:
    """SHA-256 of a value's UTF-8 string form. Returns a stable, prefixed digest
    so the consumer can tell it is a hash, never the original bytes."""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raw = str(value).encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def truncate_tail(text: Any, limit: int = RESULT_TAIL_MAX) -> str:
    """Last `limit` chars of a result string (v0 behaviour: `text[-400:]`)."""
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    return s[-limit:]


def mask_command(command: Any) -> str:
    """Keep the command head (program + subcommand) for claim matching; mask the
    rest of the arguments so no paths, secrets, or inline code escape.

    Examples:
      `pytest -q tests/test_auth.py`     -> `pytest -q [redacted]`  (head kept)
      `git commit -m "fix the leak"`     -> `git commit [redacted]`
      `npm test`                         -> `npm test`
      `curl -H "Authorization: Bearer x" -> `curl [redacted]`
    """
    if command is None:
        return ""
    cmd = command if isinstance(command, str) else str(command)
    cmd = cmd.strip()
    if not cmd:
        return ""

    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        # Unbalanced quotes etc. — fall back to whitespace split; never raise.
        tokens = cmd.split()

    if not tokens:
        return ""

    head = tokens[:_COMMAND_HEAD_TOKENS]
    has_more = len(tokens) > _COMMAND_HEAD_TOKENS
    masked_head = " ".join(head)
    if has_more:
        return f"{masked_head} {_REDACTED}".strip()
    return masked_head


def redact_facts(facts: dict[str, Any]) -> dict[str, Any]:
    """Return a redacted copy of a canonical `facts` dict (CONTRACT.md s2.1).

    - drop any body-bearing key entirely (these never belong in `facts`, but a
      vendor mapper may have leaked one — strip defensively),
    - mask `command`,
    - cap `result_tail`,
    - keep only structural metadata otherwise.
    """
    if not isinstance(facts, dict):
        return {"tool": "?"}

    # B.1 DROP decision needs the RAW (pre-mask) command + the file path. Decide
    # once, here, before the command is masked below.
    raw_command = facts.get("command")
    raw_command = raw_command if isinstance(raw_command, str) else ""
    file_path = facts.get("file")
    file_path = file_path if isinstance(file_path, str) else ""
    drop_tail = is_sensitive_path(file_path or raw_command or "")

    out: dict[str, Any] = {}
    for key, value in facts.items():
        if key in _BODY_KEYS:
            # Never transmit a body. Preserve only the fact that something was
            # present, as a hash, under a clearly-non-body key.
            out["body_sha256"] = hash_body(value)
            continue
        if key == "command":
            out["command"] = mask_command(value)
        elif key == "result_tail":
            # DEFAULT-DENY (REDACTION_SPEC.md B): drop when the action touches a
            # secret-bearing file/command, else scrub the surviving tail.
            # AGENTWATCH_NO_OUTPUT=1 short-circuits both to "" inside scrub.
            if drop_tail or os.environ.get("AGENTWATCH_NO_OUTPUT") == "1":
                out["result_tail"] = ""
            else:
                out["result_tail"] = scrub_result_tail(value)
        else:
            out[key] = value

    out.setdefault("tool", "?")
    return out
