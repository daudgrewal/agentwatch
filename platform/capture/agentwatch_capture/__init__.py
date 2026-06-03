"""agentwatch_capture — shared building blocks for remote capture shims.

This package holds the vendor-agnostic pieces that every capture client
(Claude Code, Cursor, Codex CLI, CI) reuses:

  - ``redact``  — redact-at-source: SHA-256 file bodies, mask bash args, cap
                  result tails. Code NEVER leaves the machine.
  - ``mapping`` — turn raw tool fields into the canonical ``facts``/``label``
                  shape from CONTRACT.md s2.1 (mirrors v0 ``summarize_action``).
  - ``transport`` — fire-and-forget POST of one envelope to ``POST /v1/events``;
                    swallows every error so the agent is never blocked.

Prime directive (CONTRACT.md s0): the capture path NEVER blocks or slows the
agent and NEVER lets code leave the machine.
"""

from .redact import (
    hash_body,
    mask_command,
    redact_facts,
    truncate_tail,
    is_sensitive_path,
    scrub_result_tail,
    RESULT_TAIL_MAX,
)
from .mapping import summarize_action, machine_id
from .transport import post_event, build_envelope

__all__ = [
    "hash_body",
    "mask_command",
    "redact_facts",
    "truncate_tail",
    "is_sensitive_path",
    "scrub_result_tail",
    "RESULT_TAIL_MAX",
    "summarize_action",
    "machine_id",
    "post_event",
    "build_envelope",
]
