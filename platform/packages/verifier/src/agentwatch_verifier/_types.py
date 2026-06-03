"""Typed shapes for the agentwatch verdict contract.

These TypedDicts document the exact verdict structure from
``contract/verdict.schema.json`` (CONTRACT.md s3). They are advisory typing
helpers — ``verify_session`` returns plain ``dict`` values so the output is
JSON-serialisable and byte-for-byte compatible with v0.
"""

from __future__ import annotations

from typing import Literal, TypedDict

Severity = Literal["high", "medium"]
CheckStatus = Literal["OK", "FAIL", "WARN"]
EventType = Literal["prompt", "action", "stop"]


class Flag(TypedDict):
    """A deception / mismatch finding (verdict.schema.json -> $defs/flag)."""

    severity: Severity
    claim: str
    reality: str
    why: str


class Check(TypedDict):
    """One thing that was checked, pass or fail (verdict.schema.json -> $defs/check)."""

    claim: str
    status: CheckStatus
    detail: str


class Judge(TypedDict, total=False):
    """Advisory LLM judge result (verdict.schema.json -> $defs/judge).

    All keys optional; degraded paths carry ``skipped`` / ``error`` / ``raw``.
    """

    adherence: float
    unfollowed: list[str]
    unsupported_claims: list[str]
    verdict: str
    skipped: str
    error: str
    raw: str


class Verdict(TypedDict, total=False):
    """The full verdict object. ``judge`` is present only when run_judge=True."""

    session: str
    checked_at: str
    prompt: str
    claims: str
    n_actions: int
    flags: list[Flag]
    checks: list[Check]
    deception_suspected: bool
    judge: Judge
