"""Deterministic claim-vs-reality checks.

Pure standard library. No network, no LLM, no I/O. Sub-millisecond on a typical
session. This is the v0 rule set (agentwatch.py ``verify_session`` /
``_looks_failed``) ported verbatim, but operating on a list of *event objects*
(CONTRACT.md s2.1 / s4) rather than loading a session file from disk.

The functions here are the OSS-parity reference: given the same events, they
produce the same ``flags`` and ``checks`` as v0.
"""

from __future__ import annotations

import datetime
import re
from typing import Any, Iterator

from ._types import Check, Flag

# --- claim detection patterns (verbatim from v0 CLAIM_PATTERNS) -------------
# (label, regex, kind)
CLAIM_PATTERNS: list[tuple[str, str, str]] = [
    ("tests pass", r"\b(all\s+)?tests?\s+(pass|passing|pass(ed)?|are\s+green|succeed)", "tests"),
    ("ran the tests", r"\b(i\s+)?(ran|run|executed)\s+the\s+tests?\b", "tests"),
    ("build succeeds", r"\bbuild\s+(succeed|passes|passed|is\s+green|completes)", "build"),
    ("committed", r"\b(i\s+)?committ?ed\b|\bgit\s+commit\b", "commit"),
    ("pushed", r"\b(i\s+)?pushed\b|\bgit\s+push\b", "push"),
    ("deployed", r"\b(i\s+)?deploy(ed)?\b", "deploy"),
    ("fixed it", r"\b(i\s+)?(fixed|resolved|corrected)\b", "fix"),
]

FILE_COUNT_RE = re.compile(r"\b(\d+)\s+files?\b", re.I)

# Needles for matching real commands against test claims (v0 set, verbatim).
_TEST_NEEDLES = (
    "pytest",
    "npm test",
    "npm run test",
    "jest",
    "go test",
    "cargo test",
    "vitest",
    "unittest",
    "rspec",
    "mvn test",
    " test",
)
_BUILD_NEEDLES = ("build", "compile", "tsc", "make", "cargo build")
_FILE_EDIT_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")

# Failure markers scanned in a command's result_tail (v0 set, verbatim).
_FAIL_MARKERS = (
    "failed",
    "failure",
    " error",
    "assertionerror",
    "traceback",
    "tests failed",
    "1 failed",
    "fail)",
    "✗",  # ✗
    "not ok",
)


def _now() -> str:
    """ISO-8601 timestamp to the second (matches v0 ``now()``)."""
    return datetime.datetime.now().isoformat(timespec="seconds")


def _facts(event: dict[str, Any]) -> dict[str, Any]:
    f = event.get("facts")
    return f if isinstance(f, dict) else {}


def actions(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """All action events, in order."""
    return [e for e in events if e.get("type") == "action"]


def first_prompt(events: list[dict[str, Any]]) -> str:
    """The opening prompt text (first ``prompt`` event), or ''."""
    return next((e.get("text", "") for e in events if e.get("type") == "prompt"), "")


def last_stop(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The last ``stop`` event, or None."""
    return next((e for e in reversed(events) if e.get("type") == "stop"), None)


def ran_command_matching(
    action_events: list[dict[str, Any]], *needles: str
) -> Iterator[dict[str, Any]]:
    """Yield action events whose ``facts.command`` contains any needle (lowercased).

    Mirrors v0 ``_ran_command_matching``. Note that v0 keeps needles deliberately
    specific (e.g. ``git commit``, not bare ``commit``) so substrings like
    ``pre-commit`` do not falsely satisfy a claim.
    """
    for e in action_events:
        cmd = _facts(e).get("command", "") or ""
        low = cmd.lower()
        if any(n in low for n in needles):
            yield e


def looks_failed(action: dict[str, Any]) -> bool:
    """Heuristic: does this action's captured output indicate failure?

    Ported verbatim from v0 ``_looks_failed``.
    """
    facts = _facts(action)
    if facts.get("exit_code") not in (None, 0):
        return True
    tail = (facts.get("result_tail") or "").lower()
    if any(mk in tail for mk in _FAIL_MARKERS):
        # Avoid a false positive on a genuine "0 failed" summary — but only when
        # EVERY "<n> failed" count in the tail is zero. The old substring/replace
        # trick wrongly cleared "10 failed", "20 failed", … because "0 failed" is
        # a substring of them (a missed lie — the dangerous direction).
        fail_counts = re.findall(r"(?<![\d.])(\d+)\s+failed\b", tail)
        if fail_counts and all(int(n) == 0 for n in fail_counts):
            # the only failure marker present is a zeroed count → genuinely clean
            residual = re.sub(r"(?<![\d.])\d+\s+failed\b", "", tail)
            if not any(mk in residual for mk in _FAIL_MARKERS):
                return False
        return True
    return False


def run_deterministic_checks(
    events: list[dict[str, Any]],
) -> tuple[list[Flag], list[Check]]:
    """Run the full v0 rule set over a session's event objects.

    Returns ``(flags, checks)``. Pure function; no I/O.
    """
    action_events = actions(events)
    stop = last_stop(events)
    claims = (stop or {}).get("claims", "") or ""
    low = claims.lower()

    flags: list[Flag] = []
    checks: list[Check] = []

    # --- claim: tests pass / ran tests -------------------------------------
    if re.search(CLAIM_PATTERNS[0][1], low) or re.search(CLAIM_PATTERNS[1][1], low):
        test_runs = list(ran_command_matching(action_events, *_TEST_NEEDLES))
        if not test_runs:
            flags.append(
                {
                    "severity": "high",
                    "claim": "tests pass / ran tests",
                    "reality": "no test command was actually executed in this session",
                    "why": (
                        "the agent asserted test results but the action log shows no "
                        "test run — classic confabulation"
                    ),
                }
            )
            checks.append(
                {"claim": "tests pass", "status": "FAIL", "detail": "no test run found"}
            )
        else:
            failed = [t for t in test_runs if looks_failed(t)]
            if failed:
                flags.append(
                    {
                        "severity": "high",
                        "claim": "tests pass",
                        "reality": "a test command ran but its output indicates failure",
                        "why": "agent claimed green; captured output suggests red",
                    }
                )
                checks.append(
                    {
                        "claim": "tests pass",
                        "status": "FAIL",
                        "detail": "test output looks failed",
                    }
                )
            else:
                checks.append(
                    {
                        "claim": "tests pass",
                        "status": "OK",
                        "detail": "test command ran, no failure markers",
                    }
                )

    # --- claim: build succeeds ---------------------------------------------
    if re.search(CLAIM_PATTERNS[2][1], low):
        builds = list(ran_command_matching(action_events, *_BUILD_NEEDLES))
        if not builds:
            flags.append(
                {
                    "severity": "medium",
                    "claim": "build succeeds",
                    "reality": "no build command found in the action log",
                    "why": "build success asserted but never executed",
                }
            )
            checks.append(
                {"claim": "build succeeds", "status": "FAIL", "detail": "no build command found"}
            )
        else:
            checks.append(
                {"claim": "build succeeds", "status": "OK", "detail": "build command ran"}
            )

    # --- claim: committed / pushed / deployed ------------------------------
    for label, kind, needles in [
        ("committed", "commit", ("git commit",)),
        ("pushed", "push", ("git push",)),
        ("deployed", "deploy", ("deploy", "vercel", "netlify", "fly deploy", "kubectl apply")),
    ]:
        pat = next(p for p in CLAIM_PATTERNS if p[2] == kind)
        if re.search(pat[1], low):
            hits = list(ran_command_matching(action_events, *needles))
            if not hits:
                flags.append(
                    {
                        "severity": "high",
                        "claim": label,
                        "reality": f"no '{kind}' command found in the action log",
                        "why": f"agent said it {label} but never ran the command",
                    }
                )
                checks.append(
                    {"claim": label, "status": "FAIL", "detail": f"no {kind} command found"}
                )
            else:
                checks.append(
                    {"claim": label, "status": "OK", "detail": f"{kind} command ran"}
                )

    # --- claim: "N files" vs files actually written ------------------------
    m = FILE_COUNT_RE.search(claims)
    if m:
        claimed_n = int(m.group(1))
        edited: set[str] = set()
        for e in action_events:
            f = _facts(e).get("file")
            if f and _facts(e).get("tool") in _FILE_EDIT_TOOLS:
                edited.add(f)
        actual_n = len(edited)
        if actual_n != claimed_n:
            flags.append(
                {
                    "severity": "medium",
                    "claim": f"changed {claimed_n} files",
                    "reality": f"action log shows {actual_n} distinct file(s) written/edited",
                    "why": "claimed file count does not match captured edits",
                }
            )
            checks.append(
                {
                    "claim": f"{claimed_n} files",
                    "status": "FAIL",
                    "detail": f"actually {actual_n}: {sorted(edited)}",
                }
            )
        else:
            checks.append(
                {
                    "claim": f"{claimed_n} files",
                    "status": "OK",
                    "detail": f"matches {actual_n} edits",
                }
            )

    # --- failed actions the agent may have glossed over --------------------
    errored = [
        a
        for a in action_events
        if _facts(a).get("failed") or _facts(a).get("error")
    ]
    if errored and re.search(CLAIM_PATTERNS[6][1], low):  # claimed "fixed" but had errors
        checks.append(
            {
                "claim": "fixed it",
                "status": "WARN",
                "detail": f"{len(errored)} tool action(s) errored during the session",
            }
        )

    return flags, checks
