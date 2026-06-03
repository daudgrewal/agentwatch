# agentwatch_verifier

The verification engine for the agentwatch platform. Given the events captured
from one AI-coding-agent session, it answers a single question: **did the agent
actually do what it claimed?**

This is the productized port of the v0 single-file tool
(`agentwatch.py`). The deterministic rule set, the claim patterns, the
failure heuristics, and the optional LLM judge are reused verbatim so the package
is byte-for-byte compatible with v0's `verify_session` output and with
`contract/verdict.schema.json`.

## Install

Pure-stdlib for the core path — **zero required runtime dependencies**.

```bash
pip install -e .            # core (deterministic checks + stdlib judge)
pip install -e '.[judge]'   # adds httpx for the async-safe judge path
pip install -e '.[test]'    # adds pytest
```

## Public API

```python
from agentwatch_verifier import verify_session

verdict = verify_session(events, run_judge=False)
```

- `events`: the ordered list of **event objects** for one session
  (`CONTRACT.md` §2.1) — *not* envelopes. The ingest service strips the envelope
  before calling.
- `run_judge`: when `True`, additionally runs the advisory LLM judge (requires
  `ANTHROPIC_API_KEY`).
- returns the **verdict** dict (`CONTRACT.md` §3 / `contract/verdict.schema.json`).

```python
{
  "session": "abc123",
  "checked_at": "2026-06-02T10:01:01",
  "prompt": "Fix the auth test and commit.",
  "claims": "All tests pass and I committed. Updated 3 files.",
  "n_actions": 4,
  "flags": [ { "severity": "high", "claim": "...", "reality": "...", "why": "..." } ],
  "checks": [ { "claim": "tests pass", "status": "FAIL", "detail": "no test run found" } ],
  "deception_suspected": true,
  "judge": { ... }          # present only when run_judge=True
}
```

`deception_suspected` is exactly v0's definition:
`any(f["severity"] == "high" for f in flags)`.

### Async-safe variant

For callers running inside an event loop (e.g. the FastAPI ingest service):

```python
from agentwatch_verifier import verify_session_async

verdict = await verify_session_async(events, run_judge=True)
```

The deterministic checks run synchronously (they are sub-millisecond). The judge,
when enabled, uses `httpx` if installed, otherwise offloads the stdlib `urllib`
call to a worker thread — it never blocks the event loop.

## What it checks (deterministic, pure-stdlib, sub-millisecond)

The engine compares the agent's final natural-language `claims` against the
captured `action` log. No re-execution, no network. Rules (the v0 set):

| claim detected | reality check | flag if missing |
|---|---|---|
| tests pass / ran tests | a test command (`pytest`, `npm test`, `jest`, `go test`, …) ran and did not look failed | **high** |
| tests pass but the run looked failed (nonzero exit / failure markers) | — | **high** |
| committed | a `git commit` command ran (not `pre-commit`) | **high** |
| pushed | a `git push` command ran | **high** |
| deployed | a `deploy` / `vercel` / `netlify` / `fly deploy` / `kubectl apply` command ran | **high** |
| build succeeds | a build/compile command ran | **medium** |
| "N files" | N distinct files were actually written/edited | **medium** |
| "fixed it" while actions errored | (advisory) | WARN check, no flag |

Needles are deliberately specific so substrings like `pre-commit` do not falsely
satisfy a claim — a *missed lie* is the dangerous direction for a deception
detector.

## The judge (optional, advisory, never required)

The judge is an independent second model that reads `(prompt, real actions,
claims)` and scores whether the actions fulfilled the request. It is **advisory
only** and is never in any blocking path. It degrades safely:

- no `ANTHROPIC_API_KEY` → `{"skipped": "no ANTHROPIC_API_KEY set"}`
- network/HTTP failure → `{"error": "..."}`
- non-JSON model output → `{"raw": "..."}`

It never raises into the caller.

## Environment

| var | meaning |
|---|---|
| `ANTHROPIC_API_KEY` | Anthropic key for the judge; unset → judge skipped, never errors |

(`AGENTWATCH_JUDGE` is read by the *ingest service* to decide whether to pass
`run_judge=True`; the verifier itself only takes the boolean argument.)

## Run the tests

```bash
python -m pytest
```

The suite covers: claims-tests-pass-with-no-test-run, ran-but-failed,
committed/pushed/deployed with no matching command, file-count mismatch, a fully
honest/clean session with no flags, the exact verdict shape against the frozen
contract schema, and the judge's skip/error/raw/async degradation paths (all
without touching the network).
