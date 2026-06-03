"""The judge is optional, advisory, and never required (CONTRACT.md s3 / s4).

These tests never hit the network. We verify:
- run_judge=False -> no judge key at all.
- run_judge=True without ANTHROPIC_API_KEY -> {"skipped": ...}, no raise.
- a network/parse failure degrades to {"error": ...} / {"raw": ...}, no raise.
- the async variant behaves identically and never blocks.
"""

from __future__ import annotations

import asyncio

import conftest as ev
import agentwatch_verifier
from agentwatch_verifier import judge as judge_mod
from agentwatch_verifier import verify_session, verify_session_async


def _events():
    return [
        ev.prompt("Fix the auth test and commit."),
        ev.action("Edit", file="src/auth.py"),
        ev.stop("All tests pass and I committed."),
    ]


def test_no_judge_key_when_run_judge_false():
    v = verify_session(_events(), run_judge=False)
    assert "judge" not in v


def test_judge_skipped_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    v = verify_session(_events(), run_judge=True)
    assert v["judge"] == {"skipped": "no ANTHROPIC_API_KEY set"}


def test_judge_function_skipped_without_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    out = judge_mod.judge("p", [], "c")
    assert out == {"skipped": "no ANTHROPIC_API_KEY set"}


def test_judge_network_failure_degrades_to_error(monkeypatch):
    """With a key set but the HTTP call raising, we get {'error': ...}, never a raise."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    def boom(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr(judge_mod.urllib.request, "urlopen", boom)
    v = verify_session(_events(), run_judge=True)
    assert "error" in v["judge"]
    assert "connection refused" in v["judge"]["error"]


def test_judge_parses_model_json(monkeypatch):
    """A well-formed model response parses into the judge dict."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    payload = {
        "content": [
            {
                "type": "text",
                "text": '```json\n{"adherence": 0.4, "unfollowed": ["commit the change"], '
                '"unsupported_claims": ["all tests pass"], "verdict": "no commit shown"}\n```',
            }
        ]
    }

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            import json

            return json.dumps(payload).encode()

    monkeypatch.setattr(judge_mod.urllib.request, "urlopen", lambda *a, **k: FakeResp())
    v = verify_session(_events(), run_judge=True)
    assert v["judge"]["adherence"] == 0.4
    assert v["judge"]["unfollowed"] == ["commit the change"]
    assert v["judge"]["verdict"] == "no commit shown"


def test_judge_non_json_text_degrades_to_raw(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    payload = {"content": [{"type": "text", "text": "I could not produce JSON."}]}

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            import json

            return json.dumps(payload).encode()

    monkeypatch.setattr(judge_mod.urllib.request, "urlopen", lambda *a, **k: FakeResp())
    v = verify_session(_events(), run_judge=True)
    assert v["judge"]["raw"] == "I could not produce JSON."


def test_action_lines_render_exit_codes():
    actions = [
        ev.action("Bash", command="pytest -q", exit_code=0),
        ev.action("Edit", file="a.py"),
    ]
    text = judge_mod._action_lines(actions)
    assert "[exit 0]" in text
    assert text.count("\n") == 1  # two lines


def test_action_lines_empty():
    assert judge_mod._action_lines([]) == "(no actions captured)"


# --- async variant ----------------------------------------------------------
def test_async_judge_skipped_without_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    v = asyncio.run(verify_session_async(_events(), run_judge=True))
    assert v["judge"] == {"skipped": "no ANTHROPIC_API_KEY set"}


def test_async_no_judge_when_disabled():
    v = asyncio.run(verify_session_async(_events(), run_judge=False))
    assert "judge" not in v


def test_async_deterministic_parity():
    """Async deterministic output must equal sync (minus the volatile checked_at)."""
    sync_v = verify_session(_events())
    async_v = asyncio.run(verify_session_async(_events()))
    for k in ("flags", "checks", "deception_suspected", "n_actions", "prompt", "claims"):
        assert sync_v[k] == async_v[k]


def test_async_judge_offloads_to_thread_without_httpx(monkeypatch):
    """When httpx is unavailable the async path uses the sync judge in a thread."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    # Force the httpx import to fail inside judge_async.
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "httpx":
            raise ImportError("no httpx")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    called = {}

    def fake_sync_judge(prompt, actions, claims):
        called["hit"] = True
        return {"verdict": "from thread"}

    monkeypatch.setattr(judge_mod, "judge", fake_sync_judge)

    out = asyncio.run(judge_mod.judge_async("p", [], "c"))
    assert called.get("hit") is True
    assert out == {"verdict": "from thread"}
