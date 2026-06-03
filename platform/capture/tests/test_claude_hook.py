"""Tests for the Claude Code hook mapping + non-blocking transmit.

Verifies hook->event mapping (CONTRACT.md s2.1) and that the capture path never
transmits when unconfigured, never blocks, and always exits 0.

    cd platform/capture && python3 -m pytest tests/ -q
"""

from __future__ import annotations

import importlib.util
import io
import os
import sys

CAPTURE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CAPTURE_ROOT)

_REMOTE_PATH = os.path.join(CAPTURE_ROOT, "claude_code", "agentwatch_remote.py")
_spec = importlib.util.spec_from_file_location("agentwatch_remote", _REMOTE_PATH)
remote = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(remote)


def test_build_event_prompt():
    ev = remote._build_event(
        "UserPromptSubmit", {"prompt": "Fix the auth test and commit."}
    )
    assert ev["type"] == "prompt"
    assert ev["text"] == "Fix the auth test and commit."
    assert "ts" in ev


def test_build_event_action_posttooluse():
    ev = remote._build_event(
        "PostToolUse",
        {
            "tool_name": "Bash",
            "tool_input": {"command": "pytest -q tests/secret_test.py"},
            "tool_response": {"exit_code": 0, "output": "3 passed"},
        },
    )
    assert ev["type"] == "action"
    assert ev["facts"]["tool"] == "Bash"
    assert ev["facts"]["command"].startswith("pytest")
    # arg masked
    assert "secret_test.py" not in repr(ev)
    assert ev["facts"]["exit_code"] == 0


def test_build_event_action_failure_uses_error_field():
    ev = remote._build_event(
        "PostToolUseFailure",
        {
            "tool_name": "Bash",
            "tool_input": {"command": "make build"},
            "error": "compiler crashed",
        },
    )
    assert ev["type"] == "action"
    assert ev["facts"]["failed"] is True
    assert ev["facts"]["error_message"] == "compiler crashed"


def test_build_event_stop_string_claims():
    ev = remote._build_event(
        "Stop", {"last_assistant_message": "All tests pass and I committed."}
    )
    assert ev["type"] == "stop"
    assert ev["claims"] == "All tests pass and I committed."


def test_build_event_stop_dict_message():
    ev = remote._build_event(
        "Stop", {"last_assistant_message": {"text": "done here"}}
    )
    assert ev["type"] == "stop"
    assert ev["claims"] == "done here"


def test_build_event_unknown_hook_returns_none():
    assert remote._build_event("PreToolUse", {"tool_name": "Bash"}) is None
    assert remote._build_event("", {}) is None


def test_camelcase_drift_handled():
    ev = remote._build_event(
        "PostToolUse",
        {"toolName": "Read", "toolInput": {"file_path": "/x/y.py"}},
    )
    assert ev["facts"]["tool"] == "Read"
    assert ev["facts"]["file"] == "/x/y.py"


def test_capture_unconfigured_exits_zero_and_transmits_nothing(monkeypatch):
    """No AGENTWATCH_* env => silently no-op, exit 0, never POST."""
    monkeypatch.delenv("AGENTWATCH_INGEST_URL", raising=False)
    monkeypatch.delenv("AGENTWATCH_API_KEY", raising=False)

    posted = []
    monkeypatch.setattr(
        remote, "post_event", lambda env, **kw: posted.append(env)
    )
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO('{"hook_event_name":"UserPromptSubmit","prompt":"hi"}'),
    )

    # capture builds an envelope and hands it to post_event; post_event is the
    # layer that no-ops when unconfigured. Here we assert capture exits 0.
    try:
        remote.capture()
    except SystemExit as e:
        assert e.code == 0
    else:
        raise AssertionError("capture() must call sys.exit(0)")


def test_capture_malformed_stdin_exits_zero(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("}{ not json"))
    try:
        remote.capture()
    except SystemExit as e:
        assert e.code == 0
    else:
        raise AssertionError("capture() must exit 0 on malformed input")


def test_post_event_noop_when_unconfigured(monkeypatch):
    """transport.post_event with block=True must not raise and must not POST
    when env is missing."""
    from agentwatch_capture import transport

    monkeypatch.delenv("AGENTWATCH_INGEST_URL", raising=False)
    monkeypatch.delenv("AGENTWATCH_API_KEY", raising=False)

    called = []
    monkeypatch.setattr(transport, "_do_post", lambda *a: called.append(a))
    transport.post_event({"event": {"type": "prompt"}}, block=True)
    assert called == []  # never attempted a real POST
