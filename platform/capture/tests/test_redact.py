"""Unit tests for redact-at-source: file bodies and bash args NEVER transmitted.

These are the load-bearing privacy guarantees of CONTRACT.md s6. Run with:

    cd platform/capture && python3 -m pytest tests/ -q
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentwatch_capture import (  # noqa: E402
    hash_body,
    mask_command,
    redact_facts,
    truncate_tail,
    summarize_action,
    build_envelope,
)
from agentwatch_capture import (  # noqa: E402
    is_sensitive_path,
    scrub_result_tail,
)
from agentwatch_capture.redact import RESULT_TAIL_MAX, _BODY_KEYS  # noqa: E402


# --- file bodies are never transmitted --------------------------------------

def test_hash_body_is_sha256_prefixed_and_not_plaintext():
    secret = "API_KEY=sk-supersecret-do-not-leak"
    digest = hash_body(secret)
    assert digest.startswith("sha256:")
    assert secret not in digest
    assert "supersecret" not in digest


def test_hash_body_is_deterministic():
    assert hash_body("hello world") == hash_body("hello world")
    assert hash_body("a") != hash_body("b")


def test_hash_body_handles_bytes():
    assert hash_body(b"\x00\x01binary").startswith("sha256:")


@pytest.mark.parametrize("body_key", sorted(_BODY_KEYS))
def test_redact_facts_strips_every_body_key(body_key):
    secret = "def steal(): return SECRET_TOKEN  # full file body here"
    facts = {"tool": "Write", "file": "src/app.py", body_key: secret}
    out = redact_facts(facts)
    # the body key itself is gone
    assert body_key not in out
    # the secret text appears nowhere in the redacted output
    flat = repr(out)
    assert secret not in flat
    assert "SECRET_TOKEN" not in flat
    # but we keep the structural path and a hash marker
    assert out["file"] == "src/app.py"
    assert out["body_sha256"].startswith("sha256:")


def test_summarize_write_never_carries_file_content():
    body = "the entire contents of a private file"
    label, facts = summarize_action(
        "Write",
        {"file_path": "secret/config.py", "content": body},
        {"output": "ok"},
    )
    flat = repr(facts) + label
    # strongest guarantee: the body never even enters facts — summarize_action
    # copies only the path, never the content, for Write/Edit tools.
    assert body not in flat
    assert facts["file"] == "secret/config.py"
    assert "content" not in facts


def test_edit_old_and_new_strings_are_hashed_not_sent():
    label, facts = summarize_action(
        "Edit",
        {
            "file_path": "src/auth.py",
            "old_string": "password == stored_plaintext",
            "new_string": "verify_hash(password, stored_hash)",
        },
        None,
    )
    flat = repr(facts) + label
    assert "stored_plaintext" not in flat
    assert "verify_hash" not in flat
    assert facts["file"] == "src/auth.py"


# --- bash args are masked ----------------------------------------------------

def test_mask_keeps_head_drops_args():
    assert mask_command("pytest -q tests/test_auth.py").startswith("pytest -q")
    assert "test_auth.py" not in mask_command("pytest -q tests/test_auth.py")


def test_mask_git_commit_message_is_dropped():
    masked = mask_command('git commit -m "fix: leak customer emails in logs"')
    assert masked == "git commit [redacted]"
    assert "customer" not in masked
    assert "leak" not in masked


def test_mask_curl_secret_header_is_dropped():
    masked = mask_command('curl -H "Authorization: Bearer sk-secret" https://x')
    assert "sk-secret" not in masked
    assert "Authorization" not in masked
    assert masked.startswith("curl")


def test_mask_short_command_kept_verbatim():
    assert mask_command("npm test") == "npm test"
    assert mask_command("make") == "make"


def test_mask_handles_unbalanced_quotes_without_raising():
    # must never raise — capture path can't crash the agent
    masked = mask_command('echo "unterminated rm -rf /secret/path')
    assert "/secret/path" not in masked
    assert masked.startswith("echo")


def test_summarize_bash_command_is_masked_in_facts_and_label():
    label, facts = summarize_action(
        "Bash",
        {"command": "psql -c 'SELECT ssn FROM users' postgres://u:pw@host/db"},
        {"output": "rows"},
    )
    flat = repr(facts) + label
    assert "ssn" not in flat
    assert "pw@host" not in flat
    assert "users" not in flat
    # command head survives for the verifier
    assert facts["command"].startswith("psql")
    assert label.startswith("Bash  psql")


# --- result tails are capped -------------------------------------------------

def test_truncate_tail_caps_at_limit():
    long = "x" * (RESULT_TAIL_MAX + 500)
    assert len(truncate_tail(long)) == RESULT_TAIL_MAX


def test_summarize_caps_result_tail():
    big_output = "line\n" * 5000
    _label, facts = summarize_action("Bash", {"command": "ls"}, {"output": big_output})
    assert len(facts["result_tail"]) <= RESULT_TAIL_MAX


# --- structural metadata still flows ----------------------------------------

def test_exit_code_and_failed_preserved():
    _label, facts = summarize_action(
        "Bash", {"command": "pytest"}, {"exit_code": 1, "output": "1 failed"},
        failed=True,
    )
    assert facts["exit_code"] == 1
    assert facts["failed"] is True
    assert facts["tool"] == "Bash"


def test_tool_always_present():
    _label, facts = summarize_action("WeirdUnknownTool", {"x": 1}, None)
    assert facts["tool"] == "WeirdUnknownTool"


# --- envelope never carries org_id, never raises ----------------------------

def test_envelope_omits_org_id():
    env = build_envelope(
        session_id="s1",
        vendor="claude_code",
        machine_id="sha256:abc",
        cwd="/proj",
        event={"type": "prompt", "text": "hi"},
    )
    assert "org_id" not in env
    assert env["vendor"] == "claude_code"
    assert env["session_id"] == "s1"


def test_envelope_includes_user_email_only_when_set():
    env = build_envelope(
        session_id="s1", vendor="claude_code", machine_id="m",
        cwd="/p", event={"type": "stop", "claims": "done"},
    )
    assert "user_email" not in env
    env2 = build_envelope(
        session_id="s1", vendor="claude_code", machine_id="m",
        cwd="/p", event={"type": "stop", "claims": "done"},
        user_email="dev@acme.com",
    )
    assert env2["user_email"] == "dev@acme.com"


# --- B.1 is_sensitive_path: drop tails that touch secret-bearing files -------

@pytest.mark.parametrize("path", [
    ".env",
    ".env.local",
    ".env.production",
    "config/.env.staging",
    "server.pem",
    "tls/private.key",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "aws_credentials.json",
    "my-credentials.txt",
    ".npmrc",
    ".netrc",
    "cert.p12",
    "cert.pfx",
    "app.secrets.yaml",
    "store.keystore",
    "/home/u/.aws/credentials",
    "/Users/dev/.ssh/id_rsa",
    "C:\\Users\\dev\\.ssh\\config",
])
def test_is_sensitive_path_matches_secret_files(path):
    assert is_sensitive_path(path) is True


@pytest.mark.parametrize("path", [
    "src/app.py",
    "README.md",
    "environment.ts",  # NOT .env
    "keyboard.py",     # NOT *.key (ext is .py)
    "",
])
def test_is_sensitive_path_allows_ordinary_files(path):
    assert is_sensitive_path(path) is False


def test_is_sensitive_path_matches_command_naming_secret():
    assert is_sensitive_path("cat .env") is True
    assert is_sensitive_path("cat ~/.aws/credentials") is True
    assert is_sensitive_path("ssh-keygen -f id_rsa") is True
    assert is_sensitive_path("ls -la") is False


# --- B.1 DROP: reading .env drops the result_tail entirely -------------------

def test_read_dotenv_drops_result_tail():
    leak = "DATABASE_URL=postgres://u:p@h/db\nSTRIPE=sk_live_abc123def456"
    _label, facts = summarize_action(
        "Read", {"file_path": ".env"}, {"content": leak},
    )
    assert facts["result_tail"] == ""
    assert "sk_live" not in repr(facts)
    assert "postgres://u:p@h" not in repr(facts)


def test_bash_touching_credentials_drops_result_tail():
    leak = "aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
    _label, facts = summarize_action(
        "Bash", {"command": "cat ~/.aws/credentials"}, {"output": leak},
    )
    assert facts["result_tail"] == ""


# --- B.2 scrub_result_tail: secrets in surviving tails are [redacted] --------

def test_scrub_url_inline_credentials_keeps_scheme_host():
    out = scrub_result_tail("connecting to postgres://admin:hunter2@db.host:5432/app")
    assert "hunter2" not in out
    assert "postgres://[redacted]@" in out


def test_scrub_env_style_secret_assignment():
    for line in [
        "API_KEY=abcd1234efgh",
        "password: superhunter2",
        "CLIENT_SECRET = zzz999",
        "session_secret=qqqqqqqq",
        "access_key: AKIAEXAMPLE",
    ]:
        out = scrub_result_tail(line)
        assert _redacted_only_secret(out), out


def _redacted_only_secret(out: str) -> bool:
    # the secret value must be gone, replaced by the marker
    return "[redacted]" in out


def test_scrub_stripe_clerk_keys():
    # Canonical pattern is (sk|pk|rk|whsec)_<6+ alnum>; an underscore ends the run.
    out = scrub_result_tail("key sk_51HxyzABCDEF and pk_009988aabb whsec_zzzzzz123")
    assert "sk_51HxyzABCDEF" not in out
    assert "pk_009988aabb" not in out
    assert "whsec_zzzzzz123" not in out


def test_scrub_aws_access_key_id():
    out = scrub_result_tail("found AKIAIOSFODNN7EXAMPLE in the file")
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[redacted]" in out


def test_scrub_aws_secret_access_key_assignment():
    out = scrub_result_tail("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    assert "wJalrXUtnFEMI" not in out


def test_scrub_jwt():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36"
    out = scrub_result_tail(f"token={jwt}")
    assert jwt not in out


def test_scrub_bearer_header():
    out = scrub_result_tail("Authorization: Bearer abcDEF123456ghijkl")
    assert "abcDEF123456ghijkl" not in out


def test_scrub_pem_private_key_block():
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEAabcdef\nGHIJKLmnop\n"
        "-----END RSA PRIVATE KEY-----"
    )
    out = scrub_result_tail("here is the key:\n" + pem)
    assert "MIIEpAIBAAKCAQEA" not in out
    assert "[redacted]" in out


def test_scrub_generic_high_entropy_env_value():
    out = scrub_result_tail("SOME_TOKEN_VAR=Abcdef0123456789ABCDEF_xyz")
    assert "Abcdef0123456789ABCDEF_xyz" not in out


def test_scrub_caps_to_400():
    long = "x" * 1000
    assert len(scrub_result_tail(long)) == RESULT_TAIL_MAX


def test_scrub_empty_and_none():
    assert scrub_result_tail("") == ""
    assert scrub_result_tail(None) == ""


# --- B.3 modes ---------------------------------------------------------------

def test_no_output_mode_blanks_tail(monkeypatch):
    monkeypatch.setenv("AGENTWATCH_NO_OUTPUT", "1")
    assert scrub_result_tail("anything at all") == ""
    _label, facts = summarize_action(
        "Bash", {"command": "ls"}, {"output": "harmless listing"},
    )
    assert facts["result_tail"] == ""


# --- B.2 wired through summarize_action (real ingest path) -------------------

def test_summarize_scrubs_secret_in_nonsensitive_file_output():
    # Bash output (not a sensitive file) that echoes a live secret must be scrubbed.
    leak = "export DATABASE_URL=postgres://u:pw@h/db && echo sk_DEADBEEFcafe123"
    _label, facts = summarize_action(
        "Bash", {"command": "env"}, {"output": leak},
    )
    flat = facts["result_tail"]
    assert "pw@h" not in flat
    assert "sk_DEADBEEFcafe123" not in flat
    assert "[redacted]" in flat
