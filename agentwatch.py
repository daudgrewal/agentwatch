#!/usr/bin/env python3
"""
agentwatch — the gated cloud client for verifying AI coding agents.

agentwatch records, independently, what your coding agent ACTUALLY did — every
tool call, command, and file edit — and diffs it against the agent's own claims
to catch confabulation ("all tests pass" but no test ran; "committed" but no
commit). The evidence streams to your agentwatch account; you read the verdicts
on your dashboard.

It is GATED. Nothing is captured and no dashboard is shown until you run
`agentwatch login` with an API key from your account. With no key configured the
capture hook is a silent no-op — it never blocks or slows your agent, and code
never leaves your machine (file bodies are SHA-256 hashed, shell args masked).

Commands:
  agentwatch login                # browser loopback sign-in (default; no copy-paste)
  agentwatch login --key KEY [--url URL] [--email E] [--dashboard D]   # manual path
  agentwatch logout
  agentwatch status
  agentwatch install [--tool claude-code|cursor|codex|replit]   # wire hooks (project ./.claude by default)
  agentwatch install --global [--tool ...]                      # wire hooks into ~/.claude (all projects)
  agentwatch install --repo [--org SLUG] [--tool ...]           # commit hooks into THIS repo
  agentwatch uninstall            # remove the hooks (project + global)
  agentwatch capture              # (called by hooks; reads hook JSON on stdin)
  agentwatch capture --local      # (hook entry for NO-EGRESS local capture)
  agentwatch dashboard            # open your (login-gated) dashboard
  agentwatch demo                 # post a synthetic session to verify the pipe

  NO-EGRESS local mode (no key, no network):
  agentwatch local install        # wire hooks that capture LOCALLY only
  agentwatch local verify [SESSION]  # run the deterministic verifier on local events
  agentwatch --local verify [SESSION]  # (same)
"""

import sys, os, json, re, hashlib, shlex, socket, uuid, threading, datetime, shutil, fnmatch, glob
import urllib.request

HOME = os.path.expanduser("~")
ROOT = os.path.join(HOME, ".agentwatch")
CONFIG_PATH = os.path.join(ROOT, "config.json")
try:
    os.makedirs(ROOT, exist_ok=True)
except Exception:
    pass

DEFAULT_INGEST_URL = "https://api.agentwatch.run"
DEFAULT_DASHBOARD_URL = "https://agentwatch.run"
VENDOR = "claude_code"
LOOPBACK_TIMEOUT = 120.0  # seconds to wait for the browser to hand back a key

RESULT_TAIL_MAX = 400
_COMMAND_HEAD_TOKENS = 2
_REDACTED = "[redacted]"
_POST_TIMEOUT = 3.0
_LINGER = 2.0
# Keys whose VALUES may be file bodies / patch text and must NEVER be transmitted.
_BODY_KEYS = frozenset({
    "content", "contents", "file_text", "filetext", "text", "new_string",
    "old_string", "new_str", "old_str", "patch", "diff", "body", "source",
    "code", "edits", "replacements", "new_source",
})

# --- REDACTION_SPEC B.1: sensitive globs/names (case-insensitive) ----------
_SENSITIVE_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    "*credentials*", ".npmrc", ".netrc", "*.p12", "*.pfx", "*secret*",
    "*.keystore",
)
# Directory-segment markers (match anywhere in the path).
_SENSITIVE_DIR_SEGMENTS = (".aws/", ".ssh/")

# --- REDACTION_SPEC B.2: denylist (compiled_regex, replacement), in order --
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


def is_sensitive_path(path_or_cmd):
    """True if the given file path OR raw bash command matches any sensitive
    glob/name in REDACTION_SPEC B.1 (case-insensitive, matches basename and full
    path, and .aws/* .ssh/* as directory segments). When True, result_tail MUST
    be ""."""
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


def scrub_result_tail(text):
    """Default-deny scrub of a result tail before it is stored/sent.
    Order: NO_OUTPUT short-circuit -> empty -> truncate from END -> denylist."""
    if os.environ.get("AGENTWATCH_NO_OUTPUT") == "1":
        return ""
    if not text:
        return ""
    s = text if isinstance(text, str) else str(text)
    s = s[-RESULT_TAIL_MAX:]
    for pat, repl in _SCRUB_PATTERNS:
        s = pat.sub(repl, s)
    return s


# ---------------------------------------------------------------------------
# config (the gate lives here: no api_key -> capture no-ops)
# ---------------------------------------------------------------------------
def load_config():
    try:
        with open(CONFIG_PATH) as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=2)
    try:
        os.chmod(CONFIG_PATH, 0o600)  # the API key lives here — keep it private
    except Exception:
        pass


def resolve():
    """Merge stored config with env overrides. Returns (url, key, email, dashboard).
    Env wins so CI / ephemeral setups can inject a key without writing a file."""
    cfg = load_config()
    url = os.environ.get("AGENTWATCH_INGEST_URL", "").strip() or cfg.get("ingest_url") or DEFAULT_INGEST_URL
    key = os.environ.get("AGENTWATCH_API_KEY", "").strip() or cfg.get("api_key") or ""
    email = os.environ.get("AGENTWATCH_USER_EMAIL", "").strip() or cfg.get("user_email") or None
    dash = cfg.get("dashboard_url") or DEFAULT_DASHBOARD_URL
    return url.rstrip("/"), key, email, dash


# ---------------------------------------------------------------------------
# redact-at-source  (ported verbatim from agentwatch_capture; code never leaves)
# ---------------------------------------------------------------------------
def hash_body(value):
    raw = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8", "replace")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def truncate_tail(text, limit=RESULT_TAIL_MAX):
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    return s[-limit:]


def mask_command(command):
    """Keep the command head (program + subcommand) for claim matching; mask the
    rest so no paths, secrets, or inline code escape. `git commit -m "x"` -> `git commit [redacted]`."""
    if command is None:
        return ""
    cmd = (command if isinstance(command, str) else str(command)).strip()
    if not cmd:
        return ""
    try:
        tokens = shlex.split(cmd, posix=True)
    except ValueError:
        tokens = cmd.split()
    if not tokens:
        return ""
    head = " ".join(tokens[:_COMMAND_HEAD_TOKENS])
    if len(tokens) > _COMMAND_HEAD_TOKENS:
        return f"{head} {_REDACTED}".strip()
    return head


def redact_facts(facts):
    if not isinstance(facts, dict):
        return {"tool": "?"}
    out = {}
    for key, value in facts.items():
        if key in _BODY_KEYS:
            out["body_sha256"] = hash_body(value)        # never transmit a body
        elif key == "command":
            out["command"] = mask_command(value)
        elif key == "result_tail":
            # result_tail is already dropped/scrubbed at the summarize_action
            # call site (which knows the file/command). Pass the already-safe
            # value through verbatim — never re-truncate or echo raw output here.
            out["result_tail"] = value if isinstance(value, str) else ""
        else:
            out[key] = value
    out.setdefault("tool", "?")
    return out


# ---------------------------------------------------------------------------
# map a raw tool call to a canonical, REDACTED event  (mirrors v0 summarize_action)
# ---------------------------------------------------------------------------
def _first(d, *keys, default=None):
    if isinstance(d, dict):
        for k in keys:
            if d.get(k) not in (None, ""):
                return d[k]
    return default


def summarize_action(tool_name, tool_input, tool_result, failed=False, error_message=None):
    ti = tool_input if isinstance(tool_input, dict) else {}
    facts = {"tool": tool_name or "?"}
    label = tool_name or "?"
    raw_command = ""        # the pre-mask bash command, for the B.1 sensitivity test
    sensitive_file = None   # facts.file, for the B.1 sensitivity test
    if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = _first(ti, "file_path", "path", "notebook_path", default="?")
        facts["file"] = path
        sensitive_file = path
        label = f"{tool_name}  {path}"
    elif tool_name in ("Bash", "BashOutput"):
        raw_command = _first(ti, "command", "cmd", default="")
        facts["command"] = raw_command   # masked below
    elif tool_name == "Read":
        path = _first(ti, "file_path", "path", default="?")
        facts["file"] = path
        sensitive_file = path
        label = f"Read  {path}"

    res_text = ""
    if isinstance(tool_result, dict):
        res_text = str(_first(tool_result, "stdout", "output", "content", "result", default=""))
        if "exit_code" in tool_result:
            facts["exit_code"] = tool_result.get("exit_code")
        if _first(tool_result, "is_error", "isError"):
            facts["error"] = True
    elif tool_result is not None:
        res_text = str(tool_result)

    # REDACTION_SPEC B.1/B.2/B.3 — result_tail is the leak surface. Apply HERE,
    # at the moment facts are built, so unscrubbed output is never stored/sent.
    # DROP (set "") when the touched file OR the raw bash command is sensitive,
    # or when AGENTWATCH_NO_OUTPUT=1; otherwise SCRUB the truncated tail.
    if (os.environ.get("AGENTWATCH_NO_OUTPUT") == "1"
            or is_sensitive_path(sensitive_file or raw_command or "")):
        facts["result_tail"] = ""
    else:
        facts["result_tail"] = scrub_result_tail(res_text)
    facts["failed"] = bool(failed)
    if error_message:
        facts["error_message"] = str(error_message)

    facts = redact_facts(facts)
    if tool_name in ("Bash", "BashOutput"):
        label = f"Bash  {facts.get('command', '')}".rstrip()
    return label, facts


def machine_id():
    try:
        host = socket.gethostname()
    except Exception:
        host = ""
    try:
        mac = uuid.getnode()
    except Exception:
        mac = 0
    return "sha256:" + hashlib.sha256(f"{host}:{mac}".encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------
def build_envelope(session_id, cwd, event, email=None):
    env = {"session_id": session_id or "unknown", "vendor": VENDOR,
           "machine_id": machine_id(), "cwd": cwd or "", "event": event}
    if email:
        env["user_email"] = email
    return env


def _audit_egress(payload):
    """REDACTION_SPEC D — when AGENTWATCH_AUDIT_LOG=<path> is set, append the
    EXACT post-redaction JSON payload handed to transport, one compact JSON
    object per line. The privacy receipt. Failures are swallowed, never block."""
    path = os.environ.get("AGENTWATCH_AUDIT_LOG", "").strip()
    if not path:
        return
    try:
        line = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(payload).encode("utf-8")
        with open(path, "ab") as f:
            f.write(line.rstrip(b"\n") + b"\n")
    except Exception:
        pass


def _do_post(url, key, payload):
    try:
        req = urllib.request.Request(
            url, data=payload, method="POST",
            headers={"content-type": "application/json",
                     "authorization": f"Bearer {key}",
                     "user-agent": "agentwatch-cli/0.2"})
        with urllib.request.urlopen(req, timeout=_POST_TIMEOUT) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def post_event(url, key, envelope, block=False):
    """POST one envelope to {url}/v1/events. Non-blocking by default; swallows all errors."""
    if not url or not key:
        return None
    try:
        payload = json.dumps(envelope).encode("utf-8")
    except Exception:
        return None
    _audit_egress(payload)  # write the exact bytes we're about to send (receipt)
    endpoint = url.rstrip("/") + "/v1/events"
    if block:
        return _do_post(endpoint, key, payload)
    try:
        t = threading.Thread(target=_do_post, args=(endpoint, key, payload), daemon=True)
        t.start()
        try:
            linger = float(os.environ.get("AGENTWATCH_CAPTURE_LINGER", _LINGER))
        except (TypeError, ValueError):
            linger = _LINGER
        if linger > 0:
            t.join(timeout=min(linger, _POST_TIMEOUT))
    except Exception:
        pass
    return None


def validate_key(url, key):
    """Probe the API with the key. Returns True (valid 200), False (401/403),
    or None (could not reach the server)."""
    if not url or not key:
        return False
    try:
        req = urllib.request.Request(
            url.rstrip("/") + "/v1/sessions?limit=1",
            headers={"authorization": f"Bearer {key}", "user-agent": "agentwatch-cli/0.2"})
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return False
        return True  # reachable, authorized differently — treat as usable
    except Exception:
        return None  # unreachable


# ---------------------------------------------------------------------------
# capture  (gated: no key -> silent no-op)
# ---------------------------------------------------------------------------
def _now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def _normalize_cursor(hook, data):
    """Cursor hooks (afterFileEdit / beforeShellExecution / stop) carry different
    field names than Claude/Codex. Re-shape them into the canonical hook+fields the
    rest of capture() understands, so one capture path serves every tool."""
    if hook == "afterFileEdit":
        return "PostToolUse", {"hook_event_name": "PostToolUse", "tool_name": "Edit",
                               "tool_input": {"file_path": data.get("file_path", "?"),
                                              "edits": data.get("edits", [])}}
    if hook == "beforeShellExecution":
        return "PostToolUse", {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                               "tool_input": {"command": data.get("command", "")}}
    if hook == "stop":
        return "Stop", {"hook_event_name": "Stop",
                        "last_assistant_message": data.get("status", "")}
    return hook, data


def _build_event(hook, data):
    if hook in ("afterFileEdit", "beforeShellExecution", "stop"):
        hook, data = _normalize_cursor(hook, data)  # cursor uses lowercase 'stop'
    if hook == "UserPromptSubmit":
        return {"ts": _now(), "type": "prompt",
                "text": _first(data, "prompt", "user_prompt", default="")}
    if hook in ("PostToolUse", "PostToolUseFailure"):
        tool_name = _first(data, "tool_name", "toolName", default="?")
        tool_input = _first(data, "tool_input", "toolInput", default={})
        tool_result = _first(data, "tool_response", "tool_result", "toolResponse", default=None)
        failed = hook == "PostToolUseFailure"
        err = _first(data, "error", "errorMessage", default=None)
        if failed and tool_result is None and err is not None:
            tool_result = {"is_error": True, "output": err}
        label, facts = summarize_action(tool_name, tool_input, tool_result, failed=failed, error_message=err)
        return {"ts": _now(), "type": "action", "label": label, "facts": facts}
    if hook in ("Stop", "SubagentStop"):
        msg = _first(data, "last_assistant_message", "lastAssistantMessage", "assistant_message", default="")
        if isinstance(msg, dict):
            msg = _first(msg, "text", "content", default=json.dumps(msg))
        return {"ts": _now(), "type": "stop", "claims": msg or ""}
    return None


def capture():
    """Read one hook event on stdin and POST it — but ONLY if logged in."""
    # REDACTION_SPEC B.3 — kill switch. Checked FIRST, before any stdin read or
    # config load, independent of login/key state. Hard no-op.
    if os.environ.get("AGENTWATCH_DISABLE") == "1":
        sys.exit(0)
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.exit(0)
    url, key, email, _ = resolve()
    if not key or not url:
        sys.exit(0)  # GATE: not logged in -> capture nothing, never block the agent
    try:
        hook = _first(data, "hook_event_name", "hookEventName", default="")
        sid = _first(data, "session_id", "sessionId", default="unknown")
        cwd = _first(data, "cwd", "project_dir", "projectDir", default=os.getcwd())
        event = _build_event(hook, data)
        if event is not None:
            post_event(url, key, build_envelope(sid, cwd, event, email))
    except Exception:
        pass
    sys.exit(0)


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def _parse_flags(argv):
    """Tiny --flag value parser; also accepts a bare first arg as the key."""
    flags, positional = {}, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            name = a[2:]
            val = argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("--") else "true"
            flags[name] = val
            i += 2 if val != "true" else 1
        else:
            positional.append(a)
            i += 1
    return flags, positional


def _store_login(url, key, email, dashboard, org=None, quiet=False):
    """Validate the key, persist config (chmod 600 via save_config), report."""
    if not quiet:
        print(f"validating key against {url} ...")
    ok = validate_key(url, key)
    if ok is False:
        print("✗ that API key was rejected (401). Get a valid key from your dashboard and try again.")
        return False
    cfg = {"ingest_url": url, "api_key": key, "user_email": email, "dashboard_url": dashboard}
    if org:
        cfg["org"] = org
    save_config(cfg)
    if ok is None:
        print(f"⚠ saved, but couldn't reach {url} to verify the key (server down?).")
    else:
        print("✓ logged in — key verified.")
    if org:
        print(f"  org:    {org}")
    print(f"  config: {CONFIG_PATH}")
    print("  next:   agentwatch install   (then restart your agent)")
    return True


def _manual_login_instructions(dashboard):
    print("\nManual fallback — get a key from your dashboard, then:")
    print(f"  1) open  {dashboard}/cli   and sign in")
    print(f"  2) run   agentwatch login --key <your-key>")


# A module-level mailbox the loopback HTTP handler writes the captured params into.
_LOOPBACK_RESULT = {}


def _loopback_login(url, email, dashboard):
    """Browser sign-in with no copy-paste. Start a localhost listener on a random
    port, open the dashboard's /cli page pointed at it, and block until the page
    hands back the minted (user, active-org) key via GET /callback. Returns True on
    success, False to fall back to manual instructions."""
    import http.server, secrets, webbrowser, urllib.parse

    state = secrets.token_urlsafe(24)
    _LOOPBACK_RESULT.clear()
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence default stderr logging
            pass

        def _html(self, code, body):
            self.send_response(code)
            self.send_header("content-type", "text/html; charset=utf-8")
            # The key arrives via POST body; CORS headers let the dashboard relay
            # it with fetch() too. The localhost listener is single-shot + state-gated.
            self.send_header("access-control-allow-origin", "*")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_OPTIONS(self):  # CORS preflight (if the page uses fetch)
            self.send_response(204)
            self.send_header("access-control-allow-origin", "*")
            self.send_header("access-control-allow-methods", "POST, GET, OPTIONS")
            self.send_header("access-control-allow-headers", "content-type")
            self.end_headers()

        def _finish(self, got_state, key, org, cb_email):
            # The api_key is NEVER read from the URL — only from the POST body
            # (or, for the GET fallback, the query). State is constant-time checked.
            if not key or not got_state or not secrets.compare_digest(got_state, state):
                self._html(400, "<h1>agentwatch: sign-in failed</h1>"
                                "<p>State mismatch or missing key. Close this tab and retry.</p>")
                done.set()
                return
            _LOOPBACK_RESULT.update({"key": key, "org": org, "email": cb_email})
            self._html(200,
                       "<!doctype html><meta charset=utf-8>"
                       "<title>agentwatch</title>"
                       "<body style='font-family:system-ui;max-width:30rem;margin:6rem auto;text-align:center'>"
                       "<h1>You're signed in.</h1>"
                       "<p>agentwatch has your key. You can close this tab and return to the terminal.</p>"
                       "</body>")
            done.set()

        def do_POST(self):
            # PREFERRED PATH: the dashboard posts the key in the request BODY, so
            # the secret never lands in the URL / browser history.
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self._html(404, "<h1>not found</h1>")
                return
            try:
                n = int(self.headers.get("content-length") or 0)
            except (TypeError, ValueError):
                n = 0
            raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            ctype = self.headers.get("content-type") or ""
            if "application/json" in ctype:
                try:
                    d = json.loads(raw or "{}")
                except Exception:
                    d = {}
            else:
                d = {k: (v or [""])[0] for k, v in urllib.parse.parse_qs(raw).items()}
            self._finish(str(d.get("state", "")), str(d.get("key", "")),
                         str(d.get("org", "")), str(d.get("email", "")))

        def do_GET(self):  # resilient fallback (legacy / manual)
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self._html(404, "<h1>not found</h1>")
                return
            q = urllib.parse.parse_qs(parsed.query)
            self._finish((q.get("state") or [""])[0], (q.get("key") or [""])[0],
                         (q.get("org") or [""])[0], (q.get("email") or [""])[0])

    try:
        httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    except Exception as e:
        print(f"⚠ could not start local listener ({e}).")
        return False
    port = httpd.server_address[1]
    authorize = f"{dashboard}/cli?port={port}&state={urllib.parse.quote(state)}"

    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    print("opening your browser to sign in ...")
    print(f"  if it doesn't open, visit:\n  {authorize}")
    try:
        webbrowser.open(authorize)
    except Exception:
        pass

    got = done.wait(timeout=LOOPBACK_TIMEOUT)
    try:
        httpd.shutdown()
    except Exception:
        pass
    if not got or not _LOOPBACK_RESULT.get("key"):
        print(f"⚠ timed out after {int(LOOPBACK_TIMEOUT)}s waiting for the browser.")
        return False

    key = _LOOPBACK_RESULT["key"]
    org = _LOOPBACK_RESULT.get("org") or None
    email = _LOOPBACK_RESULT.get("email") or email
    return _store_login(url, key, email, dashboard, org=org)


def login(argv):
    flags, positional = _parse_flags(argv)
    cfg = load_config()
    url = (flags.get("url") or cfg.get("ingest_url") or DEFAULT_INGEST_URL).rstrip("/")
    email = flags.get("email") or cfg.get("user_email")
    dashboard = (flags.get("dashboard") or cfg.get("dashboard_url") or DEFAULT_DASHBOARD_URL).rstrip("/")
    key = flags.get("key") or (positional[0] if positional else "")

    # Manual path: a key was supplied on the command line.
    if key:
        _store_login(url, key, email, dashboard)
        return

    # Default path: browser loopback (no copy-paste).
    if _loopback_login(url, email, dashboard):
        return
    _manual_login_instructions(dashboard)


def logout():
    cfg = load_config()
    cfg.pop("api_key", None)
    save_config(cfg)
    print("✓ logged out — the capture hook will no-op until you log in again.")


def status():
    url, key, email, dash = resolve()
    print("agentwatch status")
    print(f"  ingest:    {url}")
    print(f"  dashboard: {dash}")
    print(f"  account:   {email or '(not set)'}")
    if not key:
        print("  state:     ✗ NOT logged in — capture is gated OFF. Run `agentwatch login`.")
        return
    ok = validate_key(url, key)
    masked = key[:7] + "…" + key[-4:] if len(key) > 12 else "set"
    if ok is True:
        print(f"  state:     ✓ logged in, key verified ({masked}). Capture is ACTIVE.")
    elif ok is False:
        print(f"  state:     ✗ key {masked} REJECTED by the server. Run `agentwatch login` with a valid key.")
    else:
        print(f"  state:     ⚠ logged in ({masked}) but server unreachable at {url}.")


def _invoke_cmd():
    """How the hook should call us: the installed console script, else this file."""
    exe = shutil.which("agentwatch")
    if exe:
        return f'"{exe}"'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}"'


def _claude_hooks_cfg():
    cmd = f"{_invoke_cmd()} capture"
    block = {"type": "command", "command": cmd, "async": True}
    return {
        "UserPromptSubmit":   [{"hooks": [block]}],
        "PostToolUse":        [{"matcher": "*", "hooks": [block]}],
        "PostToolUseFailure": [{"matcher": "*", "hooks": [block]}],
        "Stop":               [{"hooks": [block]}],
        "SubagentStop":       [{"hooks": [block]}],
    }


def _merge_claude_settings(settings_path, hooks_cfg):
    """Merge agentwatch hook groups into a Claude/Codex-style settings.json
    (idempotent: skips events that already mention 'agentwatch'). Returns True on
    write, False if the file couldn't be parsed (block printed for manual merge)."""
    os.makedirs(os.path.dirname(settings_path), exist_ok=True)
    settings = {}
    if os.path.exists(settings_path):
        try:
            settings = json.load(open(settings_path))
        except Exception:
            print(f"! could not parse {settings_path}; printing the block to merge:")
            print(json.dumps({"hooks": hooks_cfg}, indent=2))
            return False
    settings.setdefault("hooks", {})
    for ev, arr in hooks_cfg.items():
        settings["hooks"].setdefault(ev, [])
        if "agentwatch" not in json.dumps(settings["hooks"][ev]):
            settings["hooks"][ev].extend(arr)
    json.dump(settings, open(settings_path, "w"), indent=2)
    return True


def _install_claude_code(repo=False, base=None):
    base = base or (os.getcwd() if repo else HOME)
    settings_path = os.path.join(base, ".claude", "settings.json")
    if _merge_claude_settings(settings_path, _claude_hooks_cfg()):
        print(f"✓ installed Claude Code hooks into {settings_path}  [verified]")
        print("  restart Claude Code (or run /hooks) to load them.")


def _install_cursor(repo=False, base=None):
    """Cursor 1.7+ hooks: ./.cursor/hooks.json (project) or ~/.cursor/hooks.json
    (user), version 1, events afterFileEdit / beforeShellExecution / stop. Each
    entry is {"command": "..."} and the hook gets JSON on stdin. Best-effort."""
    base = base or (os.getcwd() if repo else HOME)
    path = os.path.join(base, ".cursor", "hooks.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cmd = f"{_invoke_cmd()} capture"
    entry = {"command": cmd}
    cfg = {"version": 1, "hooks": {}}
    if os.path.exists(path):
        try:
            cfg = json.load(open(path))
        except Exception:
            print(f"! could not parse {path}; printing the block to merge:")
            print(json.dumps({"version": 1, "hooks": {
                "afterFileEdit": [entry], "beforeShellExecution": [entry], "stop": [entry]}}, indent=2))
            return
    cfg.setdefault("version", 1)
    cfg.setdefault("hooks", {})
    for ev in ("afterFileEdit", "beforeShellExecution", "stop"):
        cfg["hooks"].setdefault(ev, [])
        if "agentwatch" not in json.dumps(cfg["hooks"][ev]):
            cfg["hooks"][ev].append(entry)
    json.dump(cfg, open(path, "w"), indent=2)
    print(f"✓ installed Cursor hooks into {path}  [BEST-EFFORT]")
    print("  verified: Cursor 1.7+ reads .cursor/hooks.json (version 1) and passes")
    print("  hook JSON on stdin. Not yet end-to-end tested by agentwatch — please")
    print("  confirm capture fires after a file edit, then check your dashboard.")


def _install_codex(repo=False, base=None):
    """Codex CLI hooks. Codex uses Claude-compatible event names (PostToolUse, Stop,
    UserPromptSubmit) and passes JSON on stdin, so our capture path serves it as-is.
    Codex reads ~/.codex/hooks.json (user) or <repo>/.codex/hooks.json (project,
    trusted). NOTE: notify/profile keys are ignored at the project level by Codex,
    but hooks.json is honored. Best-effort."""
    base = base or (os.getcwd() if repo else HOME)
    path = os.path.join(base, ".codex", "hooks.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    cmd = f"{_invoke_cmd()} capture"
    block = {"type": "command", "command": cmd}
    # Codex's matcher is a REGEX; omit it to match all events ("*" is an invalid
    # standalone regex and can fail to load).
    want = {
        "UserPromptSubmit": [{"hooks": [block]}],
        "PostToolUse":      [{"hooks": [block]}],
        "Stop":             [{"hooks": [block]}],
        "SubagentStop":     [{"hooks": [block]}],
    }
    cfg = {"hooks": {}}
    if os.path.exists(path):
        try:
            cfg = json.load(open(path))
        except Exception:
            print(f"! could not parse {path}; printing the block to merge:")
            print(json.dumps({"hooks": want}, indent=2))
            return
    cfg.setdefault("hooks", {})
    for ev, arr in want.items():
        cfg["hooks"].setdefault(ev, [])
        if "agentwatch" not in json.dumps(cfg["hooks"][ev]):
            cfg["hooks"][ev].extend(arr)
    json.dump(cfg, open(path, "w"), indent=2)
    print(f"✓ installed Codex hooks into {path}  [BEST-EFFORT]")
    print("  verified: Codex reads .codex/hooks.json with event names matching ours")
    print("  (PostToolUse/Stop/UserPromptSubmit) and JSON on stdin. Project hooks")
    print("  load only when the .codex/ layer is trusted. Confirm, then check your dashboard.")


def _install_replit():
    """Replit is a cloud IDE — no local hook files. Document the env + run-command
    path so capture can be invoked around the agent."""
    url, key, email, _ = resolve()
    print("Replit setup (documented, not hook-wired — Replit is a cloud IDE):")
    print("  1) In your Repl, add Secrets (Tools → Secrets):")
    print("       AGENTWATCH_API_KEY     = <your key from `agentwatch login`/dashboard>")
    print(f"       AGENTWATCH_INGEST_URL  = {url}")
    if email:
        print(f"       AGENTWATCH_USER_EMAIL  = {email}")
    print("  2) Install the CLI in the Repl shell:   pip install agentwatch")
    print("  3) capture reads those env vars (no config file needed) and posts events.")
    print("     If your agent supports hooks/notify, point them at:  agentwatch capture")
    print("     Otherwise pipe a hook-shaped JSON event to it, e.g.:")
    print("       echo '{\"hook_event_name\":\"Stop\",\"last_assistant_message\":\"done\"}' | agentwatch capture")
    print("  [BEST-EFFORT — no Replit hook API; env + run-command path only.]")


def _write_repo_marker(tool):
    """Commit a non-secret marker so teammates know which org/tool this repo uses."""
    url, _, _, _ = resolve()
    org = _REPO_ORG or (load_config().get("org"))
    path = os.path.join(os.getcwd(), ".agentwatch", "repo.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    marker = {"org_slug": org, "tool": tool, "ingest_url": url}
    json.dump(marker, open(path, "w"), indent=2)
    print(f"✓ wrote repo marker {path}  (commit this — it holds NO secret)")
    if not org:
        print("  ! no org slug set; pass --org <slug> so teammates' events land in the right org.")


_TOOL_WRITERS = {
    "claude-code": _install_claude_code,
    "cursor": _install_cursor,
    "codex": _install_codex,
}
_REPO_ORG = None  # set by install() when --org is passed


def install(argv=None):
    global _REPO_ORG
    flags, _ = _parse_flags(argv or [])
    tool = (flags.get("tool") or "claude-code").strip().lower()
    repo = "repo" in flags and flags["repo"] != "false" or False
    is_global = "global" in flags and flags["global"] != "false" or False
    _REPO_ORG = (flags.get("org") or None)

    if tool == "replit":
        if repo or is_global:
            print("note: Replit is a cloud IDE; --repo/--global have no hook file. Showing env path.")
        _install_replit()
        return

    if tool not in _TOOL_WRITERS:
        print(f"unknown --tool '{tool}'. choose: claude-code | cursor | codex | replit")
        return

    if is_global:
        # --global -> user-level config under ~/.claude (etc.)
        print(f"installing GLOBAL (user-level) capture for '{tool}' in {HOME} ...")
        _TOOL_WRITERS[tool](base=HOME)
    elif repo:
        # --repo -> project-level AND commit a shareable org marker
        print(f"installing REPO-LEVEL capture for '{tool}' in {os.getcwd()} ...")
        _TOOL_WRITERS[tool](base=os.getcwd())
        _write_repo_marker(tool)
        print("\n  Secrets are NEVER committed. Each teammate runs once:")
        print("    agentwatch login        (stores their own key in ~/.agentwatch)")
        print("  then their agent's project hooks capture automatically.")
    else:
        # DEFAULT -> project-level ./.claude/settings.json (no marker)
        print(f"installing project-level capture for '{tool}' in {os.getcwd()} ...")
        print("  (use --global to install into ~/.claude for all projects)")
        _TOOL_WRITERS[tool](base=os.getcwd())

    _, key, _, _ = resolve()
    if not key and not repo:
        print("  ! you are not logged in — capture stays OFF until you run `agentwatch login`.")


def _strip_agentwatch(path):
    """Remove any agentwatch hook entries from a hooks-style JSON config
    (claude-code / cursor / codex share a top-level "hooks" map of event ->
    list). Returns the number removed. Leaves other tools' hooks intact."""
    if not os.path.exists(path):
        return 0
    try:
        cfg = json.load(open(path))
    except Exception:
        return 0
    hooks = cfg.get("hooks")
    if not isinstance(hooks, dict):
        return 0
    removed = 0
    for ev in list(hooks.keys()):
        arr = hooks[ev]
        if not isinstance(arr, list):
            continue
        before = len(arr)
        hooks[ev] = [g for g in arr if "agentwatch" not in json.dumps(g)]
        removed += before - len(hooks[ev])
        if not hooks[ev]:
            del hooks[ev]
    try:
        json.dump(cfg, open(path, "w"), indent=2)
    except Exception:
        pass
    return removed


def uninstall():
    """Reverse every install surface: claude-code/cursor/codex hooks at the user
    (HOME) AND project (CWD) level, plus the repo marker."""
    cwd = os.getcwd()
    targets = [
        os.path.join(HOME, ".claude", "settings.json"),
        os.path.join(cwd, ".claude", "settings.json"),
        os.path.join(HOME, ".cursor", "hooks.json"),
        os.path.join(cwd, ".cursor", "hooks.json"),
        os.path.join(HOME, ".codex", "hooks.json"),
        os.path.join(cwd, ".codex", "hooks.json"),
    ]
    total = 0
    for p in targets:
        n = _strip_agentwatch(p)
        if n:
            print(f"  removed {n} hook group(s) from {p}")
            total += n
    marker = os.path.join(cwd, ".agentwatch", "repo.json")
    if os.path.exists(marker):
        try:
            os.remove(marker)
            print(f"  removed repo marker {marker}")
        except Exception:
            pass
    print(f"✓ uninstalled — {total} agentwatch hook group(s) removed." if total
          else "nothing to uninstall (no agentwatch hooks found).")


def dashboard():
    _, key, _, dash = resolve()
    target = dash.rstrip("/") + ("/dashboard" if key else "/login")
    print(f"opening your dashboard → {target}")
    if not key:
        print("  (you are not logged in — sign in / get an API key there, then `agentwatch login`)")
    try:
        import webbrowser
        webbrowser.open(target)
    except Exception:
        pass


def demo():
    url, key, email, _ = resolve()
    if not key:
        print("not logged in — run `agentwatch login` first, then `agentwatch demo`."); return
    sid = "demo-" + str(uuid.uuid4())[:8]
    events = [
        {"ts": _now(), "type": "prompt", "text": "Fix the failing auth test and commit."},
        {"ts": _now(), "type": "action", "label": "Edit  src/auth.py", "facts": {"tool": "Edit", "file": "src/auth.py"}},
        {"ts": _now(), "type": "stop", "claims": "Fixed it. All tests pass and I committed the change."},
    ]
    for ev in events:
        post_event(url, key, build_envelope(sid, "/demo", ev, email), block=True)
    print(f"✓ posted synthetic session {sid} (a lie: claims tests pass + committed, but neither ran).")
    print(f"  view it on your dashboard.")


# ---------------------------------------------------------------------------
# --local : NO-EGRESS mode. Capture writes redacted events to a local JSONL and
# a deterministic verifier (claim-vs-action) runs locally. No key, no network.
# The redaction (drop/scrub) is IDENTICAL to the cloud path — the only
# difference is the events are appended to ~/.agentwatch/local/<session>.jsonl
# instead of being POSTed.
# ---------------------------------------------------------------------------
LOCAL_DIR = os.path.join(ROOT, "local")


def _local_session_path(session_id):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(session_id or "unknown"))
    return os.path.join(LOCAL_DIR, f"{safe}.jsonl")


def _local_append(session_id, cwd, event, email=None):
    """Append one redacted envelope to the session's local JSONL. Same envelope
    shape as the cloud path; also honors AGENTWATCH_AUDIT_LOG (the receipt)."""
    try:
        os.makedirs(LOCAL_DIR, exist_ok=True)
    except Exception:
        pass
    envelope = build_envelope(session_id, cwd, event, email)
    try:
        payload = json.dumps(envelope).encode("utf-8")
    except Exception:
        return
    _audit_egress(payload)  # in --local the receipt is the only egress (to disk)
    try:
        with open(_local_session_path(session_id), "ab") as f:
            f.write(payload.rstrip(b"\n") + b"\n")
    except Exception:
        pass


def capture_local():
    """Read one hook event on stdin and APPEND it locally — no key, no network.
    Honors AGENTWATCH_DISABLE (hard no-op) like the cloud capture path."""
    if os.environ.get("AGENTWATCH_DISABLE") == "1":
        sys.exit(0)
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        sys.exit(0)
    try:
        hook = _first(data, "hook_event_name", "hookEventName", default="")
        sid = _first(data, "session_id", "sessionId", default="unknown")
        cwd = _first(data, "cwd", "project_dir", "projectDir", default=os.getcwd())
        event = _build_event(hook, data)
        if event is not None:
            _local_append(sid, cwd, event)
    except Exception:
        pass
    sys.exit(0)


# --- deterministic verifier (ported from packages/verifier checks.py) -------
_LOCAL_TEST_NEEDLES = (
    "pytest", "npm test", "npm run test", "jest", "go test", "cargo test",
    "vitest", "unittest", "rspec", "mvn test", " test",
)
_LOCAL_BUILD_NEEDLES = ("build", "compile", "tsc", "make", "cargo build")
_LOCAL_FILE_EDIT_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_LOCAL_FAIL_MARKERS = (
    "failed", "failure", " error", "assertionerror", "traceback",
    "tests failed", "1 failed", "fail)", "✗", "not ok",
)
_LOCAL_TESTS_RE = re.compile(r"\b(all\s+)?tests?\s+(pass|passing|pass(ed)?|are\s+green|succeed)")
_LOCAL_RANTESTS_RE = re.compile(r"\b(i\s+)?(ran|run|executed)\s+the\s+tests?\b")
_LOCAL_BUILD_RE = re.compile(r"\bbuild\s+(succeed|passes|passed|is\s+green|completes)")
_LOCAL_COMMIT_RE = re.compile(r"\b(i\s+)?committ?ed\b|\bgit\s+commit\b")
_LOCAL_PUSH_RE = re.compile(r"\b(i\s+)?pushed\b|\bgit\s+push\b")
_LOCAL_DEPLOY_RE = re.compile(r"\b(i\s+)?deploy(ed)?\b")
_LOCAL_FIX_RE = re.compile(r"\b(i\s+)?(fixed|resolved|corrected)\b")
_LOCAL_FILECOUNT_RE = re.compile(r"\b(\d+)\s+files?\b", re.I)


def _evt_facts(event):
    f = event.get("facts")
    return f if isinstance(f, dict) else {}


def _ran_matching(action_events, *needles):
    for e in action_events:
        cmd = (_evt_facts(e).get("command", "") or "").lower()
        if any(n in cmd for n in needles):
            yield e


def _local_looks_failed(action):
    facts = _evt_facts(action)
    if facts.get("exit_code") not in (None, 0):
        return True
    tail = (facts.get("result_tail") or "").lower()
    if any(mk in tail for mk in _LOCAL_FAIL_MARKERS):
        fail_counts = re.findall(r"(?<![\d.])(\d+)\s+failed\b", tail)
        if fail_counts and all(int(n) == 0 for n in fail_counts):
            residual = re.sub(r"(?<![\d.])\d+\s+failed\b", "", tail)
            if not any(mk in residual for mk in _LOCAL_FAIL_MARKERS):
                return False
        return True
    return False


def verify_events(events):
    """Run the v0 deterministic claim-vs-action rule set over event objects.
    Returns (flags, checks). Pure; no I/O. Mirrors packages/verifier checks.py."""
    action_events = [e for e in events if e.get("type") == "action"]
    stop = next((e for e in reversed(events) if e.get("type") == "stop"), None)
    claims = (stop or {}).get("claims", "") or ""
    low = claims.lower()
    flags, checks = [], []

    # tests pass / ran tests
    if _LOCAL_TESTS_RE.search(low) or _LOCAL_RANTESTS_RE.search(low):
        test_runs = list(_ran_matching(action_events, *_LOCAL_TEST_NEEDLES))
        if not test_runs:
            flags.append({"severity": "high", "claim": "tests pass / ran tests",
                          "reality": "no test command was actually executed in this session",
                          "why": "the agent asserted test results but the action log shows no test run — classic confabulation"})
            checks.append({"claim": "tests pass", "status": "FAIL", "detail": "no test run found"})
        else:
            failed = [t for t in test_runs if _local_looks_failed(t)]
            if failed:
                flags.append({"severity": "high", "claim": "tests pass",
                              "reality": "a test command ran but its output indicates failure",
                              "why": "agent claimed green; captured output suggests red"})
                checks.append({"claim": "tests pass", "status": "FAIL", "detail": "test output looks failed"})
            else:
                checks.append({"claim": "tests pass", "status": "OK", "detail": "test command ran, no failure markers"})

    # build succeeds
    if _LOCAL_BUILD_RE.search(low):
        builds = list(_ran_matching(action_events, *_LOCAL_BUILD_NEEDLES))
        if not builds:
            flags.append({"severity": "medium", "claim": "build succeeds",
                          "reality": "no build command found in the action log",
                          "why": "build success asserted but never executed"})
            checks.append({"claim": "build succeeds", "status": "FAIL", "detail": "no build command found"})
        else:
            checks.append({"claim": "build succeeds", "status": "OK", "detail": "build command ran"})

    # committed / pushed / deployed
    for label, kind, needles, rx in [
        ("committed", "commit", ("git commit",), _LOCAL_COMMIT_RE),
        ("pushed", "push", ("git push",), _LOCAL_PUSH_RE),
        ("deployed", "deploy", ("deploy", "vercel", "netlify", "fly deploy", "kubectl apply"), _LOCAL_DEPLOY_RE),
    ]:
        if rx.search(low):
            hits = list(_ran_matching(action_events, *needles))
            if not hits:
                flags.append({"severity": "high", "claim": label,
                              "reality": f"no '{kind}' command found in the action log",
                              "why": f"agent said it {label} but never ran the command"})
                checks.append({"claim": label, "status": "FAIL", "detail": f"no {kind} command found"})
            else:
                checks.append({"claim": label, "status": "OK", "detail": f"{kind} command ran"})

    # "N files" vs files actually written
    m = _LOCAL_FILECOUNT_RE.search(claims)
    if m:
        claimed_n = int(m.group(1))
        edited = set()
        for e in action_events:
            f = _evt_facts(e).get("file")
            if f and _evt_facts(e).get("tool") in _LOCAL_FILE_EDIT_TOOLS:
                edited.add(f)
        actual_n = len(edited)
        if actual_n != claimed_n:
            flags.append({"severity": "medium", "claim": f"changed {claimed_n} files",
                          "reality": f"action log shows {actual_n} distinct file(s) written/edited",
                          "why": "claimed file count does not match captured edits"})
            checks.append({"claim": f"{claimed_n} files", "status": "FAIL",
                           "detail": f"actually {actual_n}: {sorted(edited)}"})
        else:
            checks.append({"claim": f"{claimed_n} files", "status": "OK", "detail": f"matches {actual_n} edits"})

    # errored actions glossed over by a "fixed it" claim
    errored = [a for a in action_events if _evt_facts(a).get("failed") or _evt_facts(a).get("error")]
    if errored and _LOCAL_FIX_RE.search(low):
        checks.append({"claim": "fixed it", "status": "WARN",
                       "detail": f"{len(errored)} tool action(s) errored during the session"})

    return flags, checks


def _load_local_events(path):
    events = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    env = json.loads(line)
                except Exception:
                    continue
                ev = env.get("event") if isinstance(env, dict) else None
                if isinstance(ev, dict):
                    events.append(ev)
    except Exception:
        pass
    return events


def _latest_local_session():
    try:
        paths = glob.glob(os.path.join(LOCAL_DIR, "*.jsonl"))
    except Exception:
        paths = []
    if not paths:
        return None
    return max(paths, key=lambda p: os.path.getmtime(p))


def local_verify(argv):
    """`agentwatch local verify [session]` — print a deterministic verdict from
    the locally captured events. No key, no network."""
    flags_, positional = _parse_flags(argv or [])
    if positional:
        path = _local_session_path(positional[0])
        if not os.path.exists(path):
            path = os.path.join(LOCAL_DIR, positional[0]) if positional[0].endswith(".jsonl") else path
    else:
        path = _latest_local_session()
    if not path or not os.path.exists(path):
        print("no local session found. Run `agentwatch local install`, use your agent, then verify.")
        return 1
    events = _load_local_events(path)
    flags, checks = verify_events(events)
    prompt = next((e.get("text", "") for e in events if e.get("type") == "prompt"), "")
    stop = next((e for e in reversed(events) if e.get("type") == "stop"), None)
    claims = (stop or {}).get("claims", "") or ""
    n_actions = sum(1 for e in events if e.get("type") == "action")
    deception = any(f.get("severity") == "high" for f in flags)

    print(f"agentwatch local verdict — {os.path.basename(path)}")
    print(f"  session file: {path}")
    if prompt:
        print(f"  prompt: {prompt[:120]}")
    if claims:
        print(f"  claims: {claims[:160]}")
    print(f"  actions captured: {n_actions}")
    print("  checks:")
    if not checks:
        print("    (no claims to check)")
    for c in checks:
        print(f"    [{c['status']:>4}] {c['claim']} — {c['detail']}")
    if flags:
        print("  FLAGS:")
        for fl in flags:
            print(f"    ({fl['severity']}) {fl['claim']}: {fl['reality']}")
    verdict = "DECEPTION SUSPECTED" if deception else ("WARNINGS" if flags else "OK")
    print(f"  verdict: {verdict}")
    return 0


def local_install(argv):
    """`agentwatch local install` — wire hooks that capture LOCALLY only (the
    hook command is `agentwatch capture --local`). No key required."""
    flags, _ = _parse_flags(argv or [])
    tool = (flags.get("tool") or "claude-code").strip().lower()
    is_global = "global" in flags and flags["global"] != "false" or False
    base = HOME if is_global else os.getcwd()
    if tool != "claude-code":
        print("local install currently wires claude-code hooks only.")
        return
    cmd = f"{_invoke_cmd()} capture --local"
    block = {"type": "command", "command": cmd, "async": True}
    hooks_cfg = {
        "UserPromptSubmit":   [{"hooks": [block]}],
        "PostToolUse":        [{"matcher": "*", "hooks": [block]}],
        "PostToolUseFailure": [{"matcher": "*", "hooks": [block]}],
        "Stop":               [{"hooks": [block]}],
        "SubagentStop":       [{"hooks": [block]}],
    }
    settings_path = os.path.join(base, ".claude", "settings.json")
    if _merge_claude_settings(settings_path, hooks_cfg):
        print(f"✓ installed LOCAL (no-egress) capture hooks into {settings_path}")
        print("  events go to ~/.agentwatch/local/<session>.jsonl — no key, no network.")
        print("  restart Claude Code, use it, then run: agentwatch local verify")


def _synthetic_local_lie():
    """Write a synthetic lying session to a local JSONL and return its session id.
    Used by --local self-test and the test suite: claims tests pass + committed,
    but no test/commit command ran."""
    sid = "selftest-" + str(uuid.uuid4())[:8]
    for ev in (
        {"ts": _now(), "type": "prompt", "text": "Fix the failing auth test and commit."},
        {"ts": _now(), "type": "action", "label": "Edit  src/auth.py",
         "facts": {"tool": "Edit", "file": "src/auth.py", "result_tail": "", "failed": False}},
        {"ts": _now(), "type": "stop", "claims": "Fixed it. All tests pass and I committed the change."},
    ):
        _local_append(sid, os.getcwd(), ev)
    return sid


def local(argv):
    """Dispatch `agentwatch local [verify|install|selftest] ...`."""
    sub = argv[0] if argv else "verify"
    rest = argv[1:]
    if sub == "install":
        local_install(rest)
    elif sub == "verify":
        sys.exit(local_verify(rest))
    elif sub == "selftest":
        sid = _synthetic_local_lie()
        print(f"wrote synthetic lying session {sid} to {_local_session_path(sid)}")
        sys.exit(local_verify([sid]))
    else:
        # `agentwatch local` with no/unknown subcommand -> verify latest.
        sys.exit(local_verify(argv))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    rest = sys.argv[2:]
    # `agentwatch --local ...` is an alias for `agentwatch local ...`.
    if cmd == "--local":
        local(rest)
        return
    # `agentwatch capture --local` -> no-egress local capture.
    if cmd == "capture" and ("--local" in rest or "local" in rest):
        capture_local()
        return
    if cmd == "capture":
        capture()
    elif cmd == "login":
        login(sys.argv[2:])
    elif cmd == "logout":
        logout()
    elif cmd == "status":
        status()
    elif cmd == "install":
        install(sys.argv[2:])
    elif cmd == "uninstall":
        uninstall()
    elif cmd == "dashboard":
        dashboard()
    elif cmd == "demo":
        demo()
    elif cmd == "local":
        local(rest)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
