# agentwatch

**An independent observer for AI coding agents.** It watches a coding-agent
session (Claude Code, and best-effort Cursor / Codex) from the outside and answers
one question:

> **Did the agent actually do what it said it did?**

An agent's final summary ("all tests pass, committed the fix") is its *story*.
agentwatch records, independently, what the agent *actually did* — every tool
call, command, and file edit — and diffs the story against the reality. Most
confabulations fall straight out of that diff:

- claims "tests pass" but never ran a test → flagged
- ran the tests, they failed, claims they passed → flagged
- says "committed" / "deployed" but no such command ran → flagged
- "updated 3 files" but only 1 was edited → flagged

The capture path **never blocks or slows the agent** — it's fire-and-forget and
swallows every error. Observing must not break the thing being observed.

## What this is

One small Python file (`agentwatch.py`), zero dependencies beyond Python 3.9+.
This is the **client**: the CLI, the capture hook, and the redaction logic.
It is **gated** — with no API key configured, the capture hook is a silent no-op
and nothing leaves your machine. The deterministic verdict (and an optional LLM
judge) run server-side, on your account.

What leaves your machine is deliberately minimal: tool name, file **path**, exit
code, masked command head, a short output tail, your prompt, and the agent's
claims. File bodies are SHA-256 hashed and command arguments are masked **before**
anything is sent. Full detail and the known gaps are in
[SECURITY.md](./SECURITY.md), [PRIVACY.md](./PRIVACY.md), and the normative
[REDACTION_SPEC.md](./REDACTION_SPEC.md).

## Install

```bash
curl -fsSL https://agentwatch.run/install.sh | sh
```

The installer picks the best available method (`uv` → `pipx` → `pip --user`) and
wires the Claude Code hooks for you.

**Verify before you run.** The installer self-verifies: it downloads
`agentwatch.py`, fetches the published SHA-256 from
`https://agentwatch.run/agentwatch.py.sha256`, and refuses to install on a
mismatch. You can also pin it yourself:

```bash
curl -fsSL https://agentwatch.run/agentwatch.py        -o agentwatch.py
curl -fsSL https://agentwatch.run/agentwatch.py.sha256 -o agentwatch.py.sha256
shasum -a 256 -c agentwatch.py.sha256   # must print: agentwatch.py: OK
```

The single file `agentwatch.py` is the entire client — read it before you run it.

Then log in and (if not already wired) install the hooks:

```bash
agentwatch login        # browser sign-in; or: --key <KEY> --url <URL>
agentwatch install      # wire the Claude Code hooks, then restart Claude Code (/hooks)
agentwatch status       # is capture active?
```

## Commands

```bash
agentwatch login [--key K] [--url U] [--email E]   # configure + verify the key (the gate)
agentwatch status                                  # show login state — is capture active?
agentwatch install [--tool claude-code|cursor|codex|replit] [--repo]
agentwatch uninstall                               # remove the hooks (home + project)
agentwatch dashboard                               # open your dashboard
agentwatch demo                                    # post a synthetic session to test the pipe
agentwatch logout                                  # clear the key — capture goes silent
```

## `--local` no-egress mode

A first-class **`agentwatch --local`** mode runs the same claim-vs-reality
verification entirely on your machine — redacted events are written to a local
JSONL file with **zero egress** and no account required:

```bash
agentwatch local install          # wire hooks that capture LOCALLY only
# use your agent normally, then:
agentwatch local verify           # deterministic verdict from the local file
```

The redaction (drop/scrub) is identical to the cloud path; the only difference is
the events are appended to `~/.agentwatch/local/<session>.jsonl` instead of being
POSTed. With no key configured, the cloud `capture` path is also a silent no-op.

## Privacy & security at a glance

- **Gated by the key.** No key → `capture` exits immediately, sends nothing.
- **Code never leaves the machine.** File bodies SHA-256 hashed; command args
  masked.
- **Single TLS endpoint.** One declared host (`https://api.agentwatch.run`),
  `POST /v1/events`. No remote code execution, no auto-update that pulls code.
- **Your key** lives in `~/.agentwatch/config.json` (`chmod 600`), never in your
  agent's settings file.
- **Output tail is default-deny scrubbed.** The short output tail (`result_tail`)
  is dropped entirely for secret-bearing files/commands (`.env`, `*.pem`,
  `*.key`, `.ssh/*`, `.aws/*`, …) and otherwise scrubbed against a reviewable
  denylist (inline-cred URLs, `sk_`/`pk_`/`whsec_` keys, AWS keys, JWTs, Bearer
  headers, PEM blocks, env-style secret assignments) before anything is stored or
  sent. `AGENTWATCH_NO_OUTPUT=1` empties the tail entirely; `AGENTWATCH_DISABLE=1`
  is a hard kill switch. The normative rules are in
  [REDACTION_SPEC.md](./REDACTION_SPEC.md).

## Documentation

- [SECURITY.md](./SECURITY.md) — data inventory, verbatim install hook JSON,
  redaction, endpoint, threat model, uninstall.
- [PRIVACY.md](./PRIVACY.md) — data collected, retention, deletion-on-request,
  residency (AWS us-east-1), sub-processors.
- [REDACTION_SPEC.md](./REDACTION_SPEC.md) — the normative, reviewable redaction
  spec.
- [TRUST.md](./TRUST.md) — honest status of every trust item (shipped vs. todo).

## License

MIT © 2026 Daud Grewal. See [LICENSE](./LICENSE).

## Maintainer & security contact

Maintained by **Daud Grewal**. Report security issues to
**security@agentwatch.run** (please do not open a public issue for
vulnerabilities).
