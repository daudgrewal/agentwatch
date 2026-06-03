# agentwatch — Privacy

This describes what agentwatch collects, why, how long it is kept, how to have it
deleted, where it lives, and who processes it on our behalf. For the technical
detail of exactly which fields are transmitted and how they are redacted, see
[SECURITY.md](./SECURITY.md) and the normative
[REDACTION_SPEC.md](./REDACTION_SPEC.md).

Privacy / data contact: **security@agentwatch.run**.

---

## 1. What we collect

agentwatch is **gated**: with no API key configured, the capture hook is a silent
no-op and nothing is collected or transmitted. Once you log in and install the
hooks, the capture path transmits **only** the following per-event structured
data (full schema in SECURITY.md §1):

- **Tool actions** — tool name (e.g. `Bash`, `Edit`, `Read`), file **path**
  (never the file's contents), exit code, failure flag, and a short error string.
- **Masked commands** — only the command head (program + subcommand, e.g.
  `git commit`); all arguments are masked to `[redacted]`.
- **A short output tail** (`result_tail`) — the last 400 chars of tool output,
  **secret-scrubbed and default-deny**: dropped entirely for secret-bearing
  files/commands and scrubbed against a secret-shape denylist before send. See
  §6 below.
- **Body hashes** — a SHA-256 digest of any file body / patch text. The body
  itself is never sent.
- **Your prompts** — the prompt text you send to the agent.
- **The agent's claims** — the agent's final summary message.
- **Envelope metadata** — session id, vendor (`claude_code`), a **hashed** machine
  id (`sha256(hostname:mac)`, not the raw values), working directory, and your
  optional account email.

**We do not collect your source code.** File bodies and patch text are SHA-256
hashed before anything is sent; raw command arguments are masked. There is no
passthrough of arbitrary tool input or tool response — only the enumerated fields
are serialized.

### Account data

To operate your account we also process your authentication identity (handled by
Clerk — see §4) and the API key issued to you.

---

## 2. Why we collect it

The sole purpose is to verify, independently, whether your AI coding agent did
what it claimed: comparing the agent's stated actions ("tests pass", "committed")
against the captured record of what actually ran. The data is used to compute and
display verdicts on your dashboard. We do not sell your data or use it for
advertising.

---

## 3. Retention and deletion

- **Retention.** Session events and verdicts are retained for the life of your
  account so you can review past sessions. We may set a default retention window
  as the product matures; any such window will be documented here before it takes
  effect.
- **Deletion on request.** You can request deletion of your captured sessions
  and/or your account data at any time by emailing **security@agentwatch.run**.
  We will delete the associated session events and verdicts from the primary
  store. Routine backups are rotated on their normal cycle.
- **Stopping collection.** Run `agentwatch logout` (clears your key → capture
  no-ops) or `agentwatch uninstall` (removes the hooks) at any time. See
  SECURITY.md §5.

---

## 4. Data residency and sub-processors

- **Residency.** Captured data is hosted on **AWS, region `us-east-1`**.
- **Sub-processors:**
  - **AWS** — cloud hosting and storage (us-east-1).
  - **Clerk** — authentication / identity for your account and dashboard.
  - **Anthropic** — **only if you enable the optional LLM judge.** When enabled,
    the judge sends the agent's **actions and prompt text** (never your source
    code) to Anthropic to assist verdict reasoning. The judge is **opt-in**; with
    it disabled, no data is sent to Anthropic and verification runs deterministically
    server-side.

We will update this list before adding a new sub-processor that handles your data.

---

## 5. Security of your data

- The capture path transmits over a single TLS endpoint (`/v1/events`); see
  SECURITY.md §4.
- Your API key is stored locally in `~/.agentwatch/config.json` with `chmod 600`
  and is never written into your agent's settings file.
- Redaction is applied at the client and re-applied server-side as
  defense-in-depth.

---

## 6. How `result_tail` is protected

The short output tail (`result_tail`, capped at 400 chars) is **secret-scrubbed
with a default-deny posture** in shipped code, specified in
[REDACTION_SPEC.md](./REDACTION_SPEC.md) §B and enforced at the moment events are
built:

- It is **dropped entirely** (`result_tail = ""`) when the action reads or runs
  against a secret-bearing file/command — `.env`, `*.pem`, `*.key`, `id_rsa*`,
  `*credentials*`, `.npmrc`, `.netrc`, `*secret*`, `.aws/*`, `.ssh/*`, and more.
  So reading a `.env` file sends an empty tail.
- Any surviving tail is **scrubbed** against a reviewable denylist — URLs with
  inline credentials, env-style secret assignments, Stripe/Clerk keys
  (`sk_`/`pk_`/`rk_`/`whsec_`), AWS access keys (`AKIA…`), JWTs, `Bearer`
  headers, PEM private-key blocks, and high-entropy `KEY=…` lines — replacing
  each with `[redacted]` before send.

This over-redacts rather than under-redacts. For zero output risk, set
`AGENTWATCH_NO_OUTPUT=1`, which forces `result_tail` to `""` unconditionally. The
redaction is also re-applied server-side as defense-in-depth. SECURITY.md §3.C
and REDACTION_SPEC.md §B are the normative detail.

---

## 7. Changes

We will post material changes to this policy here and date them. Questions or
requests: **security@agentwatch.run**.
