# agentwatch — Trust & Inspectability

> agentwatch exists because an AI agent's self-report can't be trusted — you
> verify it against captured reality. The same standard applies to **us**: a tool
> that streams your prompts, tool calls, file paths, and command output to a
> server cannot ask to be trusted on marketing claims. It has to be *inspectable
> before it runs*, *minimal in what it sends*, and *runnable with zero egress* if
> you want. This document is the bar, and our honest status against it.

This is written in response to a real vendor-security review. Every "✅ done"
must be backed by readable code; every "🔲 todo" is not yet true and is not
claimed elsewhere. If marketing copy ever gets ahead of this file, **this file
wins** and the copy is the bug.

---

## 0. The gate: you can read it before you run it

| Item | Status | Plan |
|---|---|---|
| Public source repo (full client, end-to-end readable) | 🔲 todo | Public `github.com/daudgrewal/agentwatch` — **client only** (the single-file CLI + capture + verifier + docs). Not yet pushed; the strategy/platform/deploy configs stay in a separate private repo. |
| `pip install agentwatch` / `uvx agentwatch` (downloadable sdist) | 🔲 todo | Publish to PyPI (`scripts/publish.sh`). Until then `pipx install agentwatch` 404s — we will not advertise it as live. |
| `curl …/install.sh` one-liner | ✅ done | Served from `agentwatch.run/install.sh` → downloads the single, readable `agentwatch.run/agentwatch.py`. No PyPI/login needed. |
| Pinned + checksummed | ✅ done | `install.sh` fetches `agentwatch.run/agentwatch.py.sha256`, computes the SHA256 of the downloaded file, and **refuses to install on mismatch**. The expected digest is served alongside the file (`platform/web/public/agentwatch.py.sha256`). |
| Source linked from the site | ✅ done | Repo link (`github.com/daudgrewal/agentwatch`) plus Privacy/Terms/Security links are in `SiteFooter.tsx`; the install line is documented in docs and the dashboard Connect panel. |
| Exact hook payload documented | ✅ done | The 5 events + the literal command are in `agentwatch.py install()`; SECURITY.md §2 prints the verbatim JSON it writes. |

**The install path is now checksum-verified and the source is linked from the
site. The remaining gap is that the public client repo is not yet pushed, so
end-to-end vetting from a public GitHub mirror isn't possible today — and we say
so.**

---

## 1. What leaves the machine (data inventory)

The capture path transmits **only** these structured fields, per event:

- `tool` (e.g. `Bash`, `Edit`), `file` (path only), `exit_code`, `failed`
- `command`: **head only** — program + subcommand (`git commit`, `npm test`); all
  trailing args masked → `git commit [redacted]`
- `result_tail`: last 400 chars of output  ← **the risk surface, see §2**
- the user's prompt text; the agent's final summary ("claims")
- session id, vendor, a hashed machine id, optional user email

**Never transmitted:** file *bodies* (Edit/Write content) — SHA-256 hashed, never
sent. Bash argument values — masked. This is enforced in `redact_facts()` /
`mask_command()` in code (readable in the repo), and re-applied server-side as
defense-in-depth.

---

## 2. The reviewer's `result_tail` gap — closed

`result_tail` (command output / `Read` output, capped at 400 chars) is now
**default-deny scrubbed before it is stored or sent**, applied in
`summarize_action()` at the moment facts are built. A `DATABASE_URL`, a
`pk_/sk_` key, an AWS key, or a Bearer token in `cat .env`, `echo $DATABASE_URL`,
a dump, or a stack trace is dropped or `[redacted]`.

**Shipped (default-deny):**
- **Drops the result entirely** (`result_tail = ""`) for reads/commands touching
  secret-bearing files — `is_sensitive_path()` matches the file AND the raw bash
  command against `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`,
  `*credentials*`, `.npmrc`, `.netrc`, `*.p12`, `*.pfx`, `*secret*`, `.aws/*`,
  `.ssh/*`, `*.keystore`.
- **Scrubs `result_tail`** via `scrub_result_tail()` against a reviewable
  denylist before send: URLs with creds (keeps scheme+host), `KEY=value` env
  secret lines, `sk_`/`pk_`/`rk_`/`whsec_` keys, `AKIA…`,
  `aws_secret_access_key`, JWTs, `Bearer …`, `-----BEGIN … PRIVATE KEY-----`,
  and high-entropy `KEY=…`.
- **`AGENTWATCH_NO_OUTPUT=1`** max-privacy mode forces `result_tail = ""`
  unconditionally (verdict still works off exit codes + command head + claim
  diff).
- **Allowlist for structured fields** — only the enumerated fields are serialized
  — plus the denylist scrub for the one free-text field. Re-applied server-side
  as defense-in-depth.

Status: ✅ **done** — see REDACTION_SPEC.md §B and SECURITY.md §3.C.

---

## 3. Blast radius on a real repo

| Item | Status | Plan |
|---|---|---|
| Install scope | ✅ done | Default is **project-level** `./.claude/settings.json` (one repo); `--global` opts into `~/.claude` for all projects; `--repo` also commits a secret-free org marker. Monitoring the whole workstation is now a deliberate choice. (`install()` / `_install_claude_code()`.) |
| Env files / connection strings never transit | ✅ done | Covered by §2 — `is_sensitive_path()` drops sensitive-file reads and `scrub_result_tail()` scrubs secret shapes. |
| Local audit copy | ✅ done | `AGENTWATCH_AUDIT_LOG=~/aw-sent.jsonl` appends the **exact** post-redaction payload sent (JSONL), so you can diff what left your machine. Enforced in `_audit_egress()`; also written in `--local` mode. |
| Kill switch | ✅ done | Two: `AGENTWATCH_DISABLE=1` is a hard no-op checked first in `capture()`/`capture_local()` (before any stdin read or config load), and `agentwatch logout` clears the key (no key → no-op). |

---

## 4. Hook behavior (verifiable in code)

- **Non-blocking / bounded:** fire-and-forget in a daemon thread, 3s timeout,
  swallows every error, always exits 0. Cannot hang or block your agent. ✅
- **Single network destination:** `POST $AGENTWATCH_INGEST_URL/v1/events` over
  TLS (default `https://api.agentwatch.run`). One declared host. ✅ (documented)
- **No remote code execution:** the hook only *sends*. It never fetches-and-runs
  anything; there is no auto-update that pulls remote code. `install.sh`
  downloads the file once and **verifies its published SHA256 before installing**,
  refusing to install on mismatch. ✅
- **Gated:** no API key configured → capture is a silent no-op. ✅

---

## 5. Vendor identity, privacy, legal

| Item | Status | Plan |
|---|---|---|
| Privacy policy / Terms / DPA | ✅ done | `/privacy` + `/terms` pages are live (marketing routes); PRIVACY.md documents retention, deletion-on-request, and data residency (AWS us-east-1). |
| Sub-processors listed | ✅ done | PRIVACY.md §4 lists AWS (hosting), Clerk (auth). The optional LLM judge sends *actions+prompt* (never code) to Anthropic **only if you enable it** — opt-in, documented. |
| Named entity + security contact | ✅ done | `security@agentwatch.run` is the published security/privacy contact (SECURITY.md, PRIVACY.md, site footer). |
| Domain consistency | ✅ done | No `@agentwatch.dev` remains in the site/source; the contact is `@agentwatch.run` throughout. |
| Token provenance / rotation | n/a (yours) | Keys are org-scoped + individually revocable; rotate any key pasted into a transcript. |

---

## 6. The local-only escape hatch — **shipped**

For anyone who won't ship session data anywhere — including the original v0 design
— **`agentwatch --local`** (alias for `agentwatch local`) is a first-class
no-egress mode: ✅

- `agentwatch local install` wires hooks that run `agentwatch capture --local`,
  appending **redacted** events to `~/.agentwatch/local/<session>.jsonl` — no
  key, no network. The redaction (drop/scrub) is identical to the cloud path;
  only the destination differs.
- `agentwatch local verify [session]` (or `agentwatch --local verify`) runs the
  same deterministic claim-vs-action verifier **in-process** over the local
  events and prints a verdict (`OK` / `WARNINGS` / `DECEPTION SUSPECTED`). Pure,
  no I/O beyond reading the JSONL.
- Zero egress, no account. `AGENTWATCH_AUDIT_LOG` and `AGENTWATCH_DISABLE` are
  honored here too. It's the most trustworthy tier and a legitimate product.

---

## Go / no-go (what makes it installable)

1. ✅ Full source readable before running, pinned to a checksum.
2. ✅ Redaction in code, default-deny, env files + connection strings provably
   never transit (§2).
3. ✅ Privacy policy + retention/deletion + named entity.
4. ✅ Project-scoped install by default.
5. ✅ A no-egress local mode for the paranoid.

All five criteria are met in shipped code: the install path is checksum-verified
(#1), redaction is default-deny with env files/connection strings provably
dropped or scrubbed (#2), the privacy/terms pages + sub-processors + named
contact are live (#3), install defaults to project scope (#4), and the no-egress
local mode is first-class (#5). The only remaining close-out items are
operational, not code: pushing the **public client repo** to GitHub and
**publishing to PyPI** — both tracked as 🔲 todo in §0 and not advertised as live
until done.
