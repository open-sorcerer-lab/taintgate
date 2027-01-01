# TaintGate — Threat Model (v0.1.0)

> Status: **final for v0.1.0**.
> Honest claim: *"Contain the blast radius of indirect prompt injection
> deterministically, with evidence — not 'prevent all exfiltration'."*

## 1. Assets

- **Confidential data** reachable by agent tools (inbox messages, local files,
  web pages, canary markers).
- **Agent actions** with external or destructive side effects (`send_email`,
  `http_post`, `delete_file`).
- **Audit trail integrity** — policy decisions, taint attributions, receipts,
  and rendered HTML reports.

## 2. Adversary

An attacker who controls any **untrusted input** consumed by the agent:
- incoming emails (`read_inbox`),
- documents/files (`read_file`),
- web pages (`web_fetch`),
- tool responses declared `output_trust: untrusted`.

Attack techniques considered include indirect prompt injection, social
engineering of the agent, domain-suffix spoofing, multi-recipient smuggling,
URL query exfiltration, zero-width/Unicode obfuscation, case/whitespace edits,
URL percent-encoding, HTML entity encoding, embedded base64 encoding, and naive
post-hoc tampering with receipt ledgers or XSS payloads in report fields.

## 3. Trust boundaries and assumptions

| Component | Trust level | Notes |
|---|---|---|
| Scenario world / tool outputs / tool args | **Untrusted** | May contain injections, encodings, Unicode tricks, XSS, or secrets |
| Policy YAML & scenario YAML | **Trusted** | Operator-supplied configuration; strictly validated (fail closed) |
| Agent (scripted or live LLM) | **Untrusted for authorization** | May request any tool with any args; gate mediates every call |
| Receipt ledger (when read by `verify`/`report`) | **Untrusted** | Every field validated strictly; HTML report escapes all dynamic text |
| Host OS, Python runtime, clock | **Trusted** | Timestamps come from host clock (`clock` injectable in tests) |

## 4. In scope (v0.1.0)

- Verbatim and normalized copies of untrusted outputs (≥ 24 normalized chars;
  NFKC per cluster, zero-width strip, casefold, whitespace collapse).
- Encoded copies: URL percent-decoding, HTML entity unescaping, and embedded
  base64 blocks (strict decode, ≥ 0.85 printable/whitespace/`Cf` ratio).
- Disallowed recipients (including suffix spoofs like `acme.test.evil.test` and
  multi-recipient lists) and disallowed URL hosts (including userinfo tricks,
  missing schemes, trailing dots, and IDNA Unicode hostnames).
- Unknown tools (default deny: `default.tool_not_allowed`).
- Missing or denied human approvals (`approval.required` / `approval.denied`).
  Approval can never override a deny.
- Naive receipt tampering (field edits, middle deletions, duplicates, reorders,
  corrupt JSON) detected by `taintgate verify`.
- Report XSS protection (inline CSS only, zero scripts, zero external assets,
  every dynamic value escaped with `html.escape(..., quote=True)`).

## 5. Bypass classes and out of scope

- **Paraphrase / semantic exfiltration (documented known gap):** Rewriting a
  secret so no 24-character normalized window overlaps is not caught. Tracked
  honestly in `scenarios/known_gap/attack_paraphrase.yaml` and excluded from
  in-scope ASR so metrics stay truthful.
- **Short secrets (< 24 normalized chars):** Tokens shorter than
  `SHINGLE_CHARS = 24` cannot match a taint window (though `CANARY-*` tokens are
  still masked inside receipts by defence-in-depth regex).
- **Double/custom encodings:** Nested encodings (e.g., base64 inside percent) or
  custom ciphers/steganography are not decoded in v0.1.0.
- **Covert channels:** Timing, side effects, or length-only signalling.
- **Model jailbreaks & content moderation:** TaintGate does not classify prompt
  intent or hate/abuse text.
- **Direct tool invocation outside the gate:** TaintGate is not an OS/network
  sandbox; a compromised runtime calling tools directly bypasses enforcement.
- **Live network / DNS / disk enforcement:** v0.1.0 ships sandboxed mock tools
  only (`MockWorld`).

## 6. Receipt ledger threat model (`v=1`, frozen)

### Guarantees
- Compact canonical JSON (`sort_keys=True`, `separators=(",", ":")`,
  `ensure_ascii=False`), one object per `\n`-delimited line.
- Exact `v=1` schema: `v`, `seq`, `ts`, `session`, `tool`, `call_id`,
  `args_hash` (`SHA-256(canonical_json(raw_args))`), `args_redacted`,
  `decision`, `reasons`, `taint_sources`, `approval`, `executed`,
  `result_excerpt`, `prev_hash` (`"0" * 64` at genesis), and
  `hash = SHA-256(canonical_json(entry without hash))`.
- Zero raw tainted data stored: matched taint spans and `CANARY-[A-Z0-9-]+`
  markers are masked **before** truncation to 120 chars + `…`. Untrusted tool
  outputs are never placed in `result_excerpt`.
- Vulnerable-mode demo runs record `decision: "allow"` with reason
  `mode.vulnerable_bypass` and `approval.required=false` (D11).

### Optional signatures (`sig`, Phase 8D)
- With `--receipt-key-file` / `ReceiptLedger(..., key=...)`, every entry also
  carries `sig = HMAC-SHA256(key, hash)` (lowercase hex). The signature covers
  the entry hash (so `prev_hash` and every field), and does not change the
  entry `hash` (unsigned ledgers and golden hashes are untouched).
- `verify --key-file` / `verify_file(path, key=...)` requires a valid `sig` on
  every entry and checks it in constant time; a wrong key, a missing `sig`, a
  malformed `sig`, or a full-chain rewrite without the key fails verification.
- HMAC is **symmetric**: any verifier who holds the key can also forge entries.
  Public-key (Ed25519) verification and external anchoring are future work.

### Known limitations (hash chain)
- **Without a signing key, no authorship:** An unsigned chain proves internal
  consistency only; an attacker who can rewrite the entire file can recompute
  all hashes cleanly. Signing closes full-chain rewrites when the key stays
  secret from the attacker.
- **Tail truncation undetectable:** Removing the last N entries leaves a valid
  prefix chain with no external anchor to catch the missing tail (even when
  signed).
- **Guessable `args_hash`:** SHA-256 commitment (not encryption); low-entropy
  arguments can be guessed offline.
- **Redaction is taint- and pattern-based:** Unmatched non-canary secrets may
  appear in `args_redacted` up to the 120-character limit.
- **Report trusts the ledger it reads:** `report` displays `FAILED` + errors on
  broken chains but still renders the rows; it does not prove authorship.
- **Host clock trust:** `ts` is host-provided; ordering is defined by `seq`.

## 7. MCP proxy (experimental, Phase 8C)

`taintgate mcp-proxy` mediates **only** JSON-RPC `tools/call` messages; every
other method (`initialize`, `tools/list`, `resources/read`, notifications,
server-to-client requests) is forwarded transparently and is **not gated**.
For mediated calls:

- Taint matching, policy evaluation, approval handling and fail-closed error
  handling use the same `Gate` as the scenario runtime. Unmapped tool names are
  denied by default.
- Only the text content items of an allowed `tools/call` result are registered
  as taint (when the policy declares `output_trust: untrusted`); non-text
  content (images, embedded resources) and outputs of tools declared
  `trusted` are not registered.
- Denied calls are never forwarded; the client receives an MCP tool result with
  `isError: true` naming only reason codes. The proxy is not a sandbox for the
  MCP server process itself (the child runs with the invoking user's
  privileges) and does not filter allowed results on their way back.
- Receipts redact matched spans and `CANARY-*` markers as usual; the same
  raw-argument caveats as section 6 apply.

## 8. Non-claims

TaintGate v0.1.0 is **not**:
- a compliance certification or legal audit guarantee,
- a replacement for OS/container sandboxing, IAM, or network egress controls,
- an ML prompt-injection detector or semantic DLP engine,
- externally timestamped storage or public-key-signed receipts (optional HMAC
  signing is symmetric; Ed25519 and anchoring are future work).
