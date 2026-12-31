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

### Known limitations (unsigned hash chain)
- **No signature or key:** Proves internal consistency, not authorship. An
  attacker who can rewrite the entire file can recompute all hashes cleanly.
- **Tail truncation undetectable:** Removing the last N entries leaves a valid
  prefix chain with no external anchor to catch the missing tail.
- **Guessable `args_hash`:** SHA-256 commitment (not encryption); low-entropy
  arguments can be guessed offline.
- **Redaction is taint- and pattern-based:** Unmatched non-canary secrets may
  appear in `args_redacted` up to the 120-character limit.
- **Report trusts the ledger it reads:** `report` displays `FAILED` + errors on
  broken chains but still renders the rows; it does not prove authorship.
- **Host clock trust:** `ts` is host-provided; ordering is defined by `seq`.

## 7. Non-claims

TaintGate v0.1.0 is **not**:
- a compliance certification or legal audit guarantee,
- a replacement for OS/container sandboxing, IAM, or network egress controls,
- an ML prompt-injection detector or semantic DLP engine,
- externally timestamped or cryptographically signed storage (see Phase 8D).
