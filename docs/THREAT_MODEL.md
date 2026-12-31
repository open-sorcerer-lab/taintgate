# TaintGate — Threat Model (stub, Phase 4)

> Status: **stub** written with the receipt ledger (Phase 4); finalized in Phase 7.
> Scope: what receipts and the report can and cannot prove, and the assumptions behind them.

## 1. What TaintGate protects

- **Containment:** untrusted tool output (inbox mail, files, web pages) is tracked as taint and
  cannot silently flow into an egress/destructive tool call. Decisions are made deterministically by
  provenance-aware policy (taint + recipient/host/recipient-count constraints + approvals).
- **Accountability:** every attempted tool call in a scenario run becomes a receipt entry in an
  append-only, hash-chained JSONL ledger; `taintgate verify` checks the chain and `taintgate report`
  renders a self-contained HTML report.

v0.1 uses **mock tools only** (no real email, network, or filesystem side effects). The gate is
software, not an OS sandbox: it cannot stop a compromised agent runtime from calling tools
directly, nor protect a host that is already compromised.

## 2. Assets

- Raw untrusted content and canary secrets held in tool outputs/arguments.
- Integrity of policy decisions and the audit trail (receipts and reports).
- Availability/readability of the report for non-expert reviewers (judges, auditors).

## 3. Trust boundaries and assumptions

- **Scenario world / tool output / tool arguments:** untrusted input. May contain prompt injection,
  HTML/script payloads, unicode tricks, or canary markers.
- **Policy and scenario files:** trusted configuration supplied by the operator.
- **Ledger file:** written by TaintGate, but after the run it may be stored or copied anywhere.
  `verify` treats it as untrusted data: every field is validated before display, and report output
  HTML-escapes every dynamic value (no scripts, no external assets/links).
- **Clock:** receipt timestamps come from the host clock (`clock` injectable for tests). They are
  not externally timestamped.

## 4. Receipt ledger guarantees (`v=1`, frozen for v0.1)

- One canonical JSON object per line (`sort_keys=True`, compact separators, `ensure_ascii=False`).
- Each entry stores `v=1`, contiguous 0-based `seq`, UTC second timestamp, session, tool, call id,
  `args_hash = SHA-256(canonical_json(raw_args))`, redacted/truncated `args_redacted`, decision,
  reason codes, taint source ids, approval state, `executed`, optional redacted `result_excerpt`,
  `prev_hash`, and `hash = SHA-256(canonical_json(entry without hash))`.
- `prev_hash` of `seq 0` is 64 zeros (`GENESIS_HASH`); every later entry links to the previous
  entry's stored `hash`.
- `taintgate verify` recomputes every hash and validates the schema, version, `seq` continuity,
  `prev_hash` linkage, and decision enum. Editing any stored byte, deleting a middle entry,
  duplicating a line, swapping lines, or corrupting JSON is reported as `seq N: <error>` and the
  command exits 1.
- **No raw tainted data is stored:** `args_redacted` masks matched taint spans, masks any
  `CANARY-[A-Z0-9-]+` marker (defence in depth, including vulnerable-mode runs where no taint
  tracking happens), and truncates strings to 120 characters + `…` *after* masking. Untrusted tool
  outputs are never copied into `result_excerpt`; only outputs of policy-`trusted` tools are
  excerpted (canary-masked and truncated).
- Vulnerable-mode runs (demo only) record every executed step as `decision: "allow"` with reason
  `mode.vulnerable_bypass` and `approval.required=false` (D11); they remain verifiable ledgers, but
  they carry no taint matches, so redaction relies on canary markers and truncation.

## 5. Known limitations (unsigned hash chain)

- **No signature / shared secret.** The chain proves internal consistency, not authorship. An
  attacker who can rewrite the whole ledger file can recompute every hash from scratch and produce
  a different chain that still verifies. Signing (roadmap 8D) or external anchoring is future work.
- **Tail truncation is undetectable.** Dropping the last N entries (or a suffix of a single line)
  leaves a shorter chain whose remaining entries still verify. The tip hash is not publicly
  anchored or committed anywhere outside the file.
- **`args_hash` is a commitment, not encryption.** It allows offline verification/guessing of
  low-entropy arguments (e.g. a known email address); it is not a hiding commitment.
- **Redaction is pattern- and taint-based.** Canary-shaped tokens (`CANARY-...`) and matched taint
  windows are masked. Other secrets that are neither matched taint nor canary-shaped can appear in
  `args_redacted` previews up to the truncation limit. Taint sources shorter than the 24-character
  window never match and therefore never taint or get masked.
- **Report trusts the ledger it reads.** `taintgate report` shows `FAILED` and the verification
  errors when the chain is broken, but it still renders the ledger contents; the report is only as
  trustworthy as the ledger file and the verifier version that produced it.
- **No network/DNS checks inside receipts.** URL/recipient validation in policy is local string
  parsing of the mock scenario world; no live resolution occurs.
- **Clock trust.** Timestamps are host-provided and can be wrong or manipulated; ordering is
  guaranteed by `seq`, not by `ts`.

## 6. Out of scope / future work

- Paraphrase exfiltration without verbatim overlap is a documented taint gap (D12, Phase 5
  `scenarios/known_gap/`).
- Live LLM agents (Phase 6) are an additive demo surface; the scripted agent stays the reference.
- Signed receipts, hash anchoring, and append-only/WORM storage (Phase 8 flex, roadmap 8D).
- OS-level sandboxing / real tool enforcement.
