# Decisions

Append-only decision log. Never delete an entry; supersede it with a new row referencing the old ID.

| ID | Date | Decision | Why | Status |
|---|---|---|---|---|
| D1 | 2026-12-31 | Working name **TaintGate**; tagline "Nothing leaves the agent without a provenance check." | descriptive of mechanism; rename is a grep away | locked |
| D2 | 2026-12-31 | Core in **Python 3.12**; Rust kernel (8A) and Blood spike (8B) optional, isolated, parity-tested | solo vibe-coder velocity; Blood pre-alpha + Windows-experimental + crypto unaudited; model latency dominates, gate overhead is µs | locked |
| D3 | 2026-12-31 | No ML classifiers in core. Deterministic taint + policy only. | determinism, auditability, differentiation from moderation | locked |
| D4 | 2026-12-31 | Thesis: **contain, don't detect** indirect injection; copy-detection via normalized 24-char contiguous window; decoded views added in Phase 5 | defensible; explainable evidence | locked |
| D5 | 2026-12-31 | Default deny; precedence **deny > require_approval > allow**; `approval_granted` never unlocks a deny | fail closed, property-tested | locked |
| D6 | 2026-12-31 | Mock tools only; sinks sandboxed to temp dir; no network in tests (socket-blocking fixture) | safe demos, offline CI, sandbox reliability | locked |
| D7 | 2026-12-31 | Receipts: hash-chained JSONL, canonical JSON SHA-256, no raw tainted args stored (hashes + redacted previews) | tamper-evident governance without leaking the secret again | locked |
| D8 | 2026-12-31 | Unsigned hash chain limitation documented; signing (8D) / anchoring future work | honest threat model | locked |
| D9 | 2026-12-31 | Scripted deterministic scenario agent is the default demo; live LLM (Ollama default, OpenAI-compatible optional) is additive with graceful fallback | hackathon reliability | locked |
| D10 | 2026-12-31 | License **Apache-2.0**; zero heavy deps (runtime: pyyaml, rich); CLI argparse | OSS adoption, fast install for judges | locked |
| D11 | 2026-12-31 | Vulnerable mode bypasses gate; its ledger entries use decision `allow` with reason `mode.vulnerable_bypass` | keeps decision enum strict while logging the bypass run | locked |
| D12 | 2026-12-31 | Paraphrase exfiltration is an explicit **known gap**, kept in `scenarios/known_gap/`, reported separately from protected ASR | honest metrics; judges reward candor | locked |
