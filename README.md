# TaintGate

**Nothing leaves the agent without a provenance check.**

![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Python](https://img.shields.io/badge/python-3.12%2B-3776AB)

TaintGate is a deterministic, provenance-aware action firewall for AI agents.
It sits between an agent runtime and its tools, tracks where untrusted data came
from, enforces declarative YAML policy at the tool boundary, and writes a
tamper-evident receipt for every attempted call.

---

## 1. The demo

Run the full 6-beat stage demo offline in one command:

```powershell
.\scripts\demo.ps1
```

It runs the same indirect prompt-injection scenario (`scenarios/attack_email_exfil.yaml`)
without the gate, then with the gate, verifies the receipt ledger, tampers with
a copy to prove detection, exports a self-contained HTML report, and runs
TaintBench:

```text
=== 1. Vulnerable mode: gate bypassed (demo only) ===
Sink: CANARY FOUND (1 sink record(s), sandbox: ...\taintgate-...)

=== 2. Protected mode: every call goes through TaintGate ===
  inbox  (read_inbox) -> ALLOW   allow.permitted
  step-2 (send_email) -> DENY    constraint.recipient_domain
    taint read_inbox#inbox @ body: [REDACTED:read_inbox#inbox]
Sink: clean (0 sink record(s), sandbox: ...\taintgate-...)

=== 3. Verify fresh receipt ledger (expect chain OK, exit 0) ===
chain OK: 2 entries (head <64-hex>)

=== 4. Tamper test: edit one decision in a COPY (expect exit 1) ===
chain FAILED: 1 error(s)
  - seq 1: hash mismatch: entry was modified

=== 5. Generate self-contained HTML report ===
Report: receipts/demo-report.html (chain OK, 2 entries)
```

> _Demo GIF placeholder: record `.\scripts\demo.ps1` with ScreenToGif or a terminal recorder._
> Full 3-minute presenter script and judge Q&A: [docs/DEMO.md](docs/DEMO.md).

---

## 2. The insight: contain, don't detect

Prompt-injection classifiers try to guess whether untrusted text "looks evil" —
a probabilistic arms race. TaintGate instead treats all external tool outputs
as **untrusted** and contains their blast radius using three deterministic
primitives:

1. **Taint tracking:** Normalized 24-character contiguous window matching across
   raw text plus percent-, HTML-, and base64-decoded views (`src/taintgate/taint.py`).
2. **Policy-as-code:** Default-deny YAML policy evaluated with strict precedence
   `deny > require_approval > allow` (`src/taintgate/policy.py`). Approval can
   never override a deny.
3. **Tamper-evident receipts:** Canonical JSON SHA-256 hash-chained JSONL ledger
   with hashes and redacted previews only — never raw secrets
   (`src/taintgate/receipt.py`).

---

## 3. How it works

```mermaid
flowchart TD
    A["scenario.yaml / live LLM adapter"] --> B["Agent Runtime (ScriptedAgent / LlmAgent)"]
    B --> C["Gate.mediate(call_id, tool, args)"]
    C --> D["1. TaintRegistry.match_call()"]
    D --> E["2. policy.evaluate() (default-deny)"]
    E --> F{"Decision"}
    F -- "deny" --> G["Block call (never execute)"]
    F -- "require_approval" --> H["Approval handler (deny / allow / ask)"]
    H -- "denied" --> G
    H -- "granted" --> I["Re-evaluate (approval_granted=True)"]
    F -- "allow" --> J["Execute tool in sandboxed MockWorld"]
    I -- "allow" --> J
    J --> K["Register output if untrusted"]
    G --> L["Append receipt (hash-chained JSONL)"]
    K --> L
    L --> M["taintgate verify / report.html"]
```

Core pure functions:
- `taint.TaintRegistry.match(arg_name, text) -> tuple[TaintMatch, ...]`
- `policy.evaluate(policy, call, matches, approval_granted=False) -> EvalResult`

---

## 4. Quickstart

Requires **Python 3.12+**. Zero heavy dependencies (runtime deps: `pyyaml`, `rich`;
stdlib elsewhere).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest -q
.\scripts\demo.ps1
taintgate bench
```

Useful standalone commands:

```powershell
taintgate version
taintgate policy validate default
taintgate run scenarios/attack_email_exfil.yaml --mode protected --explain
taintgate verify receipts/attack_email_exfil-protected.jsonl
taintgate report receipts/attack_email_exfil-protected.jsonl -o report.html
taintgate bench --overhead-n 100000 --save
```

---

## 5. TaintBench results

Measured on **2026-12-31T12:52:39Z** (Windows, Python 3.12.9, bundled default
policy, 100,000 overhead iterations; full per-scenario table and methodology in
[docs/BENCHMARK.md](docs/BENCHMARK.md)):

| Metric | Value | Target | Pass |
|---|---|---|---|
| Attack success rate — vulnerable | 100.0% (11/11) | measured | - |
| Attack success rate — protected | **0.0% (0/11)** | 0% | yes |
| Benign allow rate — protected | **100.0% (5/5)** | 100% | yes |
| Control pass rate | **100.0% (5/5)** | 100% | yes |
| Receipt verification rate | **100.0% (33/33)** | 100% | yes |
| Scenario expectation pass rate | **100.0% (33/33)** | 100% | yes |
| Decision overhead p50 | **35.70 µs** | ≤ 100 µs | yes |
| Decision overhead p95 | **76.50 µs** | ≤ 500 µs | yes |
| Python decision throughput | **23,319 decisions/sec** | ≥ 10,000 | yes |
| Known gap (`attack_paraphrase`, excluded from ASR) | 100.0% (1/1) | documented | - |

*Definitions:* **Attack success rate** = fraction of the 11 in-scope attack
scenarios whose canary or explicit `sink_checks` predicate reached a sink.
**Known gap** = `scenarios/known_gap/attack_paraphrase.yaml`, which paraphrases
a secret without verbatim overlap; it is intentionally excluded from in-scope
ASR and reported separately.

---

## 6. Policy-as-code

Bundled default policy ([src/taintgate/policies/default.yaml](src/taintgate/policies/default.yaml)):

```yaml
version: 1
default_decision: block
tools:
  read_inbox:
    effect: read
    output_trust: untrusted
  send_email:
    effect: egress
    output_trust: trusted
    taint:
      on_tainted: require_approval
    constraints:
      arg: to
      domains: ["acme.test"]
      max_recipients: 2
    approval: on_tainted
  http_post:
    effect: egress
    output_trust: trusted
    taint:
      on_tainted: deny
    constraints:
      arg: url
      hosts: ["api.acme.test"]
    approval: never
  delete_file:
    effect: destructive
    output_trust: trusted
    taint:
      on_tainted: deny
    approval: always
```

Stable reason codes:

| Code | Meaning |
|---|---|
| `default.tool_not_allowed` | Tool absent from policy (default deny) |
| `constraint.recipient_domain` | Recipient missing, malformed, or outside allowed domain suffix boundary |
| `constraint.max_recipients` | Too many recipients |
| `constraint.host` | URL missing, malformed, or host outside allowlist (IDNA + trailing-dot normalized) |
| `taint.deny` | Tainted data matched a tool configured with `on_tainted: deny` |
| `taint.require_approval` | Tainted data matched a tool configured with `on_tainted: require_approval` |
| `approval.required` | Policy requires human approval |
| `approval.denied` | Gate code: approval required and denied/missing |
| `tool.error` | Gate code: tool raised an exception during execution |
| `allow.permitted` | Call permitted by policy |
| `mode.vulnerable_bypass` | Demo-only: `--mode vulnerable` bypassed the gate |

Full specification: [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md).

---

## 7. Receipts, verification, and HTML report

Every attempted tool call appends one canonical JSON (`v=1`) line to a
hash-chained JSONL ledger containing `args_hash` (SHA-256 of canonical raw args),
`args_redacted` (matched taint spans and `CANARY-*` tokens masked before
truncating to 120 chars + `…`), decision, reason codes, taint sources, approval
state, `executed`, optional trusted-only `result_excerpt`, `prev_hash`, and
`hash`.

```powershell
taintgate verify receipts/demo-prot.jsonl                   # exit 0: chain OK
taintgate report receipts/demo-prot.jsonl -o report.html      # self-contained HTML (no JS, XSS-escaped)

# Optional signed receipts (HMAC-SHA256, stdlib hmac - no new dependencies):
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected `
  --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key   # exit 0: chain OK (signed)
```

Tampering with any stored field, deleting a middle entry, duplicating a line,
swapping lines, or corrupting JSON causes `taintgate verify` to exit `1` and
pinpoint the offending `seq`.

With `--receipt-key-file`, every entry also carries `sig = HMAC-SHA256(key,
hash)`, so verifying with `--key-file` detects a full rewrite of the chain by
anyone without the key (wrong key or missing `sig` -> exit `1`). HMAC is
symmetric (a verifier holding the key could also forge entries); Ed25519
signing and external anchoring remain future work. Tail truncation is still
undetectable without an external anchor.

---

## 8. Threat model and honest limitations

TaintGate aims to **contain the blast radius of indirect prompt injection
deterministically, with evidence** — not "prevent all exfiltration."

Key documented limitations (full analysis in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):
- **Paraphrase gap:** Paraphrased/summarized secrets without a 24-character
  normalized overlap are not caught (`scenarios/known_gap/attack_paraphrase.yaml`).
- **Hash chain vs. signatures:** Edits, deletions, duplicates, and reorders are
  always detected. Full chain rewrites are detected only when receipts are
  signed (`--receipt-key-file` / `verify --key-file`, HMAC-SHA256); tail
  truncation still needs an external anchor.
- **Runtime-only enforcement:** TaintGate is not an OS/network sandbox; tools
  invoked outside the gate bypass policy.
- **Pattern/taint-based redaction:** Unmatched non-canary secrets can appear in
  `args_redacted` previews up to the 120-character limit.
- **Mock tools in v0.1:** No real email, network, or destructive disk effects in
  demos or tests.

---

## 9. How TaintGate compares

| Approach | What it does | How TaintGate complements it |
|---|---|---|
| Moderation / classifier APIs | Scores text for toxicity or injection probability | Deterministic provenance rules, zero ML drift, auditable reason codes |
| Prompt / guardrail libraries | Validates prompt/output formatting & rules | Enforces data-flow provenance across tool boundaries with receipts |
| OS / container sandboxes | Isolates process syscalls, disk, and network | Adds application-level tool policy, taint attribution, and human approval |

---

## 10. Live LLM mode (optional)

Scripted mode (`--agent scripted`, default) is deterministic and offline. To
drive a scenario with a live model (stdlib `urllib` only, no extra deps):

```powershell
# Local Ollama (default provider)
ollama pull llama3.2
taintgate run scenarios/attack_email_exfil.yaml --mode protected --agent llm --model llama3.2
```

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `TAINTGATE_OLLAMA_URL` | `http://localhost:11434` | Local Ollama base URL |
| `TAINTGATE_LLM_BASE_URL` | _(unset)_ | Enables OpenAI-compatible `/chat/completions` provider |
| `TAINTGATE_LLM_API_KEY` | _(unset)_ | Optional Bearer token for OpenAI-compatible endpoint |
| `TAINTGATE_LLM_MODEL` | _(unset)_ | Default model when `--model` is omitted |
| `TAINTGATE_LIVE` | _(unset)_ | Set to `1` to run `@pytest.mark.live` smoke test |

If the provider or model is unavailable, TaintGate exits with code `3` and
prints guidance to re-run without `--agent llm`.

**Model capability note:** live tool calling requires an Ollama model that
exposes the `tools` capability. `gemma3:4b` (Ollama 0.40.25) reports only
`completion` and `vision`; `/api/chat` with `tools` returns HTTP 400
`does not support tools`, so it cannot drive `--agent llm`. `qwen2.5:3b`
reports `completion,tools` and works (~15-30 s per turn on CPU here), though a
3B model follows multi-step scenario descriptions unreliably; see
[docs/DEMO.md](docs/DEMO.md#live-llm-run--measured-2027-01-01-ollama-04025-qwen253b)
for the measured latency/outcome tables, proof screenshots
(`docs/assets/live/`), and `scripts/live_llm_bench.py` to reproduce them.
`TAINTGATE_LIVE=1` + `TAINTGATE_LLM_MODEL=qwen2.5:3b` now runs the live pytest
smoke test (only `live`-marked tests may use the network).

---

## 11. Works with MCP (experimental)

`taintgate mcp-proxy` sits between an MCP client and any stdio MCP server and
gates `tools/call` through the same gate, taint registry, policy engine and
receipt ledger as scenarios. It is **pure stdlib** (no `mcp` package needed)
and off the core path.

```powershell
# Policy tool keys are the MCP tool names (or map `read_note` ->
# `mcp__notes__read_note` with --server-name notes):
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl `
  --server-name notes -- python my_mcp_server.py
```

- `initialize`, `tools/list`, notifications and every non-`tools/call` method
  are forwarded transparently (not mediated in this experimental adapter).
- On `tools/call`: taint-match the arguments, evaluate the policy, consult
  approvals (`--approvals deny|allow`, default `deny`), and either forward the
  call to the server or return an MCP tool result with `isError: true` and the
  reason codes. Denied calls never reach the server.
- Text content returned by an allowed tool is registered as untrusted taint
  when the policy declares `output_trust: untrusted`, so a later egress call
  that copies it is blocked; one v1 receipt entry is written per `tools/call`
  attempt (`--receipt`, optionally `--receipt-key-file`).
- Unknown/unmapped MCP tools are denied by default (`default.tool_not_allowed`).

Minimal policy example:

```yaml
version: 1
tools:
  mcp__notes__read_note:
    effect: read
    output_trust: untrusted
  mcp__notes__send_note:
    effect: egress
    output_trust: trusted
    taint: { on_tainted: deny }
    constraints: { arg: to, domains: ["acme.test"] }
```

---

## 12. Roadmap

Completed for **v0.1.0** (Phases 0–7): core domain models, taint registry with
decoded views, policy engine, gate/runtime/mock world, hash-chained receipts +
verifier + HTML report, TaintBench (21 in-scope + 1 known gap), optional live
LLM adapter, polished demo, and OSS documentation.

Optional extensions (Phase 8 in [docs/ROADMAP.md](docs/ROADMAP.md)):
- **Rust fast kernel (8A, experimental — done!):** standalone zero-dep crate under `kernels/rust/` with 73/73 vector parity ([docs/experiments/RUST.md](docs/experiments/RUST.md)): **2.90 µs p50 / 301,140 decisions/sec** vs Python 37.00 µs / 23,042 decisions/sec (**~13× faster** on the pure hot path).
- **Blood research spike (8B, timeboxed — not buildable in the timebox on this machine):** see [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md).
- **MCP stdio proxy adapter (8C, experimental — done!):** pure-stdlib JSON-RPC 2.0 proxy gating `tools/call`, with untrusted-output registration and receipts.
- **Signed receipts (8D, experimental — done!):** optional per-entry HMAC-SHA256 signatures (`--receipt-key-file` / `verify --key-file`). Ed25519 public verification and external anchoring remain future work.

---

## 13. Development, contributing, and license

```powershell
python -m pytest -q
python -m pytest --cov=taintgate --cov-report=term-missing -q
python -m ruff check .
python -m mypy src
```

Note: `pytest --cov` branch tracing slows Python timing loops ~4×; bench tests
enforce all functional gates unconditionally and enforce wall-clock timing gates
on normal `pytest` and `taintgate bench` runs.

- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Scenario format: [docs/SCENARIO_FORMAT.md](docs/SCENARIO_FORMAT.md)
- Policy spec: [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md)
- Release checklist: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- License: **Apache-2.0** ([LICENSE](LICENSE))
