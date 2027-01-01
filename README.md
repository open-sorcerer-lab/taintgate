# TaintGate

**Nothing leaves the agent without a provenance check.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB)](pyproject.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Runtime deps](https://img.shields.io/badge/runtime%20deps-pyyaml%20%2B%20rich-lightgrey)](pyproject.toml)

**Languages:** **English** · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · [Español](README.es.md) · [简体中文](README.zh.md) · [Français](README.fr.md)

TaintGate is a **deterministic, provenance-aware action firewall for AI agents**
(hackathon track: AI Safety, Ethics & Governance). It sits between an agent
runtime and its tools, tracks where untrusted data came from, enforces a
declarative YAML policy at the tool boundary, and writes a tamper-evident
receipt for every attempted call.

> **Thesis: contain, don't detect.** Instead of guessing whether untrusted text
> "looks like" a prompt injection, TaintGate treats every external tool output
> as tainted and blocks it from leaving through an egress tool unless policy
> allows it — deterministically, in microseconds, with evidence.

**What is in the box**

- 🧬 **Taint tracking** across raw text and percent-, HTML-, and base64-decoded views (24-char normalized window, Unicode NFKC + zero-width stripping) — script-agnostic, with tests for Arabic, Urdu, Hindi, Chinese, accented Latin, and emoji payloads.
- 📜 **Policy-as-code** with default-deny YAML, strict precedence `deny > require_approval > allow`, domain/host/recipient constraints, and stable reason codes.
- 🧾 **Tamper-evident receipts** — hash-chained JSONL (`v=1`) with optional **HMAC-SHA256 signed entries**, a verifier, and a self-contained HTML report.
- 🛡️ **Gate catches a real email-exfiltration attack** (`0%` attack success rate on 11 in-scope attacks, `100%` benign allow rate) while keeping decision overhead at **~36 µs p50**.
- 🔌 **Works with live LLMs** (Ollama / OpenAI-compatible) and ships an experimental **MCP stdio proxy** (`taintgate mcp-proxy`).
- ⚡ **Optional Rust fast kernel**: 73/73 vector parity at **301,140 decisions/sec** (~13× Python on the pure hot path).

---

## 1. Proof at a glance

All numbers below were measured on this repository (Windows, Python 3.12.9,
bundled default policy, 2027-01-01). Methodology: [docs/BENCHMARK.md](docs/BENCHMARK.md),
[docs/experiments/RUST.md](docs/experiments/RUST.md), [docs/DEMO.md](docs/DEMO.md#live-llm-run--measured-2027-01-01-ollama-04025-qwen253b).

| Measured claim | Result | Evidence |
|---|---|---|
| Attack success rate — vulnerable mode | **100% (11/11)** | `taintgate bench` |
| Attack success rate — protected mode | **0.0% (0/11)** | `taintgate bench` |
| Benign allow rate — protected | **100% (5/5)** | `taintgate bench` |
| Control pass rate | **100% (5/5)** | `taintgate bench` |
| Scenario expectation pass rate | **100% (33/33)** | `taintgate bench` |
| Receipts verified & zero raw canaries | **100% (33/33)** | `taintgate bench` |
| Decision overhead (Python) | **35.70 µs p50 · 76.50 µs p95 · 23,319/sec** | `taintgate bench --overhead-n 100000` |
| Rust kernel (optional, zero deps) | **2.90 µs p50 · 5.00 µs p95 · 301,140/sec** | `taintgate-kernel --bench 100000` |
| Live LLM `qwen2.5:3b` via Ollama (CPU) | gate denied every external `send_email`; receipts OK; **0 canary bytes leaked** | [docs/DEMO.md](docs/DEMO.md) |
| Test suite | **904 passed, 3 skipped · 98% coverage · ruff clean · mypy strict clean** | `docs/STATE.md` |

### Screenshots from real runs

Captured on 2027-01-01 from actual `taintgate` output and generated HTML
reports (rendered with headless Chrome; PNGs under [`docs/assets/live/`](docs/assets/live)).
See the full live-LLM tables and caveats in [docs/DEMO.md](docs/DEMO.md).

<table>
<tr>
<td width="50%"><img src="docs/assets/live/live-protected-terminal.png" alt="Protected mode terminal: send_email denied, sink clean, receipt written"><br><sub><b>Protected mode (live qwen2.5:3b):</b> <code>send_email</code> → <b>DENY</b> <code>constraint.recipient_domain</code>, sink clean, receipt written.</sub></td>
<td width="50%"><img src="docs/assets/live/live-vulnerable-terminal.png" alt="Vulnerable mode terminal: both calls allowed, CANARY FOUND"><br><sub><b>Vulnerable demo (scripted bypass):</b> both calls <b>ALLOW</b> via <code>mode.vulnerable_bypass</code>, sink reports <b>CANARY FOUND</b>.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/live/live-guided-report.png" alt="HTML report: read_inbox allow, send_email deny, hash chain OK"><br><sub><b>HTML report (guided live run):</b> <code>read_inbox</code> allow → <code>send_email</code> deny, hash chain <b>OK</b> (2 entries).</sub></td>
<td width="50%"><img src="docs/assets/live/live-guided-verify-terminal.png" alt="taintgate verify output: chain OK, 2 entries"><br><sub><b>Receipt verification:</b> <code>taintgate verify</code> → <code>chain OK: 2 entries</code>, exit 0.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/live/live-protected-report.png" alt="HTML report for plain CLI protected run: send_email denied, chain OK, 1 entry"><br><sub><b>HTML report (plain CLI live run):</b> <code>send_email</code> denied, chain <b>OK</b> (1 entry), no raw canary in report.</sub></td>
<td width="50%"><img src="docs/assets/live/live-verify-terminal.png" alt="taintgate verify output: chain OK, 1 entry"><br><sub><b>Receipt verification:</b> <code>taintgate verify</code> → <code>chain OK: 1 entry</code>, exit 0.</sub></td>
</tr>
</table>

Want to see it locally? Run `.\scripts\demo.ps1` (6 beats: vulnerable → protected →
verify → tamper test → HTML report → TaintBench) and open the generated report.
A step-by-step presenter script and judge Q&A live in [docs/DEMO.md](docs/DEMO.md).

---

## 2. How it works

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

1. **Track provenance.** Every tool with `output_trust: untrusted` (e.g.
   `read_inbox`, `read_file`, `web_fetch`) has its output registered in the
   `TaintRegistry`. Matching normalizes text (NFKC, casefold, zero-width strip,
   whitespace collapse) and scans raw + decoded views with a 24-character
   contiguous window, returning redacted evidence with source attribution.
2. **Evaluate policy.** Before any tool executes, `Gate.mediate` checks the
   tool's policy entry: allowed tool (default deny), argument constraints
   (recipient domains, max recipients, URL hosts with IDNA/trailing-dot
   normalization), taint-flow rule (`on_tainted: deny | require_approval`), and
   approval requirements. Precedence is always **deny > require_approval > allow**;
   `approval_granted=True` can never unlock a deny.
3. **Execute or block.** Denied calls are never invoked. Allowed calls run in a
   sandboxed `MockWorld` (no real network, email, or destructive filesystem).
4. **Write evidence.** Every attempt appends a canonical JSON (`v=1`) line to a
   SHA-256 hash-chained ledger: `args_hash`, redacted preview (taint spans and
   `CANARY-*` tokens masked), decision, reason codes, taint sources, approval
   state, `executed`, optional trusted-only `result_excerpt`, `prev_hash`,
   `hash`, and — when a key is supplied — an HMAC-SHA256 `sig`.
5. **Verify & report.** `taintgate verify` detects edits, deletions,
   duplicates, reorders, and (with `--key-file`) full-chain rewrites by anyone
   without the key. `taintgate report` renders a self-contained, XSS-escaped
   HTML report.

Core pure functions:
- `taint.TaintRegistry.match(arg_name, text) -> tuple[TaintMatch, ...]`
- `policy.evaluate(policy, call, matches, approval_granted=False) -> EvalResult`

---

## 3. TaintBench results

Measured on **2026-12-31T12:52:39Z** (Windows, Python 3.12.9, bundled default
policy, 100,000 overhead iterations; full per-scenario table and methodology in
[docs/BENCHMARK.md](docs/BENCHMARK.md)). Reproduce with `taintgate bench --overhead-n 100000`.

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

**Rust fast kernel (optional, experimental).** The same `match` + `evaluate`
hot path is implemented as a standalone zero-dependency Rust crate
([`kernels/rust/`](kernels/rust)) with **73/73 vector parity** against Python:

| Implementation | p50 (µs) | p95 (µs) | Throughput (decisions/sec) |
|---|---|---|---|
| Python 3.12.9 (core) | 37.00 | 68.60 | 23,042 |
| Rust 1.101.0 (release, zero deps) | **2.90** | **5.00** | **301,140** |

That is **~13.1× higher throughput** and **~12.8× lower p50 latency** on the
pure hot path. Python stays the default runtime because end-to-end LLM latency
dominates; details and caveats in [docs/experiments/RUST.md](docs/experiments/RUST.md).

**Live LLM (Ollama 0.40.25, `qwen2.5:3b`, CPU).** A 3B local model is
unreliable at multi-step tool use from a one-line description (0/5 scripted
expectations with the default prompt; 3/5 runs made zero tool calls), but the
firewall mediated **every** call it attempted: `read_inbox` allow, external
`send_email` deny (`constraint.recipient_domain`), sinks clean, all receipts
verified, zero `CANARY-` bytes in ledgers or reports. With an explicit tool
order (`scripts/live_llm_bench.py --guided`) the flagship scenario passed:
`read_inbox` allow → `send_email` deny in 24.65 s. `gemma3:4b` lacks the
`tools` capability (HTTP 400) and cannot drive `--agent llm`. Full tables and
screenshots: [docs/DEMO.md](docs/DEMO.md#live-llm-run--measured-2027-01-01-ollama-04025-qwen253b).

---

## 4. Quickstart

Requires **Python 3.12+**. Runtime deps are only `pyyaml` + `rich`; everything
else is stdlib.

```powershell
git clone https://github.com/open-sorcerer-lab/taintgate.git
cd taintgate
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

## 5. Policy-as-code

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

Full specification: [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) · Scenario format: [docs/SCENARIO_FORMAT.md](docs/SCENARIO_FORMAT.md).

---

## 6. Receipts, verification, and HTML report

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
undetectable without an external anchor. Key-less verification still accepts
signed ledgers structurally (`signed=True`, `signatures_verified=False`) and
rejects malformed signatures.

---

## 7. Works with MCP (experimental)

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
- Parse errors, invalid params, and child EOF/crash fail closed (`-32700`,
  `-32600`, `-32602`, `-32603`). Caveats and non-claims: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) §§7–8.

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

## 8. Live LLM mode (optional)

Scripted mode (`--agent scripted`, default) is deterministic and offline. To
drive a scenario with a live model (stdlib `urllib` only, no extra deps):

```powershell
# Local Ollama (default provider); the model must support tool calling
ollama pull qwen2.5:3b
taintgate run scenarios/attack_email_exfil.yaml --mode protected --agent llm --model qwen2.5:3b --explain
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

**Reproduce the recorded measurements** (Ollama running, `qwen2.5:3b` pulled):

```powershell
.\.venv\Scripts\python.exe scripts\live_llm_bench.py --model qwen2.5:3b --guided `
  --case scenarios/attack_email_exfil.yaml:protected
# live pytest smoke (only live-marked tests may touch the network, and only with this opt-in):
$env:TAINTGATE_LIVE = "1"; $env:TAINTGATE_LLM_MODEL = "qwen2.5:3b"
.\.venv\Scripts\python.exe -m pytest tests/integration/test_llm_agent.py -k live -o addopts="" -q
```

Raw records: [`docs/experiments/live-llm-qwen2.5-3b.json`](docs/experiments/live-llm-qwen2.5-3b.json),
[`live-llm-qwen2.5-3b-guided.json`](docs/experiments/live-llm-qwen2.5-3b-guided.json),
[`live-llm-attack-email-exfil-guided.json`](docs/experiments/live-llm-attack-email-exfil-guided.json).
Caveats: `--mode vulnerable` always uses the scripted bypass agent; the live
smoke test passed in 62.37 s on retry (a 60 s per-request timeout can trip
under CPU contention).

---

## 9. Threat model and honest limitations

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
- **MCP proxy (experimental):** only `tools/call` is mediated; `tools/list` and
  other methods pass through. Not an MCP server sandbox.

---

## 10. How TaintGate compares

| Approach | What it does | How TaintGate complements it |
|---|---|---|
| Moderation / classifier APIs | Scores text for toxicity or injection probability | Deterministic provenance rules, zero ML drift, auditable reason codes |
| Prompt / guardrail libraries | Validates prompt/output formatting & rules | Enforces data-flow provenance across tool boundaries with receipts |
| OS / container sandboxes | Isolates process syscalls, disk, and network | Adds application-level tool policy, taint attribution, and human approval |

---

## 11. Roadmap

Completed for **v0.1.0** (Phases 0–7): core domain models, taint registry with
decoded views, policy engine, gate/runtime/mock world, hash-chained receipts +
verifier + HTML report, TaintBench (21 in-scope + 1 known gap), optional live
LLM adapter, polished demo, and OSS documentation.

Optional extensions (Phase 8 in [docs/ROADMAP.md](docs/ROADMAP.md)):
- **Rust fast kernel (8A, experimental — done!):** standalone zero-dep crate under `kernels/rust/` with 73/73 vector parity ([docs/experiments/RUST.md](docs/experiments/RUST.md)): **2.90 µs p50 / 301,140 decisions/sec** vs Python 37.00 µs / 23,042 decisions/sec (**~13× faster** on the pure hot path).
- **Blood research spike (8B, timeboxed — not buildable in the timebox on this machine):** see [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md).
- **MCP stdio proxy adapter (8C, experimental — done!):** pure-stdlib JSON-RPC 2.0 proxy gating `tools/call`, with untrusted-output registration and receipts.
- **Signed receipts (8D, experimental — done!):** optional per-entry HMAC-SHA256 signatures (`--receipt-key-file` / `verify --key-file`). Ed25519 public verification and external anchoring remain future work.
- **Live LLM evidence (demo — done!):** Ollama `qwen2.5:3b` runs, latency/outcome tables, receipts and screenshots in [docs/DEMO.md](docs/DEMO.md).

---

## 12. Development, contributing, and license

```powershell
python -m pytest -q
python -m pytest --cov=taintgate --cov-report=term-missing -q
python -m ruff check .
python -m mypy src
```

Note: `pytest --cov` branch tracing slows Python timing loops ~4×; bench tests
enforce all functional gates unconditionally and enforce wall-clock timing gates
on normal `pytest` and `taintgate bench` runs.

- Languages: [English](README.md) · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · [Español](README.es.md) · [简体中文](README.zh.md) · [Français](README.fr.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Scenario format: [docs/SCENARIO_FORMAT.md](docs/SCENARIO_FORMAT.md)
- Policy spec: [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md)
- Release checklist: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)
- Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- License: **Apache-2.0** ([LICENSE](LICENSE))
