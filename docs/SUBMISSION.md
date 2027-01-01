# TaintGate — submission kit

Copy-paste descriptions and links for hackathon forms, GitHub, and social posts.
Keep numbers in sync with `docs/BENCHMARK.md`, `docs/DEMO.md`, and `docs/STATE.md`.

## Repo

- URL: <https://github.com/open-sorcerer-lab/taintgate>
- License: Apache-2.0
- Track: **AI Safety, Ethics & Governance** (also relevant to agent security / dev tooling)

## GitHub "About" description

> Provenance-aware action firewall for AI agents: deterministic taint tracking,
> policy-as-code, HMAC-signed tamper-evident receipts, and an MCP proxy. Nothing
> leaves the agent without a provenance check.

Suggested topics: `ai-agents`, `ai-safety`, `prompt-injection`, `llm-security`,
`taint-tracking`, `policy-as-code`, `mcp`, `python`, `rust`.

## Tagline

**Nothing leaves the agent without a provenance check.**

## Short description (≤ 280 characters)

> TaintGate is a deterministic action firewall for AI agents. It tracks
> untrusted data, enforces default-deny YAML policy on every tool call, and
> writes HMAC-signable hash-chained receipts. 0% attack success on 11 in-scope
> attacks, ~36 µs overhead, 100% benign allow rate.

## One-paragraph description

> Prompt-injection classifiers try to guess whether untrusted text "looks evil".
> TaintGate does not guess. It sits between an agent and its tools, treats every
> external tool output as tainted, and uses deterministic 24-character
> normalized matching (raw + percent-, HTML-, and base64-decoded views) plus a
> default-deny YAML policy to decide whether a call may run. Every attempt is
> recorded in a SHA-256 hash-chained receipt ledger (optionally HMAC-SHA256
> signed) that can be verified and rendered as a self-contained HTML report.
> On TaintBench, TaintGate cuts attack success from 100% (11/11) in vulnerable
> mode to 0% (0/11) protected while allowing 100% (5/5) of benign flows, with
> ~35.7 µs p50 decision overhead. It also ships an experimental pure-stdlib MCP
> stdio proxy, a live-LLM adapter with measured Ollama `qwen2.5:3b` runs, and an
> optional zero-dependency Rust kernel with 73/73 vector parity at ~13× the
> Python hot-path throughput.

## Long description (for application forms)

**Problem.** Tool-using AI agents read untrusted email, web pages, and files,
then call egress tools such as email and HTTP. Indirect prompt injection turns
that data flow into exfiltration — and natural-language guardrails are
probabilistic, hard to audit, and drift.

**Solution.** TaintGate is a deterministic, provenance-aware action firewall:

1. **Taint tracking** — outputs of `untrusted` tools are registered with source
   IDs; every argument is scanned using normalized 24-character windows across
   raw, percent-, HTML- and base64-decoded views (Unicode NFKC, zero-width
   stripping, whitespace collapse). Script-agnostic: tested with Arabic, Urdu,
   Hindi, Chinese, accented Latin, and emoji payloads.
2. **Policy as code** — default-deny YAML with precedence
   `deny > require_approval > allow`, domain/host/recipient constraints, taint
   flow rules, approval gates, and stable reason codes. `approval_granted`
   never unlocks a deny.
3. **Tamper-evident receipts** — one canonical JSON (`v=1`) line per attempted
   call in a SHA-256 hash-chained JSONL ledger; only hashes and redacted
   previews (never raw secrets). Optional HMAC-SHA256 signatures detect
   full-chain rewrites; `taintgate verify` and a self-contained HTML report
   make every decision auditable.
4. **Works where agents actually run** — scripted scenarios, live LLM
   (Ollama / OpenAI-compatible), and an experimental MCP `tools/call` proxy.

**Evidence.** 911 tests passing (98% coverage, ruff + mypy strict clean); 21
in-scope scenarios + 1 documented known gap; protected ASR 0/11, benign allow
rate 5/5, receipts verified 33/33 with zero canary bytes; ~35.7 µs p50 overhead
in Python and 2.90 µs p50 in the optional Rust kernel; real Ollama
`qwen2.5:3b` runs with screenshots and reproducible benchmarks under
`docs/assets/live/` and `docs/experiments/`.

**Honesty.** TaintGate contains blast radius; it is not an OS sandbox and does
not catch paraphrase-only exfiltration without a 24-character overlap
(documented in `docs/THREAT_MODEL.md` and `scenarios/known_gap/`).

## Links

- README: <https://github.com/open-sorcerer-lab/taintgate#readme>
- Demo script: [`scripts/demo.ps1`](../scripts/demo.ps1) · presenter script: [`docs/DEMO.md`](DEMO.md)
- Benchmark methodology: [`docs/BENCHMARK.md`](BENCHMARK.md)
- Threat model: [`docs/THREAT_MODEL.md`](THREAT_MODEL.md)
- Live LLM evidence: [`docs/DEMO.md`](DEMO.md#live-llm-run--measured-2027-01-01-ollama-04025-qwen253b)
- Screenshots: [`docs/assets/live/`](assets/live/)
- Translated READMEs: [Urdu](../README.ur.md) · [Hindi](../README.hi.md) · [Arabic](../README.ar.md) · [Spanish](../README.es.md) · [Chinese](../README.zh.md) · [French](../README.fr.md)

## 30-second pitch (spoken)

> Agents read untrusted email and web pages, then send email and make HTTP
> calls. One injected sentence can turn that into data exfiltration. TaintGate
> doesn't try to classify the text — it tracks provenance. External outputs are
> tainted; policy decides what tainted data may do; every call writes a
> verifiable receipt. On our benchmark it blocks 11 of 11 attacks, allows every
> benign flow, and adds 36 microseconds per decision. And you can verify every
> single decision yourself.
