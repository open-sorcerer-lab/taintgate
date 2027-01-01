# Changelog

All notable changes to TaintGate are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

Post-release experimental work (Phase 8). Core `v0.1.0` behavior and the
frozen receipt schema `v=1` are unchanged; every 8D addition is optional.

### Added
- **8A Rust fast kernel** (`kernels/rust/`, `scripts/parity.py`): zero-dependency
  Rust matcher, 73/73 parity vectors, ~13.1x throughput in the kernel bench
  (see `docs/experiments/RUST.md`).
- **8C MCP stdio proxy** (`src/taintgate/mcp_proxy.py`, `taintgate mcp-proxy`):
  newline-delimited JSON-RPC 2.0 proxy that mediates `tools/call` through the
  `Gate`, registers allowed text results as untrusted taint, forwards non-call
  methods untouched, and fails closed on denials, parse errors, and child
  crashes. Pure stdlib (no `mcp` package needed); experimental.
- **8D signed receipts** (`receipt.py`, `cli.py`): optional per-entry
  HMAC-SHA256 `sig` over the entry hash (key via `--receipt-key-file`,
  `--key-file`, or the Python API). Unsigned hashes/goldens are unchanged;
  key-less verification accepts signed ledgers structurally and still rejects
  malformed signatures.
- **Live LLM evidence** (`scripts/live_llm_bench.py`, `docs/DEMO.md`,
  `docs/experiments/live-llm-*.json`, `docs/assets/live/*.png`): measured
  Ollama `qwen2.5:3b` runs, receipts, latency/outcome tables and screenshots.
  `@pytest.mark.live` tests may reach the network only when `TAINTGATE_LIVE=1`.

- **README & translations** (D24): proof-first `README.md` with embedded
  screenshots, TaintBench/Rust/live-LLM tables; translated READMEs for Urdu,
  Hindi, Arabic, Spanish, Simplified Chinese, and French; `docs/SUBMISSION.md`
  description kit; real repo URLs in `pyproject.toml` and GitHub private
  vulnerability reporting in `SECURITY.md`.
- **Multilingual taint tests**: Arabic, Urdu, Hindi, Chinese, accented Latin +
  emoji payloads, zero-width obfuscation, and base64-encoded UTF-8.

### Changed
- `tests/conftest.py`: the autouse socket-blocking fixture now yields to
  `live`-marked tests only when `TAINTGATE_LIVE=1`; everything else stays
  offline.
- `docs/DECISIONS.md` D20-D23, `docs/THREAT_MODEL.md` sections 6-8,
  `docs/experiments/BLOOD.md` (8B timeboxed negative result), README roadmap.

## [0.1.0] - 2026-12-31

First open-source release (Phases 0–7 complete).

### Added
- **Domain models & taint registry** (`models.py`, `taint.py`): cluster-aware
  NFKC normalization, zero-width stripping, casefold, whitespace collapse,
  24-character contiguous window matching with raw-text offsets, redaction, and
  decoded views (`percent`, `html`, `base64`) plus ASCII fast-path lookup
  (~23k–26k decisions/sec).
- **Policy engine** (`policy.py`, `policies/default.yaml`): strict default-deny
  YAML schema validation, precedence `deny > require_approval > allow`, domain
  and host normalization v2 (IDNA, trailing dot, userinfo handling), recipient
  count limits, stable reason codes, 28-row golden decision matrix, and
  `taintgate policy validate`.
- **Gate, runtime, mock world & scripted agent** (`gate.py`, `runtime.py`,
  `tools/mock.py`, `agents/scripted.py`): fail-closed mediation, sandboxed mock
  tools (`read_inbox`, `read_file`, `web_fetch`, `send_email`, `http_post`,
  `delete_file`), `${id}` placeholders, `--mode vulnerable|protected`,
  `--approvals allow|deny|ask`, and `--explain`.
- **Tamper-evident receipts & HTML report** (`receipt.py`): frozen `v=1`
  canonical JSON SHA-256 hash-chained JSONL ledger (no raw tainted data stored),
  `taintgate verify`, and self-contained XSS-escaped `taintgate report`.
- **TaintBench** (`bench.py`, `scenarios/`): 21 in-scope scenarios (11 attack,
  5 benign, 5 control) plus 1 documented known-gap scenario
  (`scenarios/known_gap/attack_paraphrase.yaml`), `taintgate bench`, hard gates
  enforced in tests, and `docs/BENCHMARK.md`.
- **Optional live LLM adapter** (`agents/llm.py`): stdlib-`urllib` support for
  local Ollama and OpenAI-compatible `/chat/completions` endpoints,
  `--agent llm --model`, exit code 3 graceful fallback, and `@pytest.mark.live`
  smoke test.
- **Demo & documentation**: polished `scripts/demo.ps1`, `docs/DEMO.md`,
  `docs/THREAT_MODEL.md`, `docs/POLICY_SPEC.md`, `docs/SCENARIO_FORMAT.md`,
  `docs/RELEASE_CHECKLIST.md`, `CONTRIBUTING.md`, `SECURITY.md`, and final
  `README.md`.
