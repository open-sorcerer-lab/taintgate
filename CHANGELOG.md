# Changelog

All notable changes to TaintGate are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
versioning follows [Semantic Versioning](https://semver.org/).

## [0.1.0] — 2026-12-31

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
