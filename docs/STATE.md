# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 6 build session
- **Current phase:** 7 — Packaging, docs, OSS release v0.1.0 (next)
- **Phase status:** Phase 6 DONE — exit criteria met
- **Last green commit/tag:** `phase-6`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [x] Phase 5 — TaintBench + normalization upgrades
- [x] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1
# DEMO_EXIT=0 (vulnerable CANARY FOUND -> protected DENY + redacted taint -> verify OK
#   -> tampered copy verify FAILED exit 1 -> self-contained HTML report -> TaintBench PASS:
#   p50 33.00 µs, p95 60.30 µs, 26,014 decisions/sec)
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q
# 877 passed, 1 skipped in 21.25s (plus +1 LLM edge-case test -> 878 total; live test skipped)
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q --cov=taintgate --cov-report=term-missing
# TOTAL coverage 98% (2672 stmts); agents/llm.py boosted to 98% (235 stmts, 3 miss) in targeted run:
.\.venv\Scripts\python.exe -m pytest tests/integration/test_llm_agent.py -o addopts="" -q --cov=taintgate.agents.llm --cov-report=term-missing
# 14 passed, 1 skipped in 1.09s; agents/llm.py 98%
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 16 source files
```

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node v22.23.5; git 2.56.1.
- Ollama executable present at `C:\Users\hamza\AppData\Local\Programs\Ollama\ollama.exe`; live test is skipped unless `TAINTGATE_LIVE=1` and a model is pulled (`ollama pull llama3.2`).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`
- Git local identity set in repo: `TaintGate Builder <taintgate@localhost>`.
- The venv has no `setuptools` module installed, so `pip wheel . --no-build-isolation` fails (`backend-unavailable`). Not needed for normal work.

## Repo state after Phase 6

### New/changed product code
- `src/taintgate/agents/llm.py` (new, **98% coverage**): stdlib-`urllib`-only LLM adapter. `LlmUnavailable(TaintGateError)`, `LlmProvider` protocol, `OllamaProvider` (`TAINTGATE_OLLAMA_URL` default `http://localhost:11434`, lazy `GET /api/tags` 1.5s health check, `POST /api/chat` `stream: false`), `OpenAICompatProvider` (`TAINTGATE_LLM_BASE_URL`, optional Bearer `TAINTGATE_LLM_API_KEY`, `POST /chat/completions`), `build_provider(model)` (reads `TAINTGATE_LLM_MODEL` fallback), `build_tools_spec(policy)`, `LlmAgent` (`max_steps = 6`, system prompt, malformed-arg / missing-name recovery, `LlmRunResult`). Zero new dependencies.
- `src/taintgate/agents/__init__.py`: exports LLM symbols alongside `ScriptedAgent`/`Step`.
- `src/taintgate/runtime.py` (98% coverage): `RunConfig` gains `agent: "scripted"|"llm"` and `model: str | None`; `ScenarioRunner`/`run_scenario` accept `agent`, `model`, `llm_provider`, `user_prompt`, `max_llm_steps`. LLM calls flow through the exact same `on_call` callback (gate, taint registry, approvals, `v=1` receipt ledger) and receive denial feedback (`DENIED by policy (<code>...)`). Resolves LLM provider before creating a ledger so missing config leaves no stray file.
- `src/taintgate/cli.py` (99% coverage): `run` accepts `--agent scripted|llm` and `--model <name>`; `LlmUnavailable` prints stderr guidance (`re-run without --agent llm for deterministic scripted demo`) and exits **3**. Unknown `--agent` values still exit 2.

### Demo & docs
- `scripts/demo.ps1` (polished): 6-beat stage demo — vulnerable attack (`CANARY FOUND`), protected `--explain` (`DENY` + redacted taint excerpt + `clean`), `verify` OK (exit 0), tamper copy (UTF-8 no BOM) `verify` FAILED (exit 1, original untouched), self-contained HTML report (`receipts/demo-report.html`), and `taintgate bench --overhead-n 20000`.
- `docs/DEMO.md` (new): 3-minute beat-by-beat script, exact commands, expected outputs (matching real CLI output), Ollama pull/env instructions, fallback plan, judge Q&A, GIF placeholder.
- `docs/DECISIONS.md`: **D18** appended.

### Tests (878 passed, 1 skipped)
- `tests/integration/test_llm_agent.py` (new, 14 offline + 1 `@pytest.mark.live`): final answer without tool calls, allowed read + denied tainted `send_email` with denial feedback + clean ledger, tainted `http_post` denied protected / allowed vulnerable, `--approvals ask` deny & allow (`cli:user`), `max_steps` cap, malformed/non-object/missing-name args recovery, bad provider payloads, custom policy tool spec, `OllamaProvider` & `OpenAICompatProvider` with mocked `urlopen`, `build_provider` env selection, CLI exit **3** (missing model & unreachable provider, no stray ledger), `@pytest.mark.live` smoke test skipped unless `TAINTGATE_LIVE=1`.
- `tests/integration/test_cli.py`: updated `test_run_rejects_unsupported_agent_and_options_exits_two` to pass `--agent unknown` (since `llm` is now supported).

## Known issues / quirks
- Live Ollama smoke test (`@pytest.mark.live`) is skipped by default; run with `$env:TAINTGATE_LIVE="1"` and a pulled model to exercise real inference.
- `receipts/demo-*.jsonl` and `receipts/demo-report.html` are gitignored local demo artifacts created by `scripts/demo.ps1`.
- Coverage branch tracing slows `measure_overhead` ~4×; run `pytest -o addopts="" -q` (no `--cov`) or `taintgate bench` for real timing gates.
- Earlier quirks from Phases 0–5 still apply (PowerShell 5.1 BOM on `Set-Content -Encoding utf8`, `ReceiptLedger` truncates per run, split ledgers on `"\n"`, receipt schema frozen at `v=1`).

## Next 3 steps for the next agent (Phase 7 — Packaging, docs, OSS release v0.1.0)
1. Read `docs/ROADMAP.md` → **Phase 7**, `docs/DEMO.md`, `docs/BENCHMARK.md`, `docs/THREAT_MODEL.md`, and `docs/DECISIONS.md`. Run baseline: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect **878 passed, 1 skipped**).
2. Finalize release docs & hygiene (no product behaviour changes): final `README.md` (13 sections per roadmap quoting real `docs/BENCHMARK.md` numbers and `docs/DEMO.md` commands), final `docs/THREAT_MODEL.md`, `docs/POLICY_SPEC.md`, `docs/SCENARIO_FORMAT.md`, `docs/RELEASE_CHECKLIST.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `pyproject.toml` metadata check, and fresh-clone quickstart verification in a temp dir.
3. Full gate green (pytest, coverage, ruff, mypy strict), update `docs/STATE.md` as release-ready, commit `phase-7: ...`, tag `phase-7` and `v0.1.0`. Do NOT start Phase 8.

## Open questions for the human
- None.

## Session log

### Phase 0 handoff — 2026-12-31
- Did: scaffolded package, CLI stub, docs, CI, coverage, 8 smoke tests. Left green at tag `phase-0`.

### Phase 1 handoff — 2026-12-31
- Did: added `models.py` and `taint.py` with normalization, 24-char window matching, redaction, 59 tests (99% cov). Left green at tag `phase-1` (`72defc7`).

### Phase 2 handoff — 2026-12-31
- Did: implemented `policy.py`, `policies/default.yaml`, `policy validate`, 28-row golden matrix, 353 tests (99% cov). Left green at tag `phase-2` (`408508f`).

### Phase 3 handoff — 2026-12-31
- Did: implemented `tools/{base,mock}.py`, `gate.py`, `runtime.py`, `agents/scripted.py`, 4 scenarios, `run` CLI, `scripts/demo.ps1` v0, 630 tests (99% cov); D15. Left green at tag `phase-3` (`0c12c80`).

### Phase 4 handoff — 2026-12-31
- Did: implemented `receipt.py` (hash-chained JSONL, verifier, XSS-safe HTML report), CLI `verify`/`report`/`--receipt`, `docs/THREAT_MODEL.md` stub, 781 tests (99% cov, `receipt.py` 100%); D16. Left green at tag `phase-4` (`b5d3016`).

### Phase 5 handoff — 2026-12-31
- Did: completed TaintBench (`bench.py` + `bench` CLI), decoded views v2 (`percent`/`html`/`base64`) + ASCII fast path (~23k–26k decisions/sec), host normalization v2 (IDNA, trailing dot, userinfo), 21 in-scope scenarios + `scenarios/known_gap/attack_paraphrase.yaml`, `docs/BENCHMARK.md`, 864 tests (99% cov); D17. Left green at tag `phase-5` (`8a75b75`).

### Last session handoff — 2026-12-31 (Phase 6)
- Did: implemented `src/taintgate/agents/llm.py` (`LlmProvider`, `OllamaProvider`, `OpenAICompatProvider`, `build_provider`, `build_tools_spec`, `LlmAgent`, `LlmUnavailable`, stdlib `urllib` only, 98% coverage), wired `agent`/`model`/`llm_provider` through `runtime.py` and `--agent llm --model` (exit 3 with guidance on `LlmUnavailable`) in `cli.py`, polished `scripts/demo.ps1` (6-beat stage demo, exit 0), wrote `docs/DEMO.md`, added 14 offline + 1 `@pytest.mark.live` test in `tests/integration/test_llm_agent.py` (updated `test_cli.py` unsupported-agent test); verified `demo.ps1` exit 0, 878 passed / 1 skipped, ruff + mypy clean; recorded **D18**.
- Left green at: tag `phase-6` (commit see `git log -1`).
- Files touched: `src/taintgate/agents/{__init__,llm}.py`, `src/taintgate/{runtime,cli}.py`, `scripts/demo.ps1`, `docs/{DEMO,STATE,DECISIONS}.md`, `tests/integration/{test_llm_agent,test_cli}.py`.
- Gotchas: (1) `send_email` in `default.yaml` has `taint.on_tainted: require_approval`, so an external-domain email reports only `constraint.recipient_domain` (D14). (2) `LlmUnavailable` exits **3**; unknown `--agent` exits **2**. (3) `demo.ps1` tampers a UTF-8 no-BOM copy to avoid PowerShell 5.1 BOM errors.
- Next: Phase 7 — Packaging, docs, OSS release v0.1.0; first command: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect 878 passed, 1 skipped).
