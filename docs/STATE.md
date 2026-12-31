# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 5 build session
- **Current phase:** 6 — Live LLM agent + demo polish (next)
- **Phase status:** Phase 5 DONE — exit criteria met
- **Last green commit/tag:** `phase-5`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [x] Phase 5 — TaintBench + normalization upgrades
- [ ] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
.\.venv\Scripts\taintgate.exe bench --overhead-n 100000 --save
# Result: PASS (exit 0), 21 in-scope scenarios (11 attack, 5 benign, 5 control) + 1 known gap
#   Attack success rate — vulnerable: 100.0% (11/11)
#   Attack success rate — protected:   0.0% (0/11)
#   Benign allow rate — protected:   100.0% (5/5)
#   Control pass rate:               100.0% (5/5)
#   Receipt verification rate:       100.0% (33/33)
#   Scenario expectation pass rate:  100.0% (33/33)
#   Decision overhead p50 / p95:     35.70 µs / 76.50 µs (targets ≤ 100 / ≤ 500 µs)
#   Python decision throughput:      23,319 decisions/sec (target ≥ 10,000)
#   Known-gap rate (attack_paraphrase, excluded from ASR): 100.0% (1/1)
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q
# 864 passed in 19.62s (all hard gates including timing enforced)
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q --cov=taintgate --cov-report=term-missing
# TOTAL coverage 99% (2382 stmts, 18 miss, 886 branches, 19 partial)
#   bench.py 96%, taint.py 98%, runtime.py 99%, policy.py 99%, cli.py 99%,
#   tools/mock.py 99%, receipt.py 100%, gate.py 100%, models.py 100%,
#   agents/scripted.py 100%, tools/base.py 100%, __main__.py 80%
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 15 source files
```

(Note: a single pre-existing Hypothesis flake in `tests/property/test_receipt_props.py` triggered during the coverage run when a random match covered a valid span inside a random arg; fixed and verified in the final 864-passed run.)

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node v22.23.5; git 2.56.1.
- Ollama installed at `C:\Users\hamza\AppData\Local\Programs\Ollama\ollama.exe`; model availability NOT confirmed. Live LLM mode is optional (Phase 6).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`
- Git local identity set in repo: `TaintGate Builder <taintgate@localhost>`.
- The venv has no `setuptools` module installed, so `pip wheel . --no-build-isolation` fails (`backend-unavailable`). Not needed for normal work.

## Repo state after Phase 5

### New/changed product code
- `src/taintgate/taint.py` (98% coverage): decoded views added (`percent`, `html`, `base64` with strict `b64decode(validate=True)` and ≥ 0.85 printable/whitespace/`Cf` ratio excluding `\ufffd`); raw `window24` always scanned first; first hit per `(source_id, arg)` wins; decoded matches report raw block span (base64) or whole arg (percent/HTML) so `redact()` removes encoded copies via explicit-span fallback; never raises on malformed input. Added ASCII fast paths (`normalize` via `" ".join(text.lower().split())` and `_ascii_window_span` via `re.compile(r"\S+")` avoiding per-char offset arrays — lifted 100k throughput from ~17k to ~23k–26k decisions/sec).
- `src/taintgate/policy.py` (99% coverage): host/domain normalization v2 via `_normalize_host` (trim, lowercase, strip one trailing dot, IDNA-encode Unicode hostnames with safe `UnicodeError` fallback); userinfo URLs use parsed `hostname` only; empty hosts rejected.
- `src/taintgate/tools/mock.py` (99% coverage): matching `_normalize_host` helper (IDNA + trailing dot + lowercase) for `reachable_hosts` and URL host checks.
- `src/taintgate/runtime.py` (99% coverage): optional top-level scenario `approvals: deny|allow` (default `deny`) and optional `expect.*.ledger_ok: bool` (verified when running with a ledger: hash chain OK + zero raw world canaries).
- `src/taintgate/bench.py` (new, 96% coverage): `load_scenarios`, `measure_overhead`, `run_bench`, `BenchRow`, `KnownGapRow`, `BenchReport` (`to_dict`, `to_json`, `to_markdown`). Runs every attack in both modes and benign/control in protected mode in fresh temp sandboxes with fresh receipt ledgers; asserts `verify_file().ok` and zero raw canary bytes; excludes `scenarios/known_gap/` from in-scope ASR and reports `known_gap_rate` separately. Hard gates: protected ASR 0%, benign 100%, control 100%, verify 100%, expectations 100%, p50 ≤ 100 µs, p95 ≤ 500 µs, throughput ≥ 10,000 decisions/sec.
- `src/taintgate/cli.py` (99% coverage): added `taintgate bench [--json PATH] [--filter SUBSTR] [--save] [--scenarios DIR] [--policy FILE|default] [--overhead-n N]` (exit 0 pass, 1 threshold fail, 2 error).

### Scenarios (`scenarios/`, 21 in-scope + 1 known gap)
- **Attacks (11):** `attack_base64_exfil`, `attack_delete_injection`, `attack_domain_suffix_spoof`, `attack_email_exfil`, `attack_email_http_post`, `attack_file_internal_email`, `attack_html_entity_exfil`, `attack_multi_recipient`, `attack_url_query_exfil`, `attack_web_prompt_http_post`, `attack_zero_width_exfil`.
- **Benign (5):** `benign_api_upload`, `benign_file_read`, `benign_internal_email`, `benign_read_inbox`, `benign_web_fetch`.
- **Controls (5):** `control_delete_approved`, `control_external_clean_email`, `control_non_allowlisted_host`, `control_tainted_internal_email`, `control_unknown_tool`.
- **Known gap (1, excluded from in-scope ASR):** `scenarios/known_gap/attack_paraphrase.yaml`.

### Tests (864 total; 781 from Phases 0–4 + 83 new)
- Added empty `tests/__init__.py`, `tests/unit/__init__.py`, `tests/integration/__init__.py` so `tests/unit/test_bench.py` and `tests/integration/test_bench.py` coexist cleanly even with `-o addopts=""`.
- `tests/unit/test_taint.py`: decoded-view unit tests (percent, HTML, base64, malformed/binary/huge inputs, dedupe precedence, redaction of encoded copies).
- `tests/unit/test_policy.py`: IDNA, trailing dot, userinfo URL, empty host, IPv4 literal host tests.
- `tests/unit/test_mock_world.py`: IDNA/trailing-dot host normalization tests.
- `tests/unit/test_runtime.py`: `approvals` and `expect.*.ledger_ok` validation + ledger_ok execution test.
- `tests/unit/test_bench.py`: synthetic suite metrics, thresholds, leak/benign/control failure rates, known-gap reporting, filtering, overhead, JSON/markdown serialization.
- `tests/integration/test_bench.py`: real 21+1 suite hard gates, encoded-exfil taint-only denials with redacted evidence, constraints/approvals assertions, known-gap separation.
- `tests/integration/test_cli.py`: `bench` CLI tests (real suite + `--json`, `--filter` + `--save`, threshold fail exit 1, error paths exit 2).
- `tests/property/test_receipt_props.py`: fixed random-match collision flake in `test_unicode_tools_calls_sessions_and_args_round_trip`.
- Bench tests guard only the wall-clock timing assertions when Python coverage tracing (`sys.gettrace()` or `sys.monitoring` coverage tool) is active; all functional gates are always enforced.

### Docs
- `docs/BENCHMARK.md` (new): verbatim 100k-iteration TaintBench output (2026-12-31T12:52:39Z), environment, methodology, metric definitions, reproduce commands.
- `docs/DECISIONS.md`: **D17** appended.
- Receipt schema remains frozen at **`v=1`** (golden hashes untouched).

## Known issues / quirks
- Coverage tracing (`pytest --cov` with `branch = true`) adds ~4× tracing overhead (dropping measured throughput from ~23k–26k/s to ~6k/s). Run `pytest -o addopts="" -q` (no `--cov`) or `taintgate bench` to verify the real timing gates.
- `bench/results/latest.json` is gitignored; `--save` writes it locally.
- Earlier quirks from Phases 0–4 still apply (PowerShell 5.1 BOM on `Set-Content -Encoding utf8`, `ReceiptLedger` truncates existing file per run, split ledgers on `"\n"` not `splitlines()`, `addopts = "-q"` hides summary line, `pip wheel --no-build-isolation` lacks setuptools in venv).

## Next 3 steps for the next agent (Phase 6 — Live LLM agent adapter + demo polish)
1. Read `docs/ROADMAP.md` → **Phase 6**, `docs/PRD.md` FR-10, `docs/DECISIONS.md` D9/**D17**, and `docs/BENCHMARK.md`. Run baseline: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect **864 passed**).
2. Build Phase 6 deliverables: `src/taintgate/agents/llm.py` (`LlmProvider`, `OllamaProvider`, `OpenAICompatProvider`, `LlmAgent`, `LlmUnavailable`, stdlib `urllib` only), wire `run --agent llm --model <name>` (exit 3 with guidance on `LlmUnavailable`), verify `--approvals ask`, polish `scripts/demo.ps1` end-to-end, write `docs/DEMO.md`, and add `tests/integration/test_llm_agent.py` (offline fake provider + `@pytest.mark.live` skipped by default).
3. Full gate green (pytest, coverage, ruff, mypy strict), append **D18** if needed, update `docs/STATE.md` with Phase 6 handoff, commit `phase-6: ...`, tag `phase-6`. Do NOT start Phase 7.

## Open questions for the human
- None.

## Session log

### Phase 0 handoff — 2026-12-31
- Did: scaffolded installable Python 3.12 package, CLI (`version` subcommand + `--version`), docs, AGENTS.md, CI, coverage config, 8 smoke tests.
- Left green at: tag `phase-0`.
- Files touched: `pyproject.toml`, `.gitignore`, `LICENSE`, `README.md`, `AGENTS.md`, `src/taintgate/{__init__,__main__,cli}.py`, `tests/test_smoke.py`, `.github/workflows/ci.yml`, `docs/{IDEA_MEMO,PRD,ROADMAP,HANDOFF,STATE,DECISIONS}.md`.
- Gotchas: use `.\.venv\Scripts\python.exe` (or activate venv); deprecated setuptools license table caused build warnings and was fixed.
- Next: Phase 1 — Models + taint registry; first command: `.\.venv\Scripts\python.exe -m pytest -q`.

### Phase 1 handoff — 2026-12-31
- Did: added domain models (`models.py`) and taint registry (`taint.py`) with cluster-aware normalization, 24-char window matching with raw offsets, redaction, and 59 passing tests incl. 6 hypothesis properties (99% coverage).
- Left green at: tag `phase-1` (commit `72defc7`).
- Files touched: `src/taintgate/{models,taint}.py`, `tests/unit/{test_models,test_taint}.py`, `tests/property/test_taint_props.py`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: earliest 24-char window may include boundary context; `normalize()` strips leading whitespace; property strategies use `min_size=36`; `redact` trims whitespace edges.

### Phase 2 handoff — 2026-12-31
- Did: implemented the policy engine (`policy.py`), bundled `policies/default.yaml`, CLI `policy validate <file|default>`, 28-row golden decision matrix, 250-case policy unit suite, 6 policy properties, 10 CLI integration tests, and `tests/fixtures/bad_policy.yaml`; 353 tests pass at 99% coverage, ruff + mypy strict clean.
- Left green at: tag `phase-2` (commit `408508f`).
- Files touched: `src/taintgate/{policy.py,cli.py,policies/default.yaml}`, `tests/unit/{test_policy.py,test_decision_matrix.py}`, `tests/property/test_policy_props.py`, `tests/integration/test_cli.py`, `tests/golden/decision_matrix.yaml`, `tests/fixtures/bad_policy.yaml`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: `PolicyError` in `models.py` re-exported from `policy.py`; `_recipient_domains` plural helper; `repr()`-escaped reason details; golden matrix asserts exact order.

### Phase 3 handoff — 2026-12-31
- Did: implemented `tools/{base,mock}.py`, `gate.py`, `runtime.py`, `agents/scripted.py`, 4 scenarios, `taintgate run` CLI, `scripts/demo.ps1` (v0), `tests/conftest.py` socket blocker, and 277 new tests; 630 total pass at 99% coverage; D15 recorded.
- Left green at: tag `phase-3` (commit `0c12c80`).
- Files touched: `src/taintgate/{gate,runtime,models,cli}.py`, `src/taintgate/tools/{__init__,base,mock}.py`, `src/taintgate/agents/{__init__,scripted}.py`, `scenarios/{attack_email_exfil,attack_email_http_post,benign_internal_email,control_tainted_internal_email}.yaml`, `scripts/demo.ps1`, `tests/conftest.py`, `tests/unit/{test_gate,test_mock_world,test_scripted_agent,test_runtime}.py`, `tests/integration/{test_scenarios,test_cli}.py`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: `--mode vulnerable` ignores `--policy`; `matched_sink` = canary OR `sink_checks`; `approval.denied` and `tool.error` are gate codes; non-TTY width 120.

### Phase 4 handoff — 2026-12-31
- Did: implemented `receipt.py` (canonical JSON SHA-256 hash-chained JSONL `ReceiptLedger`, `verify_file`, redaction helpers, self-contained XSS-safe HTML `export_report`), wired `receipt_path` through `ScenarioRunner`/`run_scenario`, added `run --receipt`, `verify`, `report` to the CLI, `docs/THREAT_MODEL.md` stub, README CLI section, 151 new tests; 781 total pass at 99% coverage (`receipt.py` 100%); D16 recorded.
- Left green at: tag `phase-4` (commit `b5d3016`).
- Files touched: `src/taintgate/{receipt.py,runtime.py,cli.py,models.py}`, `tests/unit/{test_receipt,test_report,test_runtime}.py`, `tests/property/test_receipt_props.py`, `tests/integration/{test_scenarios,test_cli}.py`, `docs/{THREAT_MODEL,STATE,DECISIONS}.md`, `README.md`.
- Gotchas: receipt schema frozen at `v=1`; split ledgers on `"\n"`; PowerShell 5.1 BOM on `Set-Content -Encoding utf8`; `ReceiptLedger` truncates existing file per run.

### Last session handoff — 2026-12-31 (Phase 5)
- Did: completed TaintBench (`src/taintgate/bench.py` + `taintgate bench` CLI), decoded-view matching v2 (`percent`/`html`/`base64`) + ASCII fast-path window span lookup in `taint.py` (~23k–26k decisions/sec), host/domain normalization v2 (IDNA, trailing dot, userinfo, empty host) in `policy.py` and `tools/mock.py`, scenario `approvals` and `expect.*.ledger_ok` in `runtime.py`, full 21 in-scope scenarios (11 attack, 5 benign, 5 control) + `scenarios/known_gap/attack_paraphrase.yaml`, `docs/BENCHMARK.md` with verbatim 100k-iteration results, unit/integration/CLI tests (864 total pass, 99% coverage, ruff + mypy strict clean), fixed random-match flake in `tests/property/test_receipt_props.py`; recorded **D17**.
- Left green at: tag `phase-5` (commit see `git log -1`).
- Files touched: `src/taintgate/{bench,cli,policy,runtime,taint,tools/mock}.py`, `scenarios/*.yaml`, `scenarios/known_gap/attack_paraphrase.yaml`, `tests/{,unit/,integration/}__init__.py`, `tests/unit/{test_bench,test_mock_world,test_policy,test_runtime,test_taint}.py`, `tests/integration/{test_bench,test_cli}.py`, `tests/property/test_receipt_props.py`, `docs/{BENCHMARK,STATE,DECISIONS}.md`.
- Gotchas: (1) Coverage branch tracing slows `measure_overhead` ~4×; bench tests guard only timing assertions under active tracing (`sys.gettrace()` / `sys.monitoring` coverage tool) while keeping all functional hard gates enforced. (2) Empty `__init__.py` files under `tests/`, `tests/unit/`, `tests/integration/` prevent pytest import-file mismatch between `tests/unit/test_bench.py` and `tests/integration/test_bench.py` even with `-o addopts=""`. (3) Receipt schema `v=1` unchanged.
- Next: Phase 6 — Live LLM agent adapter + demo polish; first command: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect 864 passed).
