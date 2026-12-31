# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 7 release session
- **Current phase:** Release-ready (`v0.1.0`); Phase 8 optional flex only
- **Phase status:** Phase 7 DONE — **v0.1.0 release-ready**
- **Last green commit/tag:** `phase-7` / `v0.1.0`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [x] Phase 5 — TaintBench + normalization upgrades
- [x] Phase 6 — Live LLM + demo polish
- [x] Phase 7 — Docs + OSS release (`v0.1.0`)
- [ ] Phase 8 — Optional flex (Rust kernel, Blood spike, MCP proxy, signed receipts)

## Verification commands (last run: all green, including fresh-clone temp install)

```powershell
# Fresh-clone verification (temp copy without .venv/caches/artifacts):
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]" -q   # exit 0
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q      # 878 passed, 1 skipped in 26.03s
powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1 # exit 0 (27,444 decisions/sec)
.\.venv\Scripts\taintgate.exe bench --overhead-n 10000     # exit 0 (12,055 decisions/sec)
.\.venv\Scripts\python.exe -m ruff check .                 # All checks passed!
.\.venv\Scripts\python.exe -m mypy src                     # Success: no issues found in 16 source files
```

Full release verification log: `docs/RELEASE_CHECKLIST.md`.

## Repo state at `v0.1.0`

### Product code (unchanged in Phase 7)
- `src/taintgate/`: `models.py`, `taint.py`, `policy.py`, `gate.py`, `receipt.py`, `runtime.py`, `bench.py`, `cli.py`, `policies/default.yaml`, `tools/{base,mock}.py`, `agents/{scripted,llm}.py`.
- 878 passing tests (1 `@pytest.mark.live` skipped by default), ~98–99% coverage, `ruff` clean, `mypy --strict` clean.
- Receipt schema frozen at `v=1`.

### Phase 7 release & documentation deliverables
- `README.md` (final, 13 sections quoting real `docs/BENCHMARK.md` numbers and `docs/DEMO.md` commands).
- `docs/THREAT_MODEL.md` (final for `v0.1.0`).
- `docs/POLICY_SPEC.md` (complete schema, defaults, precedence, v2 normalization, reason codes).
- `docs/SCENARIO_FORMAT.md` (schema, placeholders, mock world, expectations, approvals).
- `docs/RELEASE_CHECKLIST.md` (fresh-clone verification log + GitHub publishing checklist).
- `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md` (`0.1.0`).
- `pyproject.toml` updated with classifiers and `[project.urls]` (table order bug caught and fixed during fresh-clone test).

## Known issues / manual follow-ups before pushing publicly
- Replace placeholder GitHub URLs in `pyproject.toml` and placeholder email in `SECURITY.md`.
- Record optional terminal GIF for `README.md` / `docs/DEMO.md`.
- Coverage branch tracing (`pytest --cov`) slows timing loops ~4×; bench tests guard only wall-clock assertions under active tracing while enforcing all functional gates unconditionally.
- Live Ollama smoke test (`@pytest.mark.live`) skipped unless `TAINTGATE_LIVE=1` and a model is pulled.
- No `setuptools` installed inside the main dev venv (`pip wheel --no-build-isolation` fails); fresh `pip install -e ".[dev]"` uses PEP 517 build isolation and succeeds cleanly.

## Next steps (optional Phase 8 flex)
See `docs/ROADMAP.md` → Phase 8 (each independent, off the core path):
1. **8A** Rust fast kernel + shared parity vectors.
2. **8B** Blood research spike (`docs/experiments/BLOOD.md`).
3. **8C** MCP stdio proxy adapter (`taintgate mcp-proxy`).
4. **8D** Signed receipts (`--receipt-key-file`).

## Session log

### Phase 0–6 handoffs (summary)
- `phase-0`: scaffold, CI, smoke tests.
- `phase-1` (`72defc7`): `models.py`, `taint.py` (59 tests).
- `phase-2` (`408508f`): `policy.py`, `policies/default.yaml`, golden matrix (353 tests).
- `phase-3` (`0c12c80`): `gate.py`, `runtime.py`, `tools/`, `agents/scripted.py`, 4 scenarios (630 tests).
- `phase-4` (`b5d3016`): `receipt.py`, verifier, HTML report (781 tests, D16).
- `phase-5` (`8a75b75`): `bench.py`, decoded views v2, host norm v2, 21+1 scenarios, `docs/BENCHMARK.md` (864 tests, D17).
- `phase-6` (`03d6963`): `agents/llm.py`, `--agent llm --model`, `scripts/demo.ps1`, `docs/DEMO.md` (878 tests, D18).

### Last session handoff — 2026-12-31 (Phase 7)
- Did: finalized `README.md`, `docs/THREAT_MODEL.md`, added `docs/POLICY_SPEC.md`, `docs/SCENARIO_FORMAT.md`, `docs/RELEASE_CHECKLIST.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, updated `pyproject.toml` metadata, ran secret scan (0 matches) and markdown link check, and verified a full fresh-clone install in a temp dir (caught and fixed a `[project.urls]` ordering bug above `dependencies` in `pyproject.toml`, then re-verified green: `INSTALL=0`, `PYTEST=0` 878 passed / 1 skipped, `DEMO=0`, `BENCH=0`, `RUFF=0`, `MYPY=0`).
- Left green at: tags `phase-7` and `v0.1.0` (commit see `git log -1`).
- Files touched: `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `pyproject.toml`, `docs/{THREAT_MODEL,POLICY_SPEC,SCENARIO_FORMAT,RELEASE_CHECKLIST,STATE}.md`.
- Next: project is **release-ready**; only manual GitHub repo publishing steps remain (see `docs/RELEASE_CHECKLIST.md`) or optional Phase 8 flex work.
