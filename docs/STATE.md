# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 8A session
- **Current phase:** Release-ready (`v0.1.0`) + experimental **8A** Rust fast kernel done
- **Phase status:** Phase 8A DONE — `v0.1.0` core untouched
- **Last green commit/tag:** `phase-8a` (core release: `v0.1.0` / `phase-7`)

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [x] Phase 5 — TaintBench + normalization upgrades
- [x] Phase 6 — Live LLM + demo polish
- [x] Phase 7 — Docs + OSS release (`v0.1.0`)
- [x] Phase 8A — Rust fast kernel (experimental, zero deps, 73/73 parity, ~13.1× throughput)
- [ ] Phase 8B–8D — Optional flex (Blood spike, MCP proxy, signed receipts)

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
1. **8B** Blood research spike (`docs/experiments/BLOOD.md`).
2. **8C** MCP stdio proxy adapter (`taintgate mcp-proxy`).
3. **8D** Signed receipts (`--receipt-key-file`).

## Session log

### Phase 0–7 handoffs (summary)
- `phase-0`: scaffold, CI, smoke tests.
- `phase-1` (`72defc7`): `models.py`, `taint.py` (59 tests).
- `phase-2` (`408508f`): `policy.py`, `policies/default.yaml`, golden matrix (353 tests).
- `phase-3` (`0c12c80`): `gate.py`, `runtime.py`, `tools/`, `agents/scripted.py`, 4 scenarios (630 tests).
- `phase-4` (`b5d3016`): `receipt.py`, verifier, HTML report (781 tests, D16).
- `phase-5` (`8a75b75`): `bench.py`, decoded views v2, host norm v2, 21+1 scenarios, `docs/BENCHMARK.md` (864 tests, D17).
- `phase-6` (`03d6963`): `agents/llm.py`, `--agent llm --model`, `scripts/demo.ps1`, `docs/DEMO.md` (878 tests, D18).
- `phase-7` / `v0.1.0` (`47516bb`): final docs, OSS files, fresh-clone verification.

### Last session handoff — 2026-12-31 (Phase 8A)
- Did: built zero-dependency Rust fast kernel under `kernels/rust/` (`json.rs`, `taint.rs`, `policy.rs`, `main.rs`), added `scripts/{export_vectors.py,parity.py,bench_kernel.ps1}`, generated `tests/vectors/{match,evaluate}_vectors.json` (40 + 33 = 73 vectors), added `tests/integration/test_rust_kernel.py` (gated on `TAINTGATE_RUST_KERNEL`), wrote `docs/experiments/RUST.md`, updated `README.md`, `.gitignore` (`kernels/rust/target/`), and recorded **D19**.
- Verified: `73/73` parity (`scripts/parity.py` exit 0 + pytest parity `2 passed`); 100k-iteration benchmark: Rust **301,140 decisions/sec** (p50 **2.90 µs**, p95 **5.00 µs**) vs Python **23,042 decisions/sec** (p50 **37.00 µs**, p95 **68.60 µs**) — ~13.1× faster. Built with `stable-x86_64-pc-windows-gnu` (default MSVC lacked `link.exe`).
- Left green at: tag `phase-8a` (commit see `git log -1`). Core `v0.1.0` untouched.
