# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 0 build session
- **Current phase:** 1 — Models + taint registry (next)
- **Phase status:** Phase 0 DONE — exit criteria met
- **Last green commit/tag:** `phase-0`

## Phase checklist
- [x] Phase 0 — Foundations
- [ ] Phase 1 — Taint registry
- [ ] Phase 2 — Policy engine
- [ ] Phase 3 — Gate + runtime + scripted agent
- [ ] Phase 4 — Receipts + verify + report
- [ ] Phase 5 — TaintBench + metrics
- [ ] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=taintgate --cov-report=term-missing -q
# 8 passed; coverage 96% (cli.py 100%, __init__.py 100%, __main__.py 80% branch-only gap)
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 3 source files
.\.venv\Scripts\taintgate.exe version
# taintgate 0.1.0
```

Setup commands (fresh machine):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node v22.23.5; git 2.56.1.
- Ollama installed at `C:\Users\hamza\AppData\Local\Programs\Ollama\ollama.exe`; model availability NOT confirmed (an `ollama list` probe hung — likely server not running). Live LLM mode is optional (Phase 6).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`
- Git local identity set in repo: `TaintGate Builder <taintgate@localhost>`.

## Repo state after Phase 0
- Package installed editable: `taintgate 0.1.0`, console script `taintgate` + `python -m taintgate`.
- `pyproject.toml`: setuptools>=77, `license = "Apache-2.0"`, runtime deps `pyyaml`, `rich`; dev deps `pytest`, `pytest-cov`, `hypothesis`, `ruff`, `mypy`, `types-PyYAML`; ruff line-length 100 (E,F,I,UP,B); mypy strict on `src`; pytest marker `live`; coverage `branch = true`, `source = ["taintgate"]`.
- Docs copied from plan: `docs/IDEA_MEMO.md`, `docs/PRD.md`, `docs/ROADMAP.md`, `docs/HANDOFF.md`; seeded `docs/DECISIONS.md` (D1–D12); this file.
- CI workflow `.github/workflows/ci.yml`: ubuntu-latest, Python 3.12, ruff + mypy + pytest-cov.
- README stub; AGENTS.md rules; Apache-2.0 LICENSE.
- Installed dev tool versions: see `pip freeze` (not pinned).

## Known issues / quirks
- `src/taintgate/__main__.py` branch `if __name__ == "__main__"` shows partial branch coverage (80%); exercised in subprocess test but branch coverage doesn't see subprocess. No action needed.
- `pyproject.toml` uses `license = "Apache-2.0"` + `license-files = ["LICENSE"]` (SPDX, setuptools>=77) — do not revert to the deprecated table form.
- First `pip install -e ".[dev]"` build env prints no warnings now.

## Next 3 steps for the next agent
1. Read `docs/ROADMAP.md` → **Phase 1 — Domain models + taint registry** section, and `docs/PRD.md` FR-01 + §5.
2. Create `src/taintgate/models.py` and `src/taintgate/taint.py`, then `tests/unit/test_taint.py` + `tests/property/test_taint_props.py` exactly as listed in Phase 1.
3. Run the full standard verification gate, update this file + `docs/DECISIONS.md` if needed, commit + tag `phase-1`. Do NOT start Phase 2.

## Open questions for the human
- None.

## Session log

### Phase 0 handoff — 2026-12-31
- Did: scaffolded installable Python 3.12 package, CLI (`version` subcommand + `--version`), docs, AGENTS.md, CI, coverage config, 8 smoke tests.
- Left green at: tag `phase-0`.
- Files touched: `pyproject.toml`, `.gitignore`, `LICENSE`, `README.md`, `AGENTS.md`, `src/taintgate/{__init__,__main__,cli}.py`, `tests/test_smoke.py`, `.github/workflows/ci.yml`, `docs/{IDEA_MEMO,PRD,ROADMAP,HANDOFF,STATE,DECISIONS}.md`.
- Gotchas: use `.\.venv\Scripts\python.exe` (or activate venv) — `taintgate` is only on PATH inside the venv; deprecated setuptools license table caused build warnings and was fixed.
- Next: Phase 1 — Models + taint registry; first command: `.\.venv\Scripts\python.exe -m pytest -q`.
