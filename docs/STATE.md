# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 1 build session
- **Current phase:** 2 — Policy engine (next)
- **Phase status:** Phase 1 DONE — exit criteria met
- **Last green commit/tag:** `phase-1`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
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
# 59 passed; coverage 99% (models.py 100%, taint.py 99%, cli.py 100%)
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 5 source files
```

Setup commands (fresh machine):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node v22.23.5; git 2.56.1.
- Ollama installed at `C:\Users\hamza\AppData\Local\Programs\Ollama\ollama.exe`; model availability NOT confirmed. Live LLM mode is optional (Phase 6).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`
- Git local identity set in repo: `TaintGate Builder <taintgate@localhost>`.

## Repo state after Phase 1

- `src/taintgate/models.py`: `TaintGateError`, `PolicyError`, `Effect`, `Trust`, `Decision` (StrEnum), frozen dataclasses `ToolCall`, `TaintSource`, `TaintMatch`, `Reason`, `EvalResult`, `Approval`, `GateOutcome`; `__all__` exported.
- `src/taintgate/taint.py`:
  - constants `SHINGLE_CHARS = 24`, `EXCERPT_CHARS = 60`, `KIND_WINDOW = "window24"`, `REDACTION_TEMPLATE = "[REDACTED:{source_id}]"`.
  - `normalize(text) -> str` (NFKC per base+combining cluster → strip ZWSP/ZWNJ/ZWJ/BOM → casefold → collapse whitespace → strip).
  - internal `_normalize_with_spans(text) -> (normalized, starts, ends)` mapping normalized chars to raw-text ranges.
  - `TaintRegistry`: `register(source_id, tool, text)` (idempotent by id; empty/whitespace-only ignored; raises `ValueError` on empty id), `sources` property, `clear()`, `match(arg_name, text)` (one match per source, earliest 24-char normalized window, raw offsets + raw excerpt ≤ 60 chars), `match_call(call)` (scans `str` values and nested lists/tuples; ignores non-str scalars/dicts; dedupes per `(source_id, arg)`), `redact(text, matches)` (removes all windows of matched sources, merges overlaps, trims whitespace edges of merged spans, explicit-offset fallback).
- `tests/unit/test_models.py` (4 tests), `tests/unit/test_taint.py` (33 tests), `tests/property/test_taint_props.py` (6 hypothesis properties: self-match, disjoint random text, monotonicity when adding sources, no-raise on arbitrary unicode, redact-then-no-match, determinism).
- Total: 59 tests.
- Locked implementation details recorded in `docs/DECISIONS.md` as **D13**.

## Known issues / quirks
- `TaintMatch.start/end` cover the earliest matching 24-char window, which can include boundary context shared with the source (e.g. `": CANARY-…"` when the source contains `"note: CANARY-…"`). Tests assert the normalized slice is a window of the source; do not expect offsets to equal the canary position exactly.
- `redact` trims leading/trailing whitespace from merged spans so surrounding spacing survives; shared punctuation at a span edge can still be swallowed by the marker (cosmetic).
- NFKC is applied per base+combining cluster; cross-cluster compositions such as decomposed Hangul Jamo are not merged (documented in `_normalize_with_spans`).
- `src/taintgate/__main__.py` branch `if __name__ == "__main__"` shows partial branch coverage (80%); exercised via subprocess test, no action needed.
- `pyproject.toml` uses `license = "Apache-2.0"` + `license-files = ["LICENSE"]` (SPDX, setuptools>=77) — do not revert to the deprecated table form.
- Hypothesis example database lives in `.hypothesis/` (gitignored).

## Next 3 steps for the next agent
1. Read `docs/ROADMAP.md` → **Phase 2 — Policy engine** and `docs/PRD.md` FR-02, FR-03, §6; check D5/D13 in `docs/DECISIONS.md`.
2. Create `src/taintgate/policy.py` (dataclasses, `load_policy`/`parse_policy`/`load_bundled_policy`, `evaluate`, reason-code constants, helpers), `src/taintgate/policies/default.yaml`, CLI `policy validate`, golden matrix `tests/golden/decision_matrix.yaml`, `tests/fixtures/bad_policy.yaml`, unit + property + CLI tests exactly as listed in Phase 2.
3. Run the full standard verification gate, append D-entries if anything changes, update `STATE.md` + this handoff, commit + tag `phase-2`. Do NOT start Phase 3.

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
- Left green at: tag `phase-1`.
- Files touched: `src/taintgate/{models,taint}.py`, `tests/unit/{test_models,test_taint}.py`, `tests/property/test_taint_props.py`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: (1) earliest 24-char window may include boundary context from the source → offsets/excerpts can start before the canary; test normalized slices, not exact canary spans. (2) `normalize()` strips leading whitespace, so don't assert `len(normalize(raw_slice)) == 24` if the slice begins with a space. (3) Hypothesis `assume(normalize(text) >= 24)` filters too much with `min_size=1`; property strategies use `min_size=36`. (4) `redact` trims whitespace edges of merged spans; fallback explicit spans allowed for unknown sources.
- Next: Phase 2 — Policy engine; first command: `.\.venv\Scripts\python.exe -m pytest -q`.
