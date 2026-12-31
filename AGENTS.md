# AGENTS.md — working rules for coding agents

## What this repo is

**TaintGate** — a provenance-aware action firewall for AI agents (hackathon track: AI Safety, Ethics & Governance).
Thesis: **contain, don't detect** indirect prompt injection. Taint tracking + declarative policy + tamper-evident receipts.

Working name and locked decisions: see `docs/DECISIONS.md`. Spec: `docs/PRD.md`. Build order: `docs/ROADMAP.md`.
Live state: `docs/STATE.md`.

## Commands (Windows PowerShell, from repo root)

```powershell
.\.venv\Scripts\Activate.ps1          # activate env (created with: python -m venv .venv)
python -m pip install -e ".[dev]"     # install package + dev deps
python -m pytest -q                   # full test suite
python -m pytest --cov=taintgate --cov-report=term-missing -q
python -m ruff check .                # lint
python -m mypy src                    # type check (strict)
taintgate version                     # CLI smoke
```

If the venv does not exist, create it first: `python -m venv .venv`.

## Rules

1. **One phase per session.** Read `docs/STATE.md` → the current phase in `docs/ROADMAP.md` → relevant PRD sections → `docs/DECISIONS.md`. Do not start the next phase.
2. **Run the baseline verification before editing.** If it is red, fixing it is the task.
3. **Definition of Done per phase:** deliverables exist + new tests (happy, error, ≥ 2 adversarial cases) + full gate green (pytest, coverage, ruff, mypy) + `docs/STATE.md` updated + `docs/DECISIONS.md` updated if anything changed + commit + tag `phase-N`.
4. **Never bypass the gate in product paths.** `--mode vulnerable` is demo-only and must stay clearly separated.
5. **Never touch the real network, email, or destructive filesystem in tests or demos.** Mock tools only, sandboxed to a temp dir. Tests install a socket-blocking fixture.
6. **Fail closed:** unknown tool, malformed policy, malformed URL/recipient → deny with a clear reason; never crash with an unhandled exception.
7. **Never store raw tainted data** in receipts or reports: only hashes and redacted previews.
8. **No heavy dependencies** (no torch/transformers/pydantic). Runtime deps stay `pyyaml` + `rich`; stdlib elsewhere.
9. **Do not change locked decisions** without appending a superseding entry to `docs/DECISIONS.md` (date, reason, impact).
10. **If blocked:** record blocker + attempts in `docs/STATE.md` under "Open questions", commit WIP on `wip/phase-N`, stop. Do not silently switch phases.

## Where things go

- Source: `src/taintgate/` (package), tests: `tests/{unit,property,integration}/`, scenarios: `scenarios/`, scripts: `scripts/`, docs: `docs/`, experiments: `docs/experiments/`.
- Full target layout and per-phase file lists: `docs/ROADMAP.md` and `docs/PRD.md` §11.

## Handoff

Copy the fresh-agent prompt from `docs/HANDOFF.md` §5 when resuming in a new session. End every session by appending the handoff block (`docs/HANDOFF.md` §6) to `docs/STATE.md`.
