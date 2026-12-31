# TaintGate — Agent Handoff Protocol

> Purpose: the solo builder is a **vibe coder** working with coding agents whose credits/sessions run out. This protocol lets *any* fresh agent resume mid-project with zero conversation history and without re-litigating decisions.

## 1. Where everything lives

| What | Path |
|---|---|
| Plan files (this set) | `C:\Users\hamza\.opencode\plan\00-IDEA-MEMO.md`, `01-PRD.md`, `02-ROADMAP.md`, `03-HANDOFF.md` |
| Repo root (created in Phase 0) | `C:\Users\hamza\Desktop\Idea\taintgate` |
| Plans copied into repo | `taintgate/docs/IDEA_MEMO.md`, `PRD.md`, `ROADMAP.md`, `HANDOFF.md` |
| Live state (edit every phase) | `taintgate/docs/STATE.md` |
| Decision log (append-only) | `taintgate/docs/DECISIONS.md` |
| Agent quick rules | `taintgate/AGENTS.md` |

## 2. Rules for every agent session

1. **Read first, in this order:** `AGENTS.md` → `docs/STATE.md` → the *current phase* section in `docs/ROADMAP.md` → relevant PRD sections → `docs/DECISIONS.md`.
2. **Run the verification commands from `STATE.md` before changing anything** (baseline must be green; if red, fixing it *is* the task).
3. **One phase per session.** Do not start the next phase. If you finish early, harden tests, self-review, and stop.
4. **Do not change locked decisions** in `DECISIONS.md` without appending a superseding entry (date, reason, impact).
5. **Never bypass the gate in product paths**, never add network calls to tests, never commit secrets or raw canary data in ledgers/reports.
6. **Fail closed:** unknown tool, malformed policy, malformed URL/recipient → deny with a clear reason; never crash.
7. **End only when:** full gate green (pytest + coverage + ruff + mypy), `STATE.md` updated, `DECISIONS.md` updated if needed, commit made, tag created (`phase-N`), and a short handoff line written ("Next agent: …").
8. **If blocked:** write the blocker + what you tried in `STATE.md` under "Open questions", commit WIP on a branch `wip/phase-N`, and stop. Do not silently move to another phase.

## 3. `docs/STATE.md` template (copy in Phase 0, update at the end of every session)

```markdown
# TaintGate — STATE

- **Updated:** <UTC date> by <agent name / session>
- **Current phase:** <N> — <name>
- **Phase status:** <not started | in progress | DONE — exit criteria met>
- **Last green commit/tag:** <hash / phase-N>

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
```
python -m pip install -e ".[dev]"
python -m pytest -q
python -m ruff check .
python -m mypy src
taintgate bench
.\scripts\demo.ps1
```

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node 22; git 2.56; Ollama installed at %LOCALAPPDATA%\Programs\Ollama (no models confirmed yet).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`

## Known issues / quirks
- <none yet>

## Next 3 steps for the next agent
1. <exact command / task>
2. ...
3. ...

## Open questions for the human
- <none>
```

## 4. Seed `docs/DECISIONS.md` (append-only; add D-numbers, never delete)

```markdown
# Decisions

| ID | Date | Decision | Why | Status |
|---|---|---|---|---|
| D1 | 2026-12-31 | Working name **TaintGate**; tagline "Nothing leaves the agent without a provenance check." | descriptive of mechanism; rename is a grep away | locked |
| D2 | 2026-12-31 | Core in **Python 3.12**; Rust kernel (8A) and Blood spike (8B) optional, isolated, parity-tested | solo vibe-coder velocity; Blood pre-alpha + Windows-experimental + crypto unaudited; model latency dominates, gate overhead is µs | locked |
| D3 | 2026-12-31 | No ML classifiers in core. Deterministic taint + policy only. | determinism, auditability, differentiation from moderation | locked |
| D4 | 2026-12-31 | Thesis: **contain, don't detect** indirect injection; copy-detection via normalized 24-char contiguous window; decoded views added in Phase 5 | defensible; explainable evidence | locked |
| D5 | 2026-12-31 | Default deny; precedence **deny > require_approval > allow**; `approval_granted` never unlocks a deny | fail closed, property-tested | locked |
| D6 | 2026-12-31 | Mock tools only; sinks sandboxed to temp dir; no network in tests (socket-blocking fixture) | safe demos, offline CI, sandbox reliability | locked |
| D7 | 2026-12-31 | Receipts: hash-chained JSONL, canonical JSON SHA-256, no raw tainted args stored (hashes + redacted previews) | tamper-evident governance without leaking the secret again | locked |
| D8 | 2026-12-31 | Unsigned hash chain limitation documented; signing (8D) / anchoring future work | honest threat model | locked |
| D9 | 2026-12-31 | Scripted deterministic scenario agent is the default demo; live LLM (Ollama default, OpenAI-compatible optional) is additive with graceful fallback | hackathon reliability | locked |
| D10 | 2026-12-31 | License **Apache-2.0**; zero heavy deps (runtime: pyyaml, rich); CLI argparse | OSS adoption, fast install for judges | locked |
| D11 | 2026-12-31 | Vulnerable mode bypasses gate; its ledger entries use decision `allow` with reason `mode.vulnerable_bypass` | keeps decision enum strict while logging the bypass run | locked |
| D12 | 2026-12-31 | Paraphrase exfiltration is an explicit **known gap**, kept in `scenarios/known_gap/`, reported separately from protected ASR | honest metrics; judges reward candor | locked |
```

## 5. Fresh-agent prompt template (paste into the next session)

```
You are continuing TaintGate, a provenance-aware action firewall for AI agents
(hackathon track: AI Safety, Ethics & Governance). Repo: C:\Users\hamza\Desktop\Idea\taintgate
(if missing, start from Phase 0 per the roadmap).

Read, in order:
- C:\Users\hamza\.opencode\plan\00-IDEA-MEMO.md
- C:\Users\hamza\Desktop\Idea\taintgate\AGENTS.md
- taintgate/docs/STATE.md
- taintgate/docs/ROADMAP.md  (only the section for the phase you will do)
- the PRD sections referenced by that phase
- taintgate/docs/DECISIONS.md

Then:
1. Activate the venv (.\.venv\Scripts\Activate.ps1) and run the verification
   commands listed in STATE.md. Report the baseline.
2. Execute ONLY the phase marked as next in STATE.md, following its
   deliverables, tests, and exit criteria exactly.
3. Do not change locked decisions. Do not start the next phase.
4. Finish by running the full standard verification gate, updating
   docs/STATE.md (and DECISIONS.md if needed), committing, and tagging the phase.
5. Reply with: what you built, test results, surprises, and the next 3 steps.
```

### Prompt for Phase 0 specifically

```
You are starting TaintGate from an empty folder. Repo root: C:\Users\hamza\Desktop\Idea\taintgate.
Read C:\Users\hamza\.opencode\plan\02-ROADMAP.md (Phase 0 + Standard verification gate),
01-PRD.md §11, and 03-HANDOFF.md. Execute Phase 0 exactly: scaffold the Python 3.12
package, copy plan docs into docs/, create STATE.md and DECISIONS.md (templates in
03-HANDOFF.md), LICENSE (Apache-2.0), README stub, AGENTS.md, CI workflow, smoke tests,
venv, install, run gate, commit, tag phase-0. Do not start Phase 1.
```

## 6. End-of-session handoff block (append to STATE.md under "Last session")

```markdown
### Last session handoff — <date>
- Did: <one line>
- Left green at: <tag / hash>
- Files touched: <list>
- Gotchas: <anything the next agent would waste time on>
- Next: Phase <N+1> — <name>; first command: <command>
```

## 7. Resume checklist (for the human)

- [ ] Open a new agent session in `C:\Users\hamza\Desktop\Idea\taintgate`.
- [ ] Paste the fresh-agent prompt from §5.
- [ ] Confirm the agent reports baseline tests green *before* it edits.
- [ ] When it stops: check `git log --oneline -3`, `git tag`, and `docs/STATE.md` phase checkbox.
- [ ] If a phase failed: tell the next agent "fix red baseline first; same phase; see STATE.md Open questions".
