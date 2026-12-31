# TaintGate

**Nothing leaves the agent without a provenance check.**

A provenance-aware action firewall for AI agents: taint tracking, policy-as-code, and tamper-evident receipts.
Hackathon track: **AI Safety, Ethics & Governance**. Thesis: *contain, don't detect* indirect prompt injection.

> **Status:** build in progress — see `docs/STATE.md` for the current phase and `docs/ROADMAP.md` for the plan.
> Install instructions and a full README land in Phase 7; the quickstart is usable from Phase 0:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest -q
taintgate version
```

- Idea memo: `docs/IDEA_MEMO.md`
- PRD: `docs/PRD.md`
- Roadmap: `docs/ROADMAP.md`
- Agent handoff protocol: `docs/HANDOFF.md`
- Decisions: `docs/DECISIONS.md`

License: Apache-2.0 (see `LICENSE`).
