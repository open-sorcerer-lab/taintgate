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

## CLI (usable now)

```powershell
taintgate run scenarios/attack_email_exfil.yaml --mode protected
#   -> table + sink summary + Expectations: ok
#   -> writes receipts/attack_email_exfil-protected.jsonl (override with --receipt <path>)
taintgate verify receipts/attack_email_exfil-protected.jsonl
#   -> "chain OK: 2 entries (head ...)" exit 0; exit 1 lists "seq N: ..." errors
taintgate report receipts/attack_email_exfil-protected.jsonl -o report.html
#   -> self-contained HTML report (no external assets, XSS-escaped, redacted args only)
taintgate run scenarios/attack_email_exfil.yaml --mode vulnerable   # demo only: bypasses the gate
```

Receipts are unsigned hash-chained JSONL: edits, deletions, duplicates and reorders are detected;
tail truncation and a full chain rewrite are not (see `docs/THREAT_MODEL.md`). Raw arguments are
never stored — only `args_hash` (SHA-256 of canonical JSON) and redacted, truncated previews.

- Idea memo: `docs/IDEA_MEMO.md`
- PRD: `docs/PRD.md`
- Roadmap: `docs/ROADMAP.md`
- Agent handoff protocol: `docs/HANDOFF.md`
- Decisions: `docs/DECISIONS.md`
- Threat model (receipt limitations): `docs/THREAT_MODEL.md`

License: Apache-2.0 (see `LICENSE`).
