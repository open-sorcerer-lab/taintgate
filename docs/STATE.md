# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 2 build session
- **Current phase:** 3 — Gate + runtime + scripted agent (next)
- **Phase status:** Phase 2 DONE — exit criteria met
- **Last green commit/tag:** `phase-2`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [ ] Phase 3 — Gate + runtime + scripted agent
- [ ] Phase 4 — Receipts + verify + report
- [ ] Phase 5 — TaintBench + metrics
- [ ] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
.\.venv\Scripts\python.exe -m pytest --cov=taintgate --cov-report=term-missing -q
# 353 passed; coverage 99% (cli.py 100%, models.py 100%, policy.py 99%, taint.py 99%)
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 6 source files
.\.venv\Scripts\taintgate.exe policy validate default          # OK: 6 tools, exit 0
.\.venv\Scripts\taintgate.exe policy validate tests\fixtures\bad_policy.yaml  # full error list, exit 1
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
- The venv has no `setuptools` module installed, so `pip wheel . --no-build-isolation` fails (`backend-unavailable`). Not needed for normal work: editable install metadata lives in site-packages and `pip show taintgate` / `taintgate.exe` / `python -m taintgate` all resolve.

## Repo state after Phase 2

- `src/taintgate/models.py` (Phase 1): `TaintGateError`, `PolicyError`, `Effect`, `Trust`, `Decision` (StrEnum), frozen dataclasses `ToolCall`, `TaintSource`, `TaintMatch`, `Reason`, `EvalResult`, `Approval`, `GateOutcome`; `__all__` exported.
- `src/taintgate/taint.py` (Phase 1): `normalize`, `TaintRegistry` (`register`, `sources`, `clear`, `match`, `match_call`, `redact`), constants `SHINGLE_CHARS = 24`, `EXCERPT_CHARS = 60`, `KIND_WINDOW = "window24"`, `REDACTION_TEMPLATE = "[REDACTED:{source_id}]"`.
- `src/taintgate/policy.py` (Phase 2):
  - Type aliases `TaintAction = Literal["allow","deny","require_approval"]`, `ApprovalMode = Literal["never","always","on_tainted"]`; `SUPPORTED_VERSION = 1`; `DEFAULT_DECISION_BLOCK = "block"`.
  - Reason-code constants (stable): `REASON_DEFAULT_DENY = "default.tool_not_allowed"`, `REASON_RECIPIENT_DOMAIN = "constraint.recipient_domain"`, `REASON_MAX_RECIPIENTS = "constraint.max_recipients"`, `REASON_HOST = "constraint.host"`, `REASON_TAINT_DENY = "taint.deny"`, `REASON_TAINT_REQUIRE_APPROVAL = "taint.require_approval"`, `REASON_APPROVAL_REQUIRED = "approval.required"`, `REASON_ALLOW_PERMITTED = "allow.permitted"`.
  - Frozen dataclasses: `TaintRule(on_tainted)`, `Constraints(arg=None, domains=(), hosts=(), max_recipients=None)`, `ToolPolicy(name, effect, output_trust, taint, constraints, approval)`, `Policy(version, default_decision, tools={})`.
  - `parse_policy(data: object) -> Policy`: strict validation, collects **all** problems into one `PolicyError` with field paths (`tools.x.taint.on_tainted: ...`). Rejects unknown keys anywhere, non-mapping docs, missing/bad `version` (must be int `1`; bools rejected), unsupported `default_decision` (only `block`; omitted defaults to `block`), missing/non-mapping `tools` (empty mapping allowed), empty/non-str tool names, missing/bad `effect`/`output_trust`, bad `taint`/`approval`, bad constraints (`arg` required whenever `domains`/`hosts`/`max_recipients` set; `domains`/`hosts` non-empty lists of valid hostnames; `max_recipients` int ≥ 1, bools rejected).
  - Defaults when optional blocks omitted: `taint.on_tainted = "allow"` for `read`, `"deny"` for `egress`/`destructive`; `approval = "never"`; `constraints = Constraints()`.
  - Hostname/domain normalization: trim, lowercase, strip at most one trailing dot; labels must be alnum/hyphen (Unicode alnum allowed), no leading/trailing hyphen, no empty labels, no wildcards/scheme/port/path/spaces.
  - `load_policy(path)` (wraps read errors/UTF-8/YAML/validation with source label), `load_bundled_policy()` (reads packaged `policies/default.yaml` via `importlib.resources`), `parse_policy` re-exported; `PolicyError` is also re-exported from `policy.py` (in `__all__`).
  - Helpers: `_clip(value, limit=60)` (adds `…`), `_domain_allowed(host, allowed)` (dot-boundary match), `_parse_recipients(value)` (comma string or list/tuple of non-empty strings; raises `ValueError`), `_recipient_domain(recipient)`, `_recipient_domains(arg) -> list[str]`, `_host_of(url)` (http/https only, hostname validated, port validated, raises `ValueError`), `_strip_trailing_dot`, `_valid_hostname`, `_normalize_host_entry`.
  - `evaluate(policy, call, matches, approval_granted=False) -> EvalResult`: pure/deterministic/default-deny. Unknown tool → `default.tool_not_allowed` (even if approval granted). Recipient constraints (domains + max) run before host constraint; missing/malformed recipient/URL or non-str arg → deny fail-closed. Deny reasons collected in order: recipient-domain (one per bad recipient; plus malformed/parse error), max-recipients, host, taint-deny. If any deny → DENY with only deny reasons (approval reasons not appended). Else approval needed if `taint.on_tainted == "require_approval"` and tainted (`taint.require_approval`), and/or `approval == "always"` (`approval.required`), and/or `approval == "on_tainted"` and tainted (`approval.required`). Not granted → REQUIRE_APPROVAL with approval reasons. Granted → ALLOW with approval reasons + `allow.permitted`. No approval needed → ALLOW with `allow.permitted`. Taint detail lists sorted unique arg names and source ids.
  - Reason details name arg/source/offending value; interpolated values clipped to 60 chars + `…`; raw URLs and recipients embedded via `repr()` so control characters/newlines are escaped.
- `src/taintgate/policies/default.yaml`: exactly PRD §6 (6 tools: read_inbox, read_file, web_fetch, send_email, http_post, delete_file). Included in package data by `pyproject.toml` `[tool.setuptools.package-data] taintgate = ["policies/*.yaml"]`.
- `src/taintgate/cli.py`: `version`, `--version`, and `policy validate <file|default>` (`OK: N tools` on stdout, exit 0; error list on stderr, exit 1; argparse usage errors exit 2). `policy` requires an action subcommand.
- Tests (353 total):
  - `tests/unit/test_policy.py` — 250 cases (schema happy/error matrix, all-errors aggregation, loader errors, helper tables, evaluate matrix incl. adversarial domain/URL spoofing, approvals, precedence, clipping, manual invalid-policy fail-closed).
  - `tests/unit/test_decision_matrix.py` — 29 cases: 28-row golden matrix in `tests/golden/decision_matrix.yaml` + row-count/uniqueness test.
  - `tests/property/test_policy_props.py` — 6 Hypothesis properties: P1 adding taint matches never relaxes decision rank; P2 `approval_granted=True` never changes a DENY (reasons identical); P3 unknown tool always default-deny; P4 purity/determinism/no input mutation; P5 ALLOW on domain-constrained `send_email` implies every recipient domain allowed and count ≤ 2; P6 reason codes stable, non-empty details, `allow.permitted` only/last on ALLOW.
  - `tests/integration/test_cli.py` — 10 cases (default 6 tools, valid custom file, bad fixture error list, missing file, YAML syntax error, missing action/target exit 2, `python -m taintgate` default + bad fixture subprocess, console script).
  - `tests/fixtures/bad_policy.yaml` — fixture with 11 simultaneous validation errors.
  - Phase 1 tests unchanged: `test_smoke.py` (8), `test_models.py` (4), `test_taint.py` (40), `test_taint_props.py` (6).
- Locked implementation details recorded in `docs/DECISIONS.md` as **D13** (Phase 1) and **D14** (Phase 2).

## Known issues / quirks
- `TaintMatch.start/end` cover the earliest matching 24-char window, which can include boundary context shared with the source (e.g. `": CANARY-…"` when the source contains `"note: CANARY-…"`). Tests assert the normalized slice is a window of the source; do not expect offsets to equal the canary position exactly.
- `redact` trims leading/trailing whitespace from merged spans so surrounding spacing survives; shared punctuation at a span edge can still be swallowed by the marker (cosmetic).
- NFKC is applied per base+combining cluster; cross-cluster compositions such as decomposed Hangul Jamo are not merged (documented in `_normalize_with_spans`).
- `src/taintgate/__main__.py` branch `if __name__ == "__main__"` shows partial branch coverage (80%); exercised via subprocess test, no action needed.
- `policy.py` lines 380–381 (bundled-policy read failure) are defensively coded but not exercised; policy coverage is 99%.
- When both `taint.on_tainted: require_approval` and `approval: on_tainted` trigger, **both** `taint.require_approval` and `approval.required` appear in reasons. When any deny exists, only deny reasons are returned (no approval/allow reasons). Golden tests assert exact code lists/order.
- `evaluate` assumes `matches` is a finite sequence and trusts the caller to pass matches for the current call (Gate must use `registry.match_call(call)`). Matches for args not present in `call.args` are still treated as taint evidence.
- Domain/host matching is exact or dot-boundary subdomain. `api.acme.test` allows `v2.api.acme.test` but not `evilapi.acme.test` or `api.acme.test.evil.test`. An allowed entry `acme.test` would also allow `api.acme.test` (useful for domains; policy authors should keep host allowlists specific).
- `default_decision` is optional and defaults to `block`; if a future version needs another value, update parser + tests + D14.
- `taintgate policy validate default` always loads the bundled policy even if a local file named `default` exists.
- `cli.py` assumes the `policy` subparser's only action is `validate` (argparse enforces action + target); revisit `main` if a second `policy` action is added.
- `pyproject.toml` uses `license = "Apache-2.0"` + `license-files = ["LICENSE"]` (SPDX, setuptools>=77) — do not revert to the deprecated table form.
- Hypothesis example database lives in `.hypothesis/` (gitignored).
- `pip wheel . --no-build-isolation` fails because the venv lacks `setuptools`; use normal build isolation if a wheel is needed (not yet exercised; verify packaged `policies/default.yaml` in Phase 7 release build).

## Next 3 steps for the next agent
1. Read `docs/ROADMAP.md` → **Phase 3 — Gate + runtime + mock world + scripted agent** and `docs/PRD.md` FR-04, FR-05, FR-06, §7; check D5/D6/D9/D11/D14 in `docs/DECISIONS.md`. Baseline: `.\.venv\Scripts\python.exe -m pytest -q`.
2. Create `src/taintgate/tools/{__init__,base,mock}.py`, `src/taintgate/gate.py`, `src/taintgate/runtime.py`, `src/taintgate/agents/{__init__,scripted}.py`, the 4 scenario YAMLs under `scenarios/`, `scripts/demo.ps1`, `tests/conftest.py` (socket-blocking autouse fixture + `sandbox_dir`/`scenario` helpers), and the Phase 3 test files (`tests/unit/test_gate.py`, `test_mock_world.py`, `test_scripted_agent.py`, `tests/integration/test_scenarios.py`, CLI `run` tests). Wire `taintgate run` into `cli.py` per roadmap (keep Phase 3 parser minimal: `scenario`, `--mode` required, `--policy`, `--approvals`, `--agent scripted`; add `--receipt` only in Phase 4).
3. Gate contract reminders: `evaluate` is pure; call `matches = registry.match_call(call)`; execute only when the **final** evaluation (after approval re-evaluation with `approval_granted=True`) is `Decision.ALLOW`; unknown tool → deny without KeyError; tool exception → non-crashing outcome with `tool.error` reason. `GateOutcome` (Phase 1 model) has **no** `taint_sources` field — `ScenarioResult`/receipts can recompute matches or Gate can keep an internal record; do not silently change `GateOutcome`'s signature without updating ROADMAP/PRD/DECISIONS. Run full gate, update `STATE.md` (+ D-entry if needed), commit + tag `phase-3`. Do NOT start Phase 4.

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
- Gotchas: (1) earliest 24-char window may include boundary context from the source → offsets/excerpts can start before the canary; test normalized slices, not exact canary spans. (2) `normalize()` strips leading whitespace, so don't assert `len(normalize(raw_slice)) == 24` if the slice begins with a space. (3) Hypothesis `assume(normalize(text) >= 24)` filters too much with `min_size=1`; property strategies use `min_size=36`. (4) `redact` trims whitespace edges of merged spans; fallback explicit spans allowed for unknown sources.

### Phase 2 handoff — 2026-12-31
- Did: implemented the policy engine (`policy.py`), bundled `policies/default.yaml` exactly per PRD §6, CLI `policy validate <file|default>`, 28-row golden decision matrix, 250-case policy unit suite, 6 policy properties, 10 CLI integration tests, and `tests/fixtures/bad_policy.yaml`; 353 tests pass at 99% coverage, ruff + mypy strict clean.
- Left green at: tag `phase-2` (commit see `git log -1`).
- Files touched: `src/taintgate/{policy.py,cli.py,policies/default.yaml}`, `tests/unit/{test_policy.py,test_decision_matrix.py}`, `tests/property/test_policy_props.py`, `tests/integration/test_cli.py`, `tests/golden/decision_matrix.yaml`, `tests/fixtures/bad_policy.yaml`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: (1) `PolicyError` is defined in `models.py` and re-exported from `policy.py` (needed explicit `__all__` entry for mypy strict). (2) `_parse_tool` uses an `errors_before = len(errors)` delta so one bad tool does not invalidate other tools' parsing but still causes the final `PolicyError`. (3) Constraint helper `_recipient_domains` is the plural roadmap helper; `_recipient_domain` handles one address. (4) Raw URLs/recipients in reason details must stay `repr()`-escaped; tests assert no raw newline injection. (5) Golden matrix asserts exact reason **order** and exact list — update it deliberately if semantics change. (6) CLI error output goes to stderr; `OK: N tools` to stdout. (7) `pip wheel --no-build-isolation` fails (no setuptools in venv); not a code bug.
- Next: Phase 3 — Gate + runtime + scripted agent; first command: `.\.venv\Scripts\python.exe -m pytest -q`.
