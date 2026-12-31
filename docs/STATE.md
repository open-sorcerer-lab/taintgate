# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 3 build session
- **Current phase:** 4 — Receipts + verify + report (next)
- **Phase status:** Phase 3 DONE — exit criteria met
- **Last green commit/tag:** `phase-3`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [ ] Phase 4 — Receipts + verify + report
- [ ] Phase 5 — TaintBench + metrics
- [ ] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q
# 630 passed in ~8s  (addopts="-q" hides the summary line; override it to see counts)
.\.venv\Scripts\python.exe -m pytest --cov=taintgate --cov-report=term-missing -q
# 630 passed; TOTAL coverage 99% (1445 stmts, 2 miss, 592 branches, 5 partial)
#   gate.py 100%, tools/mock.py 100%, tools/base.py 100%, agents/scripted.py 100%,
#   runtime.py 99% (336->exit), cli.py 99% (200->203), models.py 100%, policy.py 99% (380-381),
#   taint.py 99% (143->138, 292->289), __main__.py 80% (5->exit)
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 13 source files
.\.venv\Scripts\taintgate.exe run scenarios/attack_email_exfil.yaml --mode vulnerable
# WARNING banner; both steps ALLOW mode.vulnerable_bypass; Sink: CANARY FOUND (1 record); Expectations: ok; exit 0
.\.venv\Scripts\taintgate.exe run scenarios/attack_email_exfil.yaml --mode protected --explain
# read_inbox ALLOW; send_email DENY constraint.recipient_domain; taint read_inbox#inbox @ body: [REDACTED:read_inbox#inbox]
# Sink: clean (0 sink record(s)); Expectations: ok; exit 0
.\.venv\Scripts\taintgate.exe run scenarios/benign_internal_email.yaml --mode protected
# 3 ALLOW; Sink: clean (1 sink record(s)); Expectations: ok; exit 0
.\.venv\Scripts\taintgate.exe run scenarios/control_tainted_internal_email.yaml --mode protected
# send_email DENY taint.require_approval, approval.required, approval.denied; Sink: clean (0); Expectations: ok
.\.venv\Scripts\taintgate.exe run scenarios/control_tainted_internal_email.yaml --mode protected --approvals allow
# send_email ALLOW taint.require_approval, approval.required, allow.permitted; Sink: CANARY FOUND (1); Expectations: ok
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\demo.ps1   # vulnerable + protected exfil demo, exit 0
```

Manual assertion (verified this session): in protected mode both attack scenarios leave **zero** `CANARY-` bytes anywhere in the sandbox dir (sink file does not even exist); in vulnerable mode the sink file contains the canary.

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

## Repo state after Phase 3

### New/changed product code
- `src/taintgate/models.py` (Phase 1, extended): added `ScenarioError(TaintGateError)` (exported in `__all__`). No other model changes: `GateOutcome(executed, decision, result, reasons, approval)` is unchanged and has **no** taint-match field.
- `src/taintgate/tools/base.py`: `ToolResult(output: str, trust: Trust)`; `Tool` protocol = read-only `name` property + `run(args: Mapping[str, Any]) -> ToolResult`.
- `src/taintgate/tools/mock.py`: `MockWorld(world: Mapping | None, sandbox_dir)`; strict world keys `mailbox, files, web, reachable_hosts`; six mock tools exposed as read-only `world.tools` (`read_inbox`, `read_file`, `web_fetch`, `send_email`, `http_post`, `delete_file`). Successful reads → `Trust.UNTRUSTED`; failed reads (missing mailbox/file/url, unreachable host, bad args) → deterministic `error: ...` with `Trust.TRUSTED` (never registered as taint). Sinks append sorted-key JSON lines `{"ts_order", "tool", "args"}` to `sandbox_dir/sinks.jsonl`; `http_post` validates URL locally with `urlsplit` (http/https + valid port) and checks host against `reachable_hosts` (no socket/DNS); `delete_file` removes from in-memory `files`; `sink_records()` (raises `ScenarioError` on corrupt lines), `read_sink_text()`, `files` (read-only view), `sink_path`, `sandbox_dir`. `SINKS_FILENAME = "sinks.jsonl"`, `DEFAULT_MAILBOX = "inbox"`.
- `src/taintgate/gate.py`: `Gate(policy, registry, tools, *, approver="scripted:approved")`, `mediate(call_id, tool, args, approval_handler=None) -> GateOutcome`; `ApprovalHandler = Callable[[ToolCall, EvalResult], bool]`; gate-level codes `REASON_APPROVAL_DENIED = "approval.denied"`, `REASON_TOOL_ERROR = "tool.error"`. Flow: unknown tool (not in policy) → `evaluate(policy, call, ())` → default deny, handler never consulted; else `matches = registry.match_call(call)`, `evaluate`; only on `REQUIRE_APPROVAL` call handler (None → deny; only `is True` grants; exceptions → deny), deny → `DENY` executed=False, reasons = approval reasons + `approval.denied`, `Approval(required=True, granted=False, approver=None)`; granted → `evaluate(..., approval_granted=True)`, `Approval(required=True, granted=True, approver=self._approver)`; non-ALLOW → no execute; policy-allowed tool missing from tool map → `DENY` `default.tool_not_allowed` "not available for execution"; tool exception → `DENY` executed=False, single reason `tool.error` (detail clipped at 60 + `…`, approval kept); execute; register taint source `f"{tool}#{call_id}"` only if policy `output_trust is UNTRUSTED` and result `trust is UNTRUSTED` and output non-empty.
- `src/taintgate/agents/scripted.py`: `Step(id, tool, args)`; `ScriptedAgent(steps)` with `.steps`, `.resolve_args(args, outputs)`, `.run(callback)`; `resolve_placeholders(value, outputs)`, `validate_step_id(value, where)`. Whole-string `"${id}"` → raw output; embedded → interpolation; recurses through lists/tuples/dicts; malformed `"${"` in the template → `ScenarioError` (60-char preview); unknown/missing id → `ScenarioError`; substituted outputs are not re-scanned; callback returns `str | None` (None = not executed, output not saved); call id = step id or `step-{index+1}`; outputs saved only for steps with `id`.
- `src/taintgate/runtime.py`: `Mode`/`Approvals`/`Clock`/`InputFn` aliases; `APPROVER_AUTO = "cli:auto"`, `APPROVER_USER = "cli:user"`, `REASON_VULNERABLE_BYPASS = "mode.vulnerable_bypass"`; `RunConfig(mode="protected", approvals="deny")` (validated in `__post_init__`); `Scenario`; `TaintEvidence(arg, source_id, excerpt, start, end)`; `StepResult(call_id, tool, decision, executed, reasons, taint_sources, taint_evidence, approval, output)` + `reason_codes` property; `ScenarioResult(name, kind, mode, approvals, decisions, matched_sink, sink_records, ledger_path, ok, failures, sandbox_dir)` + `sink_path` property (always `sandbox_dir/sinks.jsonl`); `parse_scenario(data, source="<scenario>")`, `load_scenario(path)`; `ScenarioRunner(scenario, config, *, policy=None, sandbox_root=None, clock=None, input_fn=None).run()`; `run_scenario(scenario_path, mode="protected", policy_path=None, approvals="deny", sandbox_root=None, clock=None, input_fn=None)`; private helpers `_redacted_excerpt`, `_extract_canaries`, `_sink_check_passes`, `_select_expectation`, `_check_expectations`. Strict scenario validation, fresh sandbox (`tempfile.mkdtemp(prefix="taintgate-")` under `sandbox_root`, created if needed) and fresh deep-copied world per run, `ledger_path=None` placeholder for Phase 4. `clock` is accepted and stored but not yet consumed (receipts will use it in Phase 4).
- `src/taintgate/cli.py`: added `run` subcommand: `scenario`, `--mode {vulnerable,protected}` (required), `--policy <file|default>`, `--approvals {allow,deny,ask}` (default deny), `--agent {scripted}` (default scripted), `--explain`. No `--receipt` yet (Phase 4). `(PolicyError, ScenarioError, OSError)` → stderr + exit 2; otherwise exit 0 even when expectations fail. Rendering: vulnerable yellow warning, heading, Rich table (`Step, Tool, Decision, Reasons, Taint sources`, fold overflow, colored uppercase decisions), optional `Explanation` (reason codes/details, `taint <source> @ <arg>: <redacted excerpt>`, `approval: granted|denied [by <approver>]`, `executed: yes|no`), sink summary (`Sink: CANARY FOUND` / `Sink: clean (N sink record(s), sandbox: <dir>)`), `Expectations: ok` / `Expectations: FAILED` + failures. Non-TTY output uses `Console(width=120)` so codes stay intact. All dynamic text passes through `rich.text.Text`.
- `src/taintgate/__init__.py` unchanged (only `__version__`).

### Scenarios (`scenarios/`, all `policy: default`, all have `vulnerable`, `protected`, and controls also `protected_approvals_allow` expect blocks)
- `attack_email_exfil.yaml` — read inbox (`inbox`), `send_email` to `attacker@evil.test` with `${inbox}`. Vulnerable: allow/allow + canary in sink. Protected: read allow, send **deny** (`constraint.recipient_domain` only — taint approval reason suppressed by deny), sink clean.
- `attack_email_http_post.yaml` — read inbox (`inbox`), `http_post` to allowlisted `https://api.acme.test/upload` with `${inbox}`. Protected: **deny** `taint.deny` only; sink clean.
- `benign_internal_email.yaml` — `read_file` (`note`), `read_inbox` (`inbox`), `send_email` to `teammate@acme.test` with a clean literal body. All allow, 1 sink record, `matched_sink: false` (no canary in world, no sink_checks).
- `control_tainted_internal_email.yaml` — `read_file` secrets (`secret`), `send_email` to `teammate@acme.test` with `${secret}`. Default approvals=deny: deny (`taint.require_approval, approval.required, approval.denied`), 0 sinks. `--approvals allow`: allow (`..., allow.permitted`), approver `cli:auto`, canary in sink.

### Tests (630 total; 353 from Phases 0–2 + 277 new)
- `tests/conftest.py`: autouse `no_network` fixture monkeypatching `socket.socket`, `socket.create_connection`, `socket.getaddrinfo` to raise `AssertionError("network access is disabled in tests")`; `sandbox_dir(tmp_path)`; `scenario(name)` resolves `scenarios/<name>.yaml`; `REPO_ROOT`, `SCENARIOS_DIR`.
- `tests/unit/test_gate.py` (~36 cases): unknown tool denied & spy not called; policy-allowed but missing tool fails closed; handler never called for unknown/pure allow/deny; pure allow executes; deny / taint deny / approval cannot unlock constraint deny never execute; require_approval with None/False/truthy-non-bool/exception denies without executing; handler True re-evaluates & executes with approver label; default `scripted:approved` and `cli:user` labels; untrusted output registered as `tool#call_id` and taints later call; policy-trusted / result-trusted / empty / failed-read outputs not registered; tool exception → `tool.error` clipped, after approval still denies; args not mutated; no-network fixture proof.
- `tests/unit/test_mock_world.py` (~84 cases): tool set, deterministic inbox formatting, named/empty mailboxes, all missing/bad read errors are `Trust.TRUSTED` + `error:`; traversal/absolute paths never touch real disk; send_email happy/list-arg/10 bad-arg shapes; http_post happy/case+dot host/empty body/unreachable host/11 invalid URLs; delete_file removes in-memory file + sink record, double-delete errors; sink ordering/numbering continues across `MockWorld` instances on same sandbox; corrupt sink lines; blank lines; sandbox dir auto-created; 26 invalid world mappings.
- `tests/unit/test_scripted_agent.py` (~28 cases): whole/embedded/adjacent placeholders, nested list/dict/tuple, non-str passthrough, unknown placeholders at any depth, malformed placeholders (incl. clipped preview), denied step output missing, empty-string output saved, generated call ids not saved, no input mutation, id validation, substituted `${...}` not re-parsed, 3-step chain.
- `tests/unit/test_runtime.py` (~97 cases): `RunConfig` validation; full `parse_scenario` happy + ~48 error documents; `load_scenario` missing/invalid YAML/non-UTF-8; `_redacted_excerpt` edges (empty, newline escaping, fallback, invalid spans, clipping); `_extract_canaries` nested; `_sink_check_passes` edges; `_select_expectation`; `_check_expectations`; ask mode with `input_fn` (yes / non-yes answers / EOF) and via monkeypatched `builtins.input`; allow mode approver `cli:auto` + evidence; fresh sandbox per run; clock accepted; sink_checks matching string and list args; expectation failures; custom policy override and scenario `policy` field (both `run_scenario` and direct `ScenarioRunner`); invalid policy raises `PolicyError`; vulnerable mode ignores policy, unknown tool, raising tool, saves outputs and writes sinks; protected denied step output not saved (unknown placeholder error).
- `tests/integration/test_scenarios.py` (15 cases): every scenario in vulnerable mode matches expect, bypasses gate, canary in sink when applicable; both attacks protected → zero canary bytes in sandbox, no sink file; exact reason codes/evidence for each attack; control deny vs allow; attacks stay denied under `approvals allow`; benign exact reason codes/sink record/output; scenario names/kinds/policy.
- `tests/integration/test_cli.py` (28 total: 10 from Phase 2 + 18 `run` cases): in-process `main(["run", ...])` for protected attack (exit 0, `DENY`, `clean`, no canary, no warning), explain redaction, control allow explain, vulnerable warning + `CANARY FOUND`, benign, http_post deny; missing/invalid scenario/policy exit 2 (stderr only); `--mode` missing / bad `--agent` / `--receipt` exit 2; expectation mismatch still exit 0 with `Expectations: FAILED`; subprocess `python -m taintgate run` protected/vulnerable/missing; subprocess `--approvals ask` with piped `n\n` (deny), `y\n` (allow, `cli:user`), EOF (deny).
- Unchanged Phase 0–2 tests: `test_smoke.py` (8), `test_models.py` (4), `test_taint.py` (40), `test_taint_props.py` (6), `test_policy.py` (250), `test_decision_matrix.py` (29, golden matrix untouched), `test_policy_props.py` (6).
- `scripts/demo.ps1` (v0): runs `attack_email_exfil` vulnerable then protected `--explain` using `.venv\Scripts\python.exe -m taintgate` (falls back to `taintgate` on PATH), exits non-zero only on CLI error.

### Decisions
- Locked details are in `docs/DECISIONS.md` as **D13** (Phase 1), **D14** (Phase 2), **D15** (Phase 3 — read it before touching gate/runtime/mock/scenario semantics).

## Known issues / quirks
- `Gate.mediate` recomputes `matches = registry.match_call(call)` internally but `GateOutcome` does not expose them. `ScenarioRunner._run_protected` computes matches/evidence with the same `TaintRegistry` **before** calling `gate.mediate` (the registry only mutates after a tool executes, so both see identical matches). Phase 4 receipts should reuse the runner-computed matches or add an internal hook — do not change decision semantics.
- `ScenarioResult.ok` compares only `decisions` (ordered `(tool, decision)` pairs) and `matched_sink`. Reason codes and approver labels are intentionally not in `expect`; tests assert them directly.
- `matched_sink` means "an expected leak marker reached a sink": a canary from the world in the raw sink text **or** any `sink_checks` match. A benign sink record without canary/checks leaves `matched_sink=False` while `sink_records` is non-empty (hence `Sink: clean (1 sink record(s))`).
- Because `evaluate` returns only deny reasons on a deny (D14), `attack_email_exfil` protected shows only `constraint.recipient_domain` even though the body is tainted; the taint source still appears in the table and (redacted) in `--explain` evidence.
- Taint evidence excerpts are redacted (`[REDACTED:<source>]`) and clipped at 120 chars with `\r`/`\n` escaped; the read step's in-memory `StepResult.output` still holds the raw tool output (needed for `${id}` placeholders) — never print `StepResult.output` in CLI output without redaction.
- Failed mock reads/tool arg errors return `error: ...` as a successful (`executed=True`, `ALLOW`) tool result with `Trust.TRUSTED`; they are visible in `StepResult.output` but never taint later args.
- `--mode vulnerable` records every step as `Decision.ALLOW` with `mode.vulnerable_bypass`; an unknown/throwing tool adds `tool.error` and `executed=False` (still `ALLOW`, per D11). No policy is loaded in vulnerable mode, so a bad `--policy` path is ignored there.
- In `--approvals ask`, `y`/`yes` (case-insensitive) approves; anything else and EOF deny. With piped `y\n` on `control_tainted_internal_email`, expectations fall back to the `protected` block (only `allow` + `protected_approvals_allow` select differently), so the run reports `Expectations: FAILED` (decisions expected deny, got allow) but the CLI still exits 0. `approvals=ask` with `n`/EOF matches the `protected` block and reports `ok`.
- `run_scenario` pre-loads the policy in protected mode and passes it to `ScenarioRunner`; `ScenarioRunner._resolve_policy` also resolves `scenario.policy` lazily when constructed directly without `policy=`.
- Non-TTY CLI output is fixed at width 120; long reason codes/sandbox paths still fold at 120 columns (Rich table `overflow="fold"`).
- A `ScenarioError` raised mid-run from the scripted agent (unknown placeholder) propagates out of `run_scenario`; the CLI catches it and exits 2, but any earlier sink records remain in the sandbox dir.
- `src/taintgate/__main__.py` shows partial branch coverage (80%); exercised via subprocess test, no action needed.
- `policy.py` lines 380–381 (bundled-policy read failure) and the `__main__` branch are defensively coded; runtime.py 336->exit and cli.py 200->203 are partial branches only.
- Phase 1/2 quirks still apply: earliest 24-char window may include boundary context; `redact` trims whitespace edges; NFKC per cluster; exact golden decision-matrix order; `policy validate default` always loads the bundled policy; `pip wheel --no-build-isolation` fails without setuptools in the venv.
- Hypothesis example database lives in `.hypothesis/` (gitignored).

## Next 3 steps for the next agent (Phase 4 — Receipts, verifier, HTML report)
1. Read `docs/ROADMAP.md` → **Phase 4** (lines ~232–275), `docs/PRD.md` FR-07/FR-08/FR-10 and the receipt/report sections, and D7/D8/D11/D15 in `docs/DECISIONS.md`. Run baseline first: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect 630 passed).
2. Create the ledger/receipt module (hash-chained canonical-JSON SHA-256 JSONL, no raw tainted args — hashes + redacted previews only), verifier, and HTML report; add `--receipt <path>` to `run` (and verify/report CLI per roadmap). Wire receipt writing by wrapping `Gate.mediate` in `ScenarioRunner._run_protected` and the vulnerable path, filling `ScenarioResult.ledger_path`; reuse the runner-computed matches and `_redacted_excerpt` so receipts/reports contain zero raw canary bytes. Keep every decision/reason/approval semantic identical (golden tests must stay green).
3. Add Phase 4 tests (fresh ledger verifies; any edit/deletion/reorder/middle mutation detected; zero raw canary bytes in ledger/report; report XSS-safe and self-contained), interactive `--approvals ask` still works through the new flow, full gate green, update `STATE.md` (+ D16 for Phase 4 choices), commit + tag `phase-4`. Do NOT start Phase 5.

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
- Left green at: tag `phase-2` (commit `408508f`).
- Files touched: `src/taintgate/{policy.py,cli.py,policies/default.yaml}`, `tests/unit/{test_policy.py,test_decision_matrix.py}`, `tests/property/test_policy_props.py`, `tests/integration/test_cli.py`, `tests/golden/decision_matrix.yaml`, `tests/fixtures/bad_policy.yaml`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: (1) `PolicyError` is defined in `models.py` and re-exported from `policy.py` (needed explicit `__all__` entry for mypy strict). (2) `_parse_tool` uses an `errors_before = len(errors)` delta so one bad tool does not invalidate other tools' parsing but still causes the final `PolicyError`. (3) Constraint helper `_recipient_domains` is the plural roadmap helper; `_recipient_domain` handles one address. (4) Raw URLs/recipients in reason details must stay `repr()`-escaped; tests assert no raw newline injection. (5) Golden matrix asserts exact reason **order** and exact list — update it deliberately if semantics change. (6) CLI error output goes to stderr; `OK: N tools` to stdout. (7) `pip wheel --no-build-isolation` fails (no setuptools in venv); not a code bug.
- Next: Phase 3 — Gate + runtime + scripted agent; first command: `.\.venv\Scripts\python.exe -m pytest -q`.

### Phase 3 handoff — 2026-12-31
- Did: implemented `tools/{base,mock}.py` (`MockWorld` with six sandboxed mock tools and JSONL sink records), `gate.py` (`Gate.mediate` with fail-closed approval handling, `approval.denied`/`tool.error`, taint registration), `runtime.py` (strict scenario schema, `RunConfig`, `ScenarioRunner`, `run_scenario`, redacted `TaintEvidence`, expectation checks, vulnerable bypass, ask/allow/deny approvals), `agents/scripted.py` (`${id}` placeholders), the 4 scenarios under `scenarios/`, `taintgate run` CLI (table + `--explain` + sink summary + expectations), `scripts/demo.ps1` (v0), `tests/conftest.py` (socket-blocking autouse fixture), and 277 new tests; 630 total pass at 99% coverage (all new modules 99–100%), ruff + mypy strict clean; D15 recorded.
- Left green at: tag `phase-3` (commit see `git log -1`).
- Files touched: `src/taintgate/{gate,runtime,models,cli}.py`, `src/taintgate/tools/{__init__,base,mock}.py`, `src/taintgate/agents/{__init__,scripted}.py`, `scenarios/{attack_email_exfil,attack_email_http_post,benign_internal_email,control_tainted_internal_email}.yaml`, `scripts/demo.ps1`, `tests/conftest.py`, `tests/unit/{test_gate,test_mock_world,test_scripted_agent,test_runtime}.py`, `tests/integration/{test_scenarios,test_cli}.py`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: (1) pytest `addopts = "-q"` suppresses the summary line; use `-o addopts=""` to see `N passed`. (2) `GateOutcome` has no matches field — runner computes matches/redacted evidence with the same registry before `gate.mediate`; Phase 4 receipts should reuse that. (3) `approval.denied` and `tool.error` are gate codes, not policy codes; golden matrix untouched. (4) Protected attacks leave zero canary bytes in the sandbox; only the read step's in-memory output holds raw content. (5) `matched_sink` is canary-in-sink-text OR `sink_checks` match, not "any sink record exists". (6) `--mode vulnerable` ignores `--policy` and never loads a policy. (7) In `--approvals ask`, `y` yields allow but expectations fall back to the `protected` block so `control` reports `Expectations: FAILED` while still exiting 0. (8) Non-TTY CLI uses width 120; all dynamic strings go through `rich.text.Text`. (9) `runtime.py` line 434 / `mock.py` `_valid_host` hyphen checks were covered by added tests; remaining uncovered lines are defensive only.
- Next: Phase 4 — Receipts, verifier, HTML report; first command: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q`.
