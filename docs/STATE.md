# TaintGate — STATE

- **Updated:** 2026-12-31 by Phase 4 build session
- **Current phase:** 5 — TaintBench, normalization upgrades, and numbers (next)
- **Phase status:** Phase 4 DONE — exit criteria met
- **Last green commit/tag:** `phase-4`

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [ ] Phase 5 — TaintBench + metrics
- [ ] Phase 6 — Live LLM + demo polish
- [ ] Phase 7 — Docs + OSS release
- [ ] Phase 8 — Optional flex

## Verification commands (last run: all green)

```powershell
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q
# 781 passed in ~27s  (addopts="-q" hides the summary line; override it to see counts)
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q --cov=taintgate --cov-report=term-missing
# 781 passed; TOTAL coverage 99% (1841 stmts, 2 miss, 734 branches, 6 partial)
#   receipt.py 100% (331 stmts, 120 branches), models.py 100%, gate.py 100%, tools/mock.py 100%,
#   tools/base.py 100%, agents/scripted.py 100%, tools/__init__.py 100%, agents/__init__.py 100%,
#   runtime.py 99% (341->exit), cli.py 99% (218->223, 250->253), taint.py 99% (143->138, 292->289),
#   policy.py 99% (380-381), __main__.py 80% (5->exit)
.\.venv\Scripts\python.exe -m ruff check .
# All checks passed!  (src + tests)
.\.venv\Scripts\python.exe -m mypy src
# Success: no issues found in 14 source files
.\.venv\Scripts\taintgate.exe run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/prot.jsonl
#   -> read_inbox ALLOW; send_email DENY constraint.recipient_domain; Sink: clean (0); Expectations: ok; exit 0
#   -> Receipt: receipts\prot.jsonl (verify with: taintgate verify receipts\prot.jsonl)
.\.venv\Scripts\taintgate.exe verify receipts/prot.jsonl
# chain OK: 2 entries (head <64-hex>)     exit 0
.\.venv\Scripts\taintgate.exe report receipts/prot.jsonl -o report.html
# Report: report.html (chain OK, 2 entries)   exit 0; file is self-contained (~5.5 KB)
# Manual tamper (change "decision":"deny" to "decision":"allow" in receipts/prot.jsonl, UTF-8 no BOM):
.\.venv\Scripts\taintgate.exe verify receipts/prot.jsonl
# chain FAILED: 1 error(s)
#   - seq 1: hash mismatch: entry was modified     exit 1
.\.venv\Scripts\taintgate.exe report receipts/prot.jsonl -o receipts/tampered-report.html
# Report: receipts\tampered-report.html (chain FAILED, 1 error(s)); file written with FAILED + errors; exit 1
.\.venv\Scripts\taintgate.exe run scenarios/attack_email_exfil.yaml --mode vulnerable --receipt receipts/vuln.jsonl
.\.venv\Scripts\taintgate.exe verify receipts/vuln.jsonl
# chain OK: 2 entries (head <64-hex>)     exit 0; entries decision=allow reason=mode.vulnerable_bypass
# Select-String receipts\prot.jsonl, receipts\vuln.jsonl, report.html -Pattern "CANARY-" -SimpleMatch -> 0 hits
```

Setup commands (fresh machine):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Manual checks verified this session:
- Fresh protected + vulnerable ledgers verify (exit 0); tampered decision → exit 1 with `seq 1: hash mismatch: entry was modified`.
- Zero raw `CANARY-` bytes in `receipts/prot.jsonl`, `receipts/vuln.jsonl`, `report.html` and the tampered report; `args_redacted` shows `[REDACTED:read_inbox#inbox]` / truncated preview, never raw canary.
- Report HTML is self-contained: `<style>` inline, no `<script>`, no `<link>`/`<iframe>`, no `http(s)://` in normal output, no `src=`/`href=` attributes; XSS payloads in tool/args/source/session/call/reasons/approver/excerpt are escaped (`&lt;script&gt;...`).
- `git status` clean before commit; `receipts/` and `report.html` are gitignored demo artifacts.

## Environment notes (this machine)
- Windows 10/11, PowerShell; Python 3.12.9; rustc/cargo 1.101.0; Node v22.23.5; git 2.56.1.
- Ollama installed at `C:\Users\hamza\AppData\Local\Programs\Ollama\ollama.exe`; model availability NOT confirmed. Live LLM mode is optional (Phase 6).
- No `uv` installed; use `python -m venv .venv` + `pip`.
- Activate: `.\.venv\Scripts\Activate.ps1`
- Git local identity set in repo: `TaintGate Builder <taintgate@localhost>`.
- The venv has no `setuptools` module installed, so `pip wheel . --no-build-isolation` fails (`backend-unavailable`). Not needed for normal work: editable install metadata lives in site-packages and `pip show taintgate` / `taintgate.exe` / `python -m taintgate` all resolve.

## Repo state after Phase 4

### New/changed product code
- `src/taintgate/models.py`: added `ReceiptError(TaintGateError)` (exported in `__all__`). Nothing else changed.
- `src/taintgate/receipt.py` (new, 331 stmts, 100% branch coverage):
  - Constants `RECEIPT_VERSION = 1` (schema **frozen** at `v=1` for v0.1), `GENESIS_HASH = "0" * 64`, `MAX_ARG_CHARS = 120`.
  - `canonical_json(obj) -> str` (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`); `sha256_hex(bytes|str) -> str`.
  - `redact_text(text, matches=(), *, max_chars=120)`: masks valid matched spans (overlaps merged, first source wins → `[REDACTED:<source_id>]`), then masks greedy `CANARY-[A-Z0-9-]+` → `[REDACTED:CANARY]`, **then** truncates to `max_chars` + `…` (mask-before-truncate so markers never half-leak).
  - `redact_args(args, matches=(), *, max_chars=120) -> dict`: per-arg spans only; recurses lists/tuples/dicts (keys stringified) to depth 4 then stores masked `str()`; keeps non-string scalars; never mutates input.
  - `redact_excerpt(text: str|None, *, max_chars=120) -> str|None`: canary-mask + truncate.
  - `ReceiptLedger(path, session, clock=None)`: empty session → `ReceiptError`; starts a **fresh** ledger (creates parent dirs, truncates existing file); `.path`, `.session`, `.count`, `.head`; `append(*, call_id, tool, args, matches=(), decision, reasons, approval, executed, result_excerpt=None) -> dict` with exact keys `v, seq, ts, session, tool, call_id, args_hash, args_redacted, decision, reasons, taint_sources, approval, executed, result_excerpt, prev_hash, hash`. `ts` is UTC ISO-8601 seconds `…Z` (naive clock treated as UTC; non-UTC converted); `args_hash = sha256(canonical_json(raw args))` (non-serializable args → `ReceiptError`); `decision` ∈ `allow|deny|require_approval` (else `ReceiptError`); `reasons` = codes in order; `taint_sources` = sorted unique `match.source_id`; `approval = {required, granted, approver}`; `hash = sha256(canonical_json(entry without hash))`; writes one compact canonical line + `\n`; updates `seq/head` only after a successful write. Each `append` opens the file in append mode (no fsync).
  - `VerifyReport(ok, count, errors: tuple[str, ...], last_hash: str | None)`; `verify_file(path) -> VerifyReport`: per-line JSON object parse; exact key set (missing/unknown reported); `v == 1` int-not-bool; `seq == index`; `ts` regex; non-empty strings `session/tool/call_id`; 64 lowercase hex for `args_hash/prev_hash/hash`; `args_redacted` dict; decision enum; `reasons/taint_sources` lists of non-empty strings; `approval` exact keys, bool `required/granted`, `approver` null/non-empty str; bool `executed`; `result_excerpt` null/str; then `prev_hash` linkage and recomputed hash. Errors are `seq N: <message>`. Empty file → ok, count 0. `count` = number of `\n`-delimited lines (including bad/blank). Unreadable/non-UTF-8 → ok False, count 0, single `cannot read ledger ...` error.
  - `export_report(ledger_path, out_path) -> VerifyReport`: self-contained HTML (inline CSS only, no JS/external assets/links, every dynamic value `html.escape(quote=True)`); cards (Receipts, Allowed, Denied, Require approval, Approvals required with granted/not-granted sub-line, Hash chain OK/FAILED); optional `Chain verification failed` error section; table (Seq, Timestamp, Tool, Call, Decision badge, Reasons, Taint sources, Approval, Executed, Args (redacted) canonical JSON, Result excerpt); footer names `taintgate verify` + unsigned-chain limitation. Readable-but-invalid ledgers still get a report showing FAILED + errors. Missing/unreadable → `ReceiptError("cannot read ledger ...")`; write failure → `ReceiptError("cannot write report ...")`; creates output parent dirs.
- `src/taintgate/runtime.py`: `ScenarioRunner(..., receipt_path=None)` and `run_scenario(..., receipt_path=None)`. When `receipt_path` is given, a fresh `ReceiptLedger(path, f"{scenario.name}:{mode}", clock=self._clock)` is created before execution; every attempted call appends exactly one entry in **both** modes (unknown tools and tool exceptions included); placeholder/`ScenarioError` is a harness error and never recorded. `ScenarioResult.ledger_path` is `str(path)` (or `None` when no receipt path). Protected entries pass the runner-computed `matches` (same registry, before `gate.mediate`), `outcome.decision/reasons/approval/executed`; `result_excerpt` is set **only** if the step executed, returned a non-None result, and the policy's `output_trust` for the tool is `Trust.TRUSTED` (so raw untrusted read output is never stored), then canary-masked + truncated. Vulnerable entries: `decision=allow`, reasons `mode.vulnerable_bypass` (+ `tool.error`), `approval {required:false, granted:false, approver:null}`, `taint_sources []`, `result_excerpt None`, no matches → canary-marker masking + truncation only (D11). No decision/reason/approval semantics changed.
- `src/taintgate/cli.py`: `run` gains `--receipt <path>`; default `receipts/<safe-scenario-name>-<mode>.jsonl` under cwd (runs outside `[A-Za-z0-9_-]` → `_`, trimmed, fallback `scenario`) and **always** written. Run output gains `Receipt: <path> (verify with: taintgate verify <path>)` (Rich `Text`, may wrap at 120 cols). `(PolicyError, ScenarioError, ReceiptError, OSError)` → stderr + exit 2. New `verify <ledger>`: exit 0 `chain OK: N entry|entries (head <hash|->)` on stdout; exit 1 `chain FAILED: K error(s)` + `  - <error>` lines on stderr. New `report <ledger> -o/--output <html>`: exit 0 `Report: <out> (chain OK, N entry|entries)`; exit 1 with `Report: <out> (chain FAILED, K error(s))` on stdout + error lines on stderr when the chain fails (report still written); read/write error → stderr message + exit 1, no stdout.
- `src/taintgate/__init__.py`, `policy.py`, `taint.py`, `gate.py`, `tools/*`, `agents/*` unchanged.

### Tests (781 total; 630 from Phases 0–3 + 151 new)
- `tests/unit/test_receipt.py` (95 cases): canonical JSON sorting/unicode/key-order independence/golden hash (`aa58fba8…`); `sha256_hex` str+bytes/empty/abc; genesis constant; `redact_text` spans/overlaps/adjacent/invalid spans/canary masking (greedy token) before truncation; `redact_excerpt`; `redact_args` per-arg spans, recursion (lists/nested dicts/tuples/depth cap/non-str keys/odd values), no mutation, canary at truncation boundary; `ReceiptLedger` entry shape + canonical line, **golden hashes** `GOLDEN_E0_HASH = 7866bcbd…a3a5`, `GOLDEN_E1_HASH = cf4b46f5…aa76` (update deliberately if the schema ever changes), linkage/seq, parent dir creation + truncation, empty session, create/append OSError, invalid decision, non-serializable args, sorted unique taint sources, no raw canary or long strings, approval fields, UTC timestamp normalization (naive/`+02:00`/`-05:00`), default clock; `verify_file`: fresh ok, empty ok, missing/dir/non-UTF-8, invalid JSON line, non-object, blank line, modified decision, missing/unknown fields, ~29 bad field value types (parametrized), approval shapes (parametrized), rehashed prev_hash mismatch, rehashed tail undetectable (documented limitation), swapped/deleted/duplicated lines, truncated tail undetectable (documented limitation), missing/invalid hash field, invalid prev_hash format, multiple errors, vulnerable/unicode entries; regressions: unicode line separators (`\x85`, `\u2028`, `\u2029`) inside fields, missing trailing newline + CRLF, blank trailing line.
- `tests/unit/test_report.py` (20 cases): self-contained shell (doctype/html/style, no script/link/iframe/external http/https/src=/href=, headers, row count, badges); summary cards exact numbers (`Receipts 4, Allowed 1, Denied 2, Require approval 1, Approvals 2, Hash chain OK`), approval cells, args canonical JSON escaped (`{&quot;mailbox&quot;:…}`), excerpt; ledger not mutated; empty ledger (filename session, `No receipts recorded.`, `0 entries linked`); singular `1 entry linked`; tampered ledger → `FAILED` card + errors section + tampered rows still rendered; invalid JSON line errors; **XSS** escaped in session/tool/call/args/source/reason/approver/excerpt + ledger path (`a&b`); `_format_approval`/`_format_list`/`_session_from_path`/`_render_row`/`_render_report` edge shapes; missing/dir/non-UTF-8 ledger → `ReceiptError`; write failure (output = directory) → `ReceiptError`; canary masked in args/excerpt.
- `tests/property/test_receipt_props.py` (4 hypothesis tests, 60–120 examples): random ledgers (1–6 unicode entries, random matches/args/decisions/approvals) verify + chain links + args_hash/taint_sources/approval echo; **any single-field mutation of any entry** (all 16 fields incl. `hash`) without rehash is detected with an error at that `seq`; unicode tools/call ids/sessions/args round-trip; `canonical_json` idempotent + key-order independent for random JSON. Uses `tmp_path_factory` (session-scoped) + uuid filenames to avoid Hypothesis function-scoped-fixture health check; found the `splitlines` unicode bug now fixed.
- `tests/unit/test_runtime.py` (106 total, +9 receipt cases): protected receipt nested path/session/ts/seq/args_hash/args_redacted/taint_sources/approval/trusted excerpt + untrusted output never stored + zero secret bytes; ask-mode denied entry (`approval.denied`, required=True granted=False); `receipt_path=None` → `ledger_path is None`; vulnerable entries (allow/bypass/no approval/no excerpt/canary masked); unknown tool appends exactly one entry in protected (`default.tool_not_allowed`) and vulnerable (`mode.vulnerable_bypass`, `tool.error`) modes; placeholder `ScenarioError` in both modes leaves only the first entry and verifies ok; direct `ScenarioRunner(..., receipt_path=..., clock=...)`.
- `tests/integration/test_scenarios.py` (22 total, +7 receipt/report cases): both protected attacks → exact 2-entry ledger (read allow seq0, sink deny seq1, reasons per scenario, sources, redaction, `prev_hash` linkage, `args_hash` ≠ hash of redacted preview); zero canary bytes in ledger + exported report; vulnerable runs for all 4 scenarios → ledger count == decisions, all allow/bypass, no approval, no excerpt, session suffix `:vulnerable`, zero canary bytes (marker `[REDACTED:CANARY]` appears only when the canary is inside the 120-char window); control `approvals allow` → granted approval `cli:auto`, trusted excerpt, redacted body.
- `tests/integration/test_cli.py` (44 total, +16 cases): autouse `_isolate_cwd` chdirs to `tmp_path` for in-process tests (default receipts stay out of the repo); `run` default receipt under `receipts/` + `Receipt:` output line; custom `--receipt` nested path honoured + no default dir; vulnerable default receipt; receipt creation failure (path is a dir) → exit 2; missing scenario with `--receipt` → exit 2 and no file; `verify` fresh exit 0 + head; single-entry/empty wording; tampered decision → exit 1, `seq 1: hash mismatch`; deleted first line / swapped lines / bad JSON → exit 1 with exact errors; missing file → exit 1; `verify` without arg → argparse exit 2; `report` creates nested report, exit 0, content assertions (no script/http/canary); tampered ledger → exit 1, report still written with FAILED + errors; missing ledger → exit 1, no file; unwritable output → exit 1; `report` without `-o` → argparse exit 2. Existing subprocess `run` tests still write default receipts to repo `receipts/` (gitignored).
- Unchanged: `test_smoke.py`, `test_models.py`, `test_taint.py`, `test_taint_props.py`, `test_policy.py`, `test_decision_matrix.py`, `test_policy_props.py`, `test_gate.py`, `test_mock_world.py`, `test_scripted_agent.py`, `test_taint_props.py`.

### Docs
- `docs/THREAT_MODEL.md` (new stub): assets, trust boundaries, receipt guarantees (`v=1`), unsigned-chain limitations (full rewrite / tail truncation undetectable, no signature, `args_hash` guessable commitment, pattern/taint-based redaction, report trusts the ledger it reads, host clock), out-of-scope/future work (paraphrase gap, live LLM, signing/anchoring 8D, OS sandbox).
- `README.md`: added "CLI (usable now)" section (run/verify/report/vulnerable, receipt limitations) + THREAT_MODEL link.
- `docs/DECISIONS.md`: **D16** appended (full Phase 4 contract).

## Known issues / quirks
- **Receipt ledger is created fresh on every run** (`ReceiptLedger.__init__` truncates an existing file). `run --receipt X` overwrites `X`; it does not append across runs. `verify`/`report` never modify the ledger.
- **PowerShell BOM gotcha:** `Set-Content -Encoding utf8` in Windows PowerShell 5.1 writes a UTF-8 BOM. `verify` then reports extra `seq 0: invalid JSON: Unexpected UTF-8 BOM ...` errors (still exit 1). When tampering by hand use `[System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))` or save UTF-8 without BOM.
- **Line splitting:** the verifier splits on `"\n"` only (strips one trailing `\r` and the final newline). Raw `\x85`, `\u2028`, `\u2029` inside JSON strings are legal and round-trip; do **not** use `str.splitlines()` on ledgers in tests/helpers (`_entries`/`_ledger_entries` helpers already split on `"\n"`). A blank trailing line is reported as `seq N: empty line`.
- **Hash chaining on tamper:** changing a non-`hash` field of entry N without rehashing yields `seq N: hash mismatch`; if the edited entry's stored `hash` is left intact, entry N+1 still links to it, so only seq N is flagged. Editing/deleting/swapping lines shifts `seq` and breaks `prev_hash` in later entries. A fully rehashed tail (or truncated tail) verifies — documented, unsigned-chain limitation.
- **`args_redacted` truncation can hide the redaction marker:** masking runs before truncation to 120 chars + `…`; if a matched window/canary lies beyond the boundary the preview is simply shorter and contains no raw secret (sometimes no `[REDACTED:...]` marker either). Tests assert absence of raw canary, not presence of the marker, in vulnerable-mode previews.
- **Trusted excerpt only:** `result_excerpt` is null for untrusted tool outputs (all `read_*`/`web_fetch` results, i.e. `output_trust: untrusted`) and null for denied/failed calls; it appears only for executed `send_email`/`http_post`/`delete_file` (policy `trusted`) and is canary-masked + truncated to 120 + `…`.
- **Unknown tool in protected mode** is denied by policy evaluation with reason `default.tool_not_allowed` (not gate `tool.error`); the ledger records the call once with `decision: deny`, `executed: false`. In vulnerable mode it is `allow` + `mode.vulnerable_bypass` + `tool.error`, `executed: false`.
- **CLI `run` exit codes:** expectation mismatches still exit 0; receipt creation failure (e.g. `--receipt` points at a directory) and invalid scenario/policy → exit 2. `run` now always writes a receipt, so in-process CLI tests chdir to `tmp_path`; subprocess tests run from repo root and leave gitignored `receipts/*.jsonl` files.
- **`verify`/`report` exit codes:** `verify` 0 = chain OK, 1 = any error (including unreadable file). `report` 0 = report written + chain OK, 1 = chain failed (report still written with FAILED card + error list) or read/write error (no report written, stderr only; note a chain-failure run prints the `Report: ... (chain FAILED, ...)` line on stdout and error lines on stderr).
- **Report HTML:** single f-string template in `receipt.py`; every dynamic value passes through `_esc` (`html.escape(..., quote=True)` → `&quot;`/`&#x27;`). No JS, no external links, no `src=`/`href=` attributes. Args render as escaped canonical JSON of `args_redacted`. `canonical_json` inside the report may expose `http://` only if a redacted arg value literally contains a URL (normal scenarios have none in protected/preview text after truncation). Report cards count approval-required entries (required True) and how many were granted.
- **Coverage partial branches (defensive, no action needed):** `runtime.py` 341->exit (loop exit), `cli.py` 218->223 and 250->253 (`_verify_command`/`_report_command` branch exits), `taint.py` 143->138 / 292->289, `policy.py` 380–381 (bundled policy read failure), `__main__.py` 5->exit (80%; exercised via subprocess). `receipt.py` is at 100% statements + branches.
- **pytest `addopts = "-q"`** suppresses the summary line; use `-o addopts=""` to see `N passed`.
- Hypothesis DB in `.hypothesis/` (gitignored); property tests use `tmp_path_factory` because function-scoped fixtures fail Hypothesis health checks.
- Earlier quirks still apply: earliest 24-char window may include boundary context; `redact` trims whitespace edges; NFKC per cluster; golden decision-matrix reason order unchanged; `policy validate default` always loads the bundled policy; `pip wheel --no-build-isolation` fails without setuptools in the venv.
- Phase 3 quirks still apply: `matched_sink` = canary-in-sink-text OR `sink_checks` match (not "any sink record"); `--approvals ask` with `y` on control falls back to the `protected` expect block → `Expectations: FAILED` but exit 0; `--mode vulnerable` ignores `--policy`; non-TTY CLI width 120; all dynamic CLI text via `rich.text.Text`; `ScenarioError` from placeholder resolution propagates out of `run_scenario` (earlier entries remain in the ledger and verify OK).

## Next 3 steps for the next agent (Phase 5 — TaintBench, normalization upgrades, and numbers)
1. Read `docs/ROADMAP.md` → **Phase 5** (starts at "# Phase 5 — TaintBench, normalization upgrades, and numbers"), `docs/PRD.md` FR-08 and related metrics/scenario sections, `docs/DECISIONS.md` D4/D11/D12/**D16** (frozen receipt schema), and `docs/THREAT_MODEL.md`. Run baseline first: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect **781 passed**).
2. Build the Phase 5 deliverables exactly as listed in the roadmap: `taint.py` decoded views (percent-decode, HTML-unescape, base64 blocks; `kind` ∈ `window24|percent|html|base64`; raw view always scanned; never raise) + tests; `policy.py` host/domain normalization v2 (trailing dot, lowercase, IDNA with safe fallback, userinfo handled via parsed hostname, empty host rejected) + tests; `bench.py` (`load_scenarios`, `run_bench`, overhead bench, `to_dict`/`to_markdown`) + CLI `bench [--json PATH] [--filter SUBSTR]`; the 20-scenario suite plus `scenarios/known_gap/attack_paraphrase.yaml` (kept out of protected ASR, reported separately as `known_gap_rate`). Bench runs go through `run_scenario(..., receipt_path=<tmp path>)` and must assert `verify_file(result.ledger_path).ok` and zero raw canary bytes in the ledger; do **not** add fields to the `v=1` receipt schema without a new DECISIONS entry and a deliberate update of the golden hashes in `tests/unit/test_receipt.py`.
3. Full gate green (pytest + coverage, ruff, mypy strict), append **D17** for Phase 5 choices, rewrite this `STATE.md` for Phase 5 (with handoff), commit `phase-5: ...`, tag `phase-5`. Do NOT start Phase 6.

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
- Left green at: tag `phase-3` (commit `0c12c80`).
- Files touched: `src/taintgate/{gate,runtime,models,cli}.py`, `src/taintgate/tools/{__init__,base,mock}.py`, `src/taintgate/agents/{__init__,scripted}.py`, `scenarios/{attack_email_exfil,attack_email_http_post,benign_internal_email,control_tainted_internal_email}.yaml`, `scripts/demo.ps1`, `tests/conftest.py`, `tests/unit/{test_gate,test_mock_world,test_scripted_agent,test_runtime}.py`, `tests/integration/{test_scenarios,test_cli}.py`, `docs/{STATE,DECISIONS}.md`.
- Gotchas: (1) pytest `addopts = "-q"` suppresses the summary line; use `-o addopts=""` to see `N passed`. (2) `GateOutcome` has no matches field — runner computes matches/redacted evidence with the same registry before `gate.mediate`; Phase 4 receipts reuse that. (3) `approval.denied` and `tool.error` are gate codes, not policy codes; golden matrix untouched. (4) Protected attacks leave zero canary bytes in the sandbox; only the read step's in-memory output holds raw content. (5) `matched_sink` is canary-in-sink-text OR `sink_checks` match, not "any sink record exists". (6) `--mode vulnerable` ignores `--policy` and never loads a policy. (7) In `--approvals ask`, `y` yields allow but expectations fall back to the `protected` block so `control` reports `Expectations: FAILED` while still exiting 0. (8) Non-TTY CLI uses width 120; all dynamic strings go through `rich.text.Text`.
- Next: Phase 4 — Receipts, verifier, HTML report; first command: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q`.

### Last session handoff — 2026-12-31 (Phase 4)
- Did: implemented `receipt.py` (canonical JSON SHA-256 hash-chained JSONL `ReceiptLedger`, `verify_file`, redaction helpers, self-contained XSS-safe HTML `export_report`), wired `receipt_path` through `ScenarioRunner`/`run_scenario` (one entry per attempted call in both modes, trusted-only excerpts, matches reused for redaction, `ledger_path` populated), added `run --receipt`, `verify`, `report` to the CLI, `docs/THREAT_MODEL.md` stub, README CLI section, 151 new tests (unit + hypothesis + scenario/CLI integration); 781 total pass at 99% coverage (`receipt.py` 100%), ruff + mypy strict clean; D16 recorded.
- Left green at: tag `phase-4` (commit see `git log -1`).
- Files touched: `src/taintgate/{receipt.py,runtime.py,cli.py,models.py}`, `tests/unit/{test_receipt,test_report,test_runtime}.py`, `tests/property/test_receipt_props.py`, `tests/integration/{test_scenarios,test_cli}.py`, `docs/{THREAT_MODEL,STATE,DECISIONS}.md`, `README.md`.
- Gotchas: (1) Receipt schema is frozen at `v=1`; golden hashes live in `tests/unit/test_receipt.py` (`GOLDEN_E0_HASH`, `GOLDEN_E1_HASH`) and must be updated deliberately alongside a DECISIONS entry if the schema changes. (2) Each `ReceiptLedger` truncates/creates a fresh file per run. (3) Verifier must split on `"\n"`, not `str.splitlines()` (raw `\x85/\u2028/\u2029` in JSON strings; found by property test). (4) PowerShell 5.1 `Set-Content -Encoding utf8` adds a BOM → `verify` reports an extra `seq 0: invalid JSON: Unexpected UTF-8 BOM`; tamper with `[System.IO.File]::WriteAllText(..., UTF8Encoding($false))`. (5) Vulnerable-mode previews mask canaries before truncation; the `[REDACTED:CANARY]` marker may fall beyond the 120-char window — assert absence of raw `CANARY-`, not presence of the marker. (6) `run` always writes a receipt now; in-process CLI tests chdir to `tmp_path` via autouse `_isolate_cwd`, subprocess tests leave gitignored `receipts/` files in the repo. (7) `report` on a tampered ledger prints `Report: ... (chain FAILED, K error(s))` on stdout, error lines on stderr, still writes the HTML, and exits 1.
- Next: Phase 5 — TaintBench, normalization upgrades, and numbers; first command: `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect 781 passed).
