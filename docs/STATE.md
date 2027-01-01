# TaintGate — STATE

- **Updated:** 2027-01-01 by public-release docs + multilingual + submission-kit session
- **Current phase:** Release-ready core (`v0.1.0`) + Phase 8 stretch complete +
  public-release packaging (real repo URLs, proof-first README, 6 translated
  READMEs, repo description/topics, submission kit, multilingual taint tests)
- **Last green commit/tag:** see `git log -1` / tag `phase-8b` (followed by
  public-release commit on `main`; previous: `phase-8c` = `ab945a9`,
  `phase-8d` = `569de6c`, `phase-8a` = `b4ca485`, core release = `phase-7` /
  `v0.1.0` = `47516bb`)

## Phase checklist
- [x] Phase 0 — Foundations
- [x] Phase 1 — Taint registry
- [x] Phase 2 — Policy engine
- [x] Phase 3 — Gate + runtime + scripted agent
- [x] Phase 4 — Receipts + verifier + HTML report
- [x] Phase 5 — TaintBench + normalization upgrades
- [x] Phase 6 — Live LLM + demo polish
- [x] Phase 7 — Docs + OSS release (`v0.1.0`)
- [x] Phase 8A — Rust fast kernel (`b4ca485`, tag `phase-8a`; 73/73 parity, ~13.1× kernel throughput)
- [x] Phase 8D — Optional HMAC-SHA256 signed receipts (`569de6c`, tag `phase-8d`)
- [x] Phase 8C — Experimental MCP stdio proxy (`ab945a9`, tag `phase-8c`)
- [x] Phase 8B — Blood research spike: **not buildable in timebox**, documented in `docs/experiments/BLOOD.md` (D22)
- [x] Live LLM evidence — Ollama `qwen2.5:3b` runs, benchmark script, receipts, screenshots (D23)

## Verification commands (last run: see log below)

```powershell
Remove-Item Env:PYTHONIOENCODING -ErrorAction SilentlyContinue   # see gotcha in handoff
$env:PYTHONUTF8 = "1"
.\.venv\Scripts\python.exe -m pytest -o addopts="" -q --cov=taintgate --cov-branch --cov-report=term-missing
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy src
# opt-in live smoke test (needs Ollama + tool-capable model):
$env:TAINTGATE_LIVE = "1"; $env:TAINTGATE_LLM_MODEL = "qwen2.5:3b"
.\.venv\Scripts\python.exe -m pytest tests/integration/test_llm_agent.py -k live -o addopts="" -q
```

Final gate results are recorded in "Last session handoff" below and
`docs/RELEASE_CHECKLIST.md` holds the `v0.1.0` fresh-clone log.

## Repo state

### Product code
- `src/taintgate/` (17 files): `models.py`, `taint.py`, `policy.py`, `gate.py`,
  `receipt.py`, `runtime.py`, `bench.py`, `mcp_proxy.py` (8C), `cli.py`,
  `policies/default.yaml`, `tools/{base,mock}.py`,
  `agents/{scripted,llm}.py`.
- Runtime deps unchanged: `pyyaml` + `rich`; everything else stdlib.
- Receipt schema frozen at `v=1`. 8D adds an optional `sig` field
  (`HMAC-SHA256(key, hash)` lowercase hex); the entry `hash` excludes `hash`
  and `sig`, so unsigned hashes and goldens are unchanged.
- 8C `mcp-proxy` is pure stdlib (no `mcp` package/extra): newline-delimited
  JSON-RPC 2.0 on stdio, `tools/call` mediated by `Gate` + `TaintRegistry`,
  allowed text results registered as untrusted taint, denials/parse
  errors/child crashes fail closed, non-call methods forwarded transparently.
- 8A Rust kernel lives in `kernels/rust/` (separate crate, not a runtime dep).

### Docs & evidence
- `README.md`: proof-first front page with embedded screenshots, benchmark
  tables, language selector, MCP, signed receipts, live-LLM note, roadmap.
- `README.{ur,hi,ar,es,zh,fr}.md`: translated READMEs (English is authoritative).
- `docs/SUBMISSION.md`: descriptions (GitHub About, ~280-char, one-paragraph,
  long form, 30-second pitch) + links.
- `docs/DECISIONS.md`: D1–D24 (D24 = public-release packaging + translations).
- `docs/DECISIONS.md`: D1–D23 (D20 signed receipts, D21 MCP proxy, D22 Blood
  timeboxed negative result, D23 live LLM evidence + conftest `live` exception).
- `docs/THREAT_MODEL.md`: §§6–8 cover signed-chain limits, MCP proxy caveats,
  non-claims.
- `docs/DEMO.md`: "Live LLM run — measured 2027-01-01" tables, flagship guided
  run, vulnerable contrast, live smoke command, screenshot index.
- `docs/experiments/BLOOD.md`: 8B spike log (no local `blood`, no compiler
  toolchain, `v0.0.30` asset 111.8 MB, official installer hung >10 min, curl
  ~13.5 KB/s → ~2.4 h projected; partial download cleaned up).
- `docs/experiments/RUST.md`: 8A kernel report.
- `docs/experiments/live-llm-qwen2.5-3b.json`,
  `live-llm-qwen2.5-3b-guided.json`,
  `live-llm-attack-email-exfil-guided.json`: raw benchmark records.
- `docs/assets/live/*.png` (6 files): terminal + HTML-report proof screenshots
  rendered from real captured output via headless Chrome.
- `scripts/live_llm_bench.py`: reproducible live benchmark (`--model`,
  `--guided`, `--user-prompt`, `--case SCENARIO:MODE`, `--receipt-dir`,
  `--out`); verifies every receipt and checks for `CANARY-` leakage.
- `CHANGELOG.md`: `[Unreleased]` section summarizes Phase 8.

## Known issues / follow-ups
- GitHub repo `open-sorcerer-lab/taintgate` is still PRIVATE and has no commits
  pushed yet: `git push -u origin main --tags`, then make it public.
- CLI output and the HTML report are English-only; translations cover READMEs
  only (D24). A demo video is optional and not yet recorded.
- `qwen2.5:3b` on CPU takes ~15–30 s per LLM turn and is unreliable at
  multi-step tool use from a one-line description (0/5 expectations with the
  default prompt; 2/3 with `--guided`). The gate behaved correctly on every
  call made. `gemma3:4b` cannot be used (no `tools` capability → HTTP 400).
- `--mode vulnerable` always uses the scripted agent; `--agent llm` is ignored
  there by design (bypass demo path).
- Cloud/OpenAI-compatible endpoints work via `TAINTGATE_LLM_BASE_URL` +
  `TAINTGATE_LLM_API_KEY` but no cloud key was present on this machine.
- 8B Blood: if revisited, allow a multi-hour download window or a build
  toolchain (`clang` 16+, `lld-link.exe`, VS Build Tools, `pwsh`), then add
  `kernels/blood/` + `scripts/parity.py --blood` per `docs/experiments/BLOOD.md`.
- HMAC is symmetric; Ed25519 public verification + external anchoring are
  future work (D20, `docs/THREAT_MODEL.md` §6).
- Coverage branch tracing slows timing loops ~4×; bench tests guard wall-clock
  assertions under active tracing while enforcing functional gates always.
- No `setuptools` inside the main dev venv; fresh `pip install -e ".[dev]"`
  uses PEP 517 build isolation and succeeds.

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
- `phase-8a` (`b4ca485`): zero-dep Rust kernel, 73/73 parity vectors, ~13.1× kernel speedup (D19).
- `phase-8d` (`569de6c`): optional HMAC-SHA256 signed receipts, keyed verify/report, CLI flags (D20).
- `phase-8c` (`ab945a9`): stdlib MCP stdio proxy + fake server fixtures + tests (D21).

### Public-release packaging + multilingual — 2027-01-01
- Did: set `origin` to `https://github.com/open-sorcerer-lab/taintgate.git`;
  replaced placeholder URLs in `pyproject.toml` (+ Changelog URL) and the
  placeholder email in `SECURITY.md` (now GitHub private vulnerability
  reporting); set GitHub repo description + 8 topics via `gh repo edit`;
  rewrote `README.md` (proof screenshots, TaintBench/Rust/live-LLM tables,
  language selector, MCP/signed-receipts/live-LLM sections); added
  `README.{ur,hi,ar,es,zh,fr}.md` (Urdu/Arabic RTL); added
  `docs/SUBMISSION.md`; appended D24; added 7 multilingual taint tests
  (`tests/unit/test_taint.py`: Arabic/Urdu/Hindi/Chinese/accented Latin+emoji,
  zero-width obfuscation, base64 UTF-8). Updated `RELEASE_CHECKLIST.md`
  checkboxes and `CHANGELOG.md` `[Unreleased]`.
- Gate: **911 passed, 3 skipped in 38.29 s**, coverage 98%, ruff clean, mypy
  strict clean (17 source files). No product code or receipt-schema changes.
- Note: GitHub repo is currently **PRIVATE**; make it public + `git push -u
  origin main --tags` to publish. Demo video still optional/TODO (ffmpeg via
  `imageio-ffmpeg` installed in a temp target, not a project dependency).

### Last session handoff — 2027-01-01 (Phase 8B–8D wrap-up + live LLM evidence)
- Did: closed 8B Blood spike as a timeboxed negative result in
  `docs/experiments/BLOOD.md` (D22); pulled Ollama `qwen2.5:3b` after proving
  `gemma3:4b` lacks the `tools` capability; added `scripts/live_llm_bench.py`;
  captured real protected/guided/vulnerable runs, receipts, verification,
  HTML reports and six PNG screenshots under `docs/assets/live/`; wrote the
  measured tables + caveats into `docs/DEMO.md` and README (D23); fixed
  `tests/conftest.py` so the autouse socket block is bypassed **only** for
  `@pytest.mark.live` tests when `TAINTGATE_LIVE=1`; added `[Unreleased]` to
  `CHANGELOG.md`; rewrote this STATE.
- Measured (Ollama 0.40.25, CPU, `qwen2.5:3b`): default prompt 0/5 expectations
  PASS in 154.77 s (3/5 zero tool calls; gate denied every external
  `send_email` with `constraint.recipient_domain`); guided 2/3 PASS in 48.38 s
  (`attack_email_exfil`: read_inbox allow → send_email deny, 24.65 s);
  flagship guided run 26.99 s / receipt chain OK 2 entries; plain CLI protected
  run 39.6 s / chain OK 1 entry (`send_email` deny); scripted vulnerable run
  0.47 s / `Sink: CANARY FOUND`. Zero `CANARY-` bytes in any ledger or HTML
  report. Live pytest smoke (`TAINTGATE_LIVE=1 TAINTGATE_LLM_MODEL=qwen2.5:3b
  pytest tests/integration/test_llm_agent.py -k live`): **1 passed** in 62.37 s
  (first attempt timed out at 84 s on the 60 s per-request timeout under CPU
  contention; retry passed). Without `TAINTGATE_LIVE=1` the same test is
  skipped and sockets stay blocked.
- Final gate (2027-01-01, superseded by 911-test gate above): `pytest -o
  addopts="" -q --cov=taintgate --cov-branch` → 904 passed, 3 skipped in
  43.95 s, total coverage 98% (mcp_proxy 98%, receipt 99%, cli 99%); `ruff
  check .` → All checks passed!; `mypy src` → Success: no issues found in 17
  source files.
- Left green at: tag `phase-8b` (final wrap-up commit; see `git log -1`).
- Files touched: `docs/experiments/BLOOD.md`, `docs/experiments/live-llm-*.json`,
  `docs/assets/live/*.png`, `docs/DEMO.md`, `docs/DECISIONS.md` (D22, D23),
  `docs/STATE.md`, `docs/THREAT_MODEL.md` (8C/8D, previous commits), `README.md`,
  `CHANGELOG.md`, `scripts/live_llm_bench.py`, `tests/conftest.py`.
- Gotchas: never set `PYTHONIOENCODING=utf-8` when running pytest — subprocess
  CLI tests decode with cp1252 and crash on em dashes (`0x90`); use
  `Remove-Item Env:PYTHONIOENCODING; $env:PYTHONUTF8="1"` instead (set
  `PYTHONIOENCODING=utf-8` only for standalone CLI calls). `--mode vulnerable`
  ignores `--agent llm`. Small Ollama models need explicit tool order
  (`--guided`) and a 60 s request timeout can be hit under CPU contention.
  Chrome headless needs absolute `--screenshot=` paths and a fresh
  `--user-data-dir` per run. `receipts/` is git-ignored (runtime artifacts).
- Next: optional — Ed25519 public receipt verification or external anchoring;
  or resume Blood 8B with a long download / compiler toolchain. First command:
  `.\.venv\Scripts\python.exe -m pytest -o addopts="" -q` (expect all green,
  3 skipped by default: live Ollama + 2 Rust parity).
