# TaintGate — Release Checklist (`v0.1.0`)

## 1. Fresh-clone verification log (Windows, PowerShell 5.1)

Date: `2026-12-31` · Temp copy excluded `.venv`, caches, `receipts/`, `sandbox/`, `bench/`, `report.html`, `.coverage`.

1. **First run caught a bug:** inserting `[project.urls]` above `dependencies`
   in `pyproject.toml` caused TOML to nest `dependencies` under
   `[project.urls]`, failing `pip install -e ".[dev]"`. Fixed immediately by
   moving `[project.urls]` below `dependencies` and removing the redundant
   PEP 639 license classifier.
2. **Second clean run (`taintgate-fresh-941812f0`) — all green:**
   - `python -m venv .venv` + `pip install -e ".[dev]"` → `INSTALL_EXIT=0`
   - `pytest -o addopts="" -q` → `878 passed, 1 skipped in 26.03s` (`PYTEST_EXIT=0`)
   - `scripts\demo.ps1` → `DEMO_EXIT=0` (tampered copy `seq 1: hash mismatch`,
     TaintBench PASS: p95 41.10 µs, 27,444 decisions/sec)
   - `taintgate bench --overhead-n 10000` → `BENCH_EXIT=0` (p95 115.10 µs,
     12,055 decisions/sec)
   - `ruff check .` → `All checks passed!` (`RUFF_EXIT=0`)
   - `mypy src` → `Success: no issues found in 16 source files` (`MYPY_EXIT=0`)
   - Temp directory cleaned up (`CLEANUP_DONE`).

## 2. Hygiene checks

- [x] **License:** Apache-2.0 (`LICENSE` present, `pyproject.toml` `license = "Apache-2.0"`).
- [x] **Secret scan:** `git grep` for AWS/OpenAI/GitHub tokens and private keys returned **0 matches**.
- [x] **Tracked artifacts:** `receipts/`, `report.html`, `sandbox/`, and `bench/results/latest.json` are gitignored.
- [x] **Receipt schema:** frozen at `v=1` (golden hashes intact).
- [x] **CI workflow:** `.github/workflows/ci.yml` runs on `ubuntu-latest`, Python 3.12 (`pip install -e ".[dev]"`, `ruff`, `mypy`, `pytest --cov`).
- [x] **Docs cross-links:** checked all relative links across `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/*.md`.
- [x] **Version & tags:** `pyproject.toml` `version = "0.1.0"`; local tags `phase-7` and `v0.1.0`.

## 3. GitHub publishing checklist (manual when ready)

- [x] Replace placeholder URLs in `pyproject.toml` with the real repo URL (`https://github.com/open-sorcerer-lab/taintgate`) — D24.
- [x] Replace placeholder email in `SECURITY.md` with GitHub private vulnerability reporting — D24.
- [x] Proof screenshots captured from real runs (`docs/assets/live/*.png`) and embedded in `README.md` / `docs/DEMO.md` — D23/D24.
- [ ] Optional: record a demo video from `.\scripts\demo.ps1` and link it from `README.md` / `docs/DEMO.md`.
- [ ] Add GitHub remote (`git remote add origin <url>`), push `main` and tags (`git push -u origin main --tags`).
- [ ] Confirm GitHub Actions CI passes on `ubuntu-latest` for `main` and `v0.1.0`.
- [ ] Set repository description and topics: `ai-safety`, `agent-security`, `prompt-injection`, `policy-as-code`, `llm-security`.
- [ ] Create GitHub Release `v0.1.0` from [CHANGELOG.md](../CHANGELOG.md).
