# Contributing to TaintGate

Thanks for helping improve TaintGate!

## Local setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Checks required before opening a PR

```powershell
python -m pytest -q
python -m pytest --cov=taintgate --cov-report=term-missing -q
python -m ruff check .
python -m mypy src
taintgate bench
```

## Ground rules

- Keep runtime dependencies minimal (`pyyaml` + `rich`; stdlib elsewhere). No ML
  frameworks or heavy validators in core.
- Never add real network, email, or destructive filesystem side effects to tests
  or demos (tests run under an autouse socket-blocking fixture).
- Never bypass the gate in product code (`--mode vulnerable` is demo-only).
- Never store raw tainted secrets in receipts or reports — only hashes and
  redacted previews.
- Add happy-path, error-path, and adversarial tests for behaviour changes.
- Keep `docs/POLICY_SPEC.md`, `docs/SCENARIO_FORMAT.md`, and `docs/DECISIONS.md`
  in sync when changing specs or schemas (the receipt schema is frozen at
  `v=1` for v0.1.x).

## License

By contributing, you agree that your contributions will be licensed under the
[Apache-2.0 License](LICENSE).
