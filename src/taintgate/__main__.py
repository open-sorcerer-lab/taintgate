"""Allow running the CLI with ``python -m taintgate``."""

from taintgate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
