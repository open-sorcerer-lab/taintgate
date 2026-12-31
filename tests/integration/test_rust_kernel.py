"""Optional parity test against the compiled Rust fast kernel (Phase 8A).

Skipped unless ``TAINTGATE_RUST_KERNEL`` points to an existing built binary.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = REPO_ROOT / "tests" / "vectors"


def _kernel_binary() -> Path | None:
    raw = os.environ.get("TAINTGATE_RUST_KERNEL", "").strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_file() else None


def _run_batch(binary: Path, vectors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    payload = "\n".join(json.dumps(v["request"], ensure_ascii=False) for v in vectors) + "\n"
    proc = subprocess.run(
        [str(binary)],
        input=payload.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    lines = [line for line in proc.stdout.decode("utf-8").split("\n") if line.strip()]
    assert len(lines) == len(vectors)
    return [json.loads(line) for line in lines]


@pytest.mark.parametrize("filename", ["match_vectors.json", "evaluate_vectors.json"])
def test_rust_kernel_parity(filename: str) -> None:
    binary = _kernel_binary()
    if binary is None:
        pytest.skip("set TAINTGATE_RUST_KERNEL to the built Rust binary to run parity tests")
    vectors = json.loads((VECTORS_DIR / filename).read_text(encoding="utf-8"))
    actuals = _run_batch(binary, vectors)
    mismatches = [
        f"{vec['name']}: expected {vec['expected']!r}, got {actual!r}"
        for vec, actual in zip(vectors, actuals, strict=True)
        if actual != vec["expected"]
    ]
    assert not mismatches, "\n".join(mismatches)
