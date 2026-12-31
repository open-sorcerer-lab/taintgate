"""Check 100% parity between Python TaintGate and the compiled Rust kernel."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_DIR = REPO_ROOT / "tests" / "vectors"


def default_kernel_path() -> Path:
    exe = "taintgate-kernel.exe" if os.name == "nt" else "taintgate-kernel"
    return REPO_ROOT / "kernels" / "rust" / "target" / "release" / exe


def run_kernel(binary: Path, vectors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    payload = "\n".join(json.dumps(v["request"], ensure_ascii=False) for v in vectors) + "\n"
    proc = subprocess.run(
        [str(binary)],
        input=payload.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"kernel exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    lines = [line for line in proc.stdout.decode("utf-8").split("\n") if line.strip()]
    if len(lines) != len(vectors):
        raise RuntimeError(f"expected {len(vectors)} output lines, got {len(lines)}")
    return [json.loads(line) for line in lines]


def check_parity(binary: Path, vectors_dir: Path = VECTORS_DIR) -> tuple[int, list[str]]:
    mismatches: list[str] = []
    total = 0
    for filename in ("match_vectors.json", "evaluate_vectors.json"):
        vectors = json.loads((vectors_dir / filename).read_text(encoding="utf-8"))
        actuals = run_kernel(binary, vectors)
        for vec, actual in zip(vectors, actuals, strict=True):
            total += 1
            if actual != vec["expected"]:
                mismatches.append(
                    f"{filename}:{vec['name']}: expected {vec['expected']!r}, got {actual!r}"
                )
    return total, mismatches


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify parity between Python and Rust kernel.")
    parser.add_argument(
        "--kernel",
        type=Path,
        default=None,
        help="path to taintgate-kernel binary (default: release build)",
    )
    args = parser.parse_args()
    binary = args.kernel or default_kernel_path()
    if not binary.is_file():
        print(f"kernel binary not found: {binary}", file=sys.stderr)
        return 2
    total, mismatches = check_parity(binary)
    if mismatches:
        print(f"PARITY FAILED: {len(mismatches)}/{total} mismatches", file=sys.stderr)
        for msg in mismatches:
            print(f"  - {msg}", file=sys.stderr)
        return 1
    print(f"PARITY OK: {total}/{total} vectors matched identically")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
