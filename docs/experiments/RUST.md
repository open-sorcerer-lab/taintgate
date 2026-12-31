# Experiment 8A — Zero-Dependency Rust Fast Kernel

> Status: **experimental** (isolated under `kernels/rust/`, off the Python core
> path). Python remains the reference implementation.

## Goal

Prototype TaintGate's two pure hot-path functions (`match` and `evaluate`) in a
standalone zero-dependency Rust crate, verify **100% vector parity** against
Python, and measure real throughput vs Python on this machine.

## Crate layout

`kernels/rust/` (no external crates, compiles 100% offline in ~6s):
- `Cargo.toml` — standalone crate `taintgate-kernel` (Apache-2.0, zero deps)
- `src/json.rs` — minimal RFC 8259 JSON parser (with UTF-16 surrogate pairs) and compact serializer
- `src/taint.rs` — normalization (zero-width strip, lowercase, whitespace collapse), 24-char window matching, percent/HTML/base64 decoded views
- `src/policy.rs` — pure default-deny evaluator matching `src/taintgate/policy.py`
- `src/main.rs` — stdin/stdout JSONL protocol (`match` / `evaluate`) + `--bench <N>` mode

## Build, parity, and benchmark steps

```powershell
# All-in-one script:
.\scripts\bench_kernel.ps1

# Manual steps (note: this machine links with the GNU toolchain):
cargo +stable-x86_64-pc-windows-gnu build --release --manifest-path kernels\rust\Cargo.toml
.\.venv\Scripts\python.exe scripts/parity.py
$env:TAINTGATE_RUST_KERNEL = "$PWD\kernels\rust\target\release\taintgate-kernel.exe"
.\.venv\Scripts\python.exe -m pytest tests/integration/test_rust_kernel.py -o addopts="" -q
.\kernels\rust\target\release\taintgate-kernel.exe --bench 100000
```

## Measured results (2026-12-31, Windows, `rustc 1.101.0` GNU, Python 3.12.9)

- **Parity:** `73/73` vectors matched identically (`40` match vectors + `33` evaluate vectors, **0 mismatches**).
- **Pytest parity test:** `tests/integration/test_rust_kernel.py` — `2 passed in 0.07s`.
- **100,000-iteration in-process benchmark** (representative tainted `send_email` call):

| Implementation | p50 (µs) | p95 (µs) | Throughput (decisions/sec) |
|---|---|---|---|
| Python 3.12.9 (core) | 37.00 | 68.60 | 23,042 |
| Rust 1.101.0 (release, zero deps) | **2.90** | **5.00** | **301,140** |

That is **~13.1× higher throughput** and **~12.8× lower p50 latency** on the pure
hot path. In end-to-end agent runs, LLM latency dominates by orders of magnitude,
so Python stays the default runtime (D2).

## Scope & caveats

- **Zero dependencies = intentional Unicode/IDNA subset:** Full Unicode NFKC
  composition tables, full HTML5 entity tables (beyond common named + all
  decimal/hex numeric entities), and Punycode/IDNA encoding are omitted to keep
  the crate dependency-free and offline-buildable. Shared vectors restrict to
  the intersecting subset.
- **MSVC linker note:** The default `stable-x86_64-pc-windows-msvc` toolchain
  lacked `link.exe` on `PATH` in this environment; `stable-x86_64-pc-windows-gnu`
  linked cleanly with zero warnings.
- **Protocol:** stdin/stdout JSONL is meant for parity testing and optional
  external integration; `--bench <N>` measures pure in-process decisions/sec
  without subprocess pipe overhead.
