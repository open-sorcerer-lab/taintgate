# Experiment 8B - Blood research spike (timeboxed, not buildable in timebox)

> Status: **spike only - no `kernels/blood/` artifact was committed.**
> The 10-minute timebox was spent on installation; the compiler could not be
> installed or built on this Windows machine inside the box. Binary artifacts
> were removed. This document records the exact steps, outcome, and what a
> future session should do when Blood is installable.

## Goal

Follow `github.com/anomalyco/blood`'s Windows guide on this machine, install
or build `blood`, then prototype the same `match` subset as the Rust kernel
(`kernels/rust/`, Phase 8A) under `kernels/blood/`:

- Protocol: stdin/stdout JSONL `{"op":"match","arg":"body","text":"...","sources":[{"id","tool","text"}]}`
  -> `{"matches":[{"source_id","kind"}]}` (ASCII-only vectors from
  `tests/vectors/match_vectors.json`, 24-char normalized window).
- Fallback protocol if JSON ergonomics blocked progress: line protocol
  (`ARGS` + `SOURCE` lines -> `MATCH source_id` / `NO_MATCH`).
- Parity via `scripts/parity.py --blood <binary>` (the flag was **not** added;
  see "Next steps"), and a lines/sec benchmark vs Python.

## Spike log (2027-01-01, Windows 10/11 x86-64, PowerShell)

| Step | Command / probe | Outcome |
|---|---|---|
| 1. Check local tool | `Get-Command blood`, `Test-Path ~/.blood` | `blood` not on `PATH`; no `~/.blood`; nothing under `%LOCALAPPDATA%\Programs\Blood`. |
| 2. Read Windows guide | `raw.githubusercontent.com/anomalyco/blood/dev/docs/windows-bootstrap.md` | Windows x86-64 is **experimental** in 0.x. Either install a prebuilt `blood-<version>-windows-x86_64.zip` from the latest release, or build from source. Source build needs **Clang 16+** and **`lld-link.exe`** (no MinGW/POSIX layer). |
| 3. Check build prerequisites | `Get-Command clang`, `Get-Command lld-link`, `Get-Command pwsh`, `Test-Path 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'` | All absent: no `clang`, no `lld-link`, no `pwsh`, no VS 2022 BuildTools. Source build is **not possible without installing LLVM first** (and then bootstrapping a compiler, well beyond the timebox). |
| 4. Enumerate releases | `GET https://api.github.com/repos/anomalyco/blood/releases?per_page=5` | Latest `v0.0.30` (published `2027-01-01T02:42:17Z`) ships `blood-0.0.30-windows-x86_64.zip`, `SHA256SUMS.txt`, `UPGRADE.md`, Linux/macOS tarballs (no arm64 Windows zip). |
| 5. Official installer | Downloaded `tools/install/install.ps1` from `HEAD` (156,040 bytes); ran `powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1 -Version 0.0.30 -InstallRoot %TEMP%\opencode\blood-spike\blood -NoPathUpdate` | Installer verifies SHA-256 against `SHA256SUMS.txt` before extracting, then smoke-runs `blood.exe --version`. It sat with **no output for ~10+ minutes** and wrote nothing to the install root (the zip download dominated); the process was killed. |
| 6. Direct download probe | `curl.exe -sS -L --max-time 150 -o blood-0.0.30-windows-x86_64.zip https://github.com/anomalyco/blood/releases/download/v0.0.30/blood-0.0.30-windows-x86_64.zip` | Timed out at 150 s with **1,992,320 of 117,221,685 bytes** (~13.5 KB/s; projected ~2.4 hours for the 111.8 MB archive). Note: an Ollama model pull was using ~2.4 MB/s of the same link at the time, so the effective rate was likely bandwidth-starved - but it was still far outside the ~10-minute timebox. |
| 7. Cleanup | Removed partial zip and `%TEMP%\opencode\blood-spike` | No binaries or downloaded archives remain; nothing added to the repo except this document. |

## Outcome

- **Not buildable/installable on this machine within the ~10-minute timebox.**
  - Source build: blocked by missing LLVM (`clang`, `lld-link`) and Visual
    Studio BuildTools; installing LLVM plus a self-hosted compiler bootstrap
    is not a timebox-sized task.
  - Prebuilt archive: 111.8 MB from GitHub releases at ~13.5 KB/s on this
    connection; the official installer hung on the same download.
- Therefore **no `kernels/blood/` implementation, no `--blood` parity flag, and
  no benchmark** were produced. There is no measured speed comparison to
  report, and no "X× faster" claim is made.
- The Rust kernel (8A, `docs/experiments/RUST.md`) remains the only compiled
  fast-path prototype, with 73/73 vector parity and ~13× throughput vs Python.

## Friction notes

- The Windows installer is friendly on paper (per-user, zero-UAC, SHA-256
  verified, atomic staging, smoke-run) but has no visible progress during the
  archive download, so a slow link looks like a hang.
- GitHub release asset downloads were the bottleneck; the API and raw
  Markdown fetches were fast.
- Blood's own docs are honest that Windows is experimental and that the
  language is pre-alpha with no backward compatibility before 1.0.

## Next steps (when Blood is installable)

1. Get `blood.exe` onto `PATH` (rerun `tools/install/install.ps1 -Version <ver> -InstallRoot <dir> -NoPathUpdate`
   on a fast link, or install LLVM and build from source).
2. Add `kernels/blood/` implementing the `match` subset above (JSONL first;
   fall back to the line protocol if JSON ergonomics in Blood block progress).
   Keep it ASCII-vector-only to avoid Unicode/NFKC discrepancies (the same
   caveat as `docs/experiments/RUST.md`).
3. Extend `scripts/parity.py` with `--blood <binary>` and run it on
   `tests/vectors/match_vectors.json` (40 match vectors).
4. Benchmark lines/sec against Python on ASCII vectors and record real numbers
   here. If Blood turns out slower or rougher than expected, record that too.
5. Caveats to repeat in any write-up: pre-alpha language, Windows support
   experimental, no cryptography used, not on the critical path.

## References

- Windows guide: <https://github.com/anomalyco/blood/blob/dev/docs/windows-bootstrap.md>
- Releases: <https://github.com/anomalyco/blood/releases>
- Language README: <https://github.com/anomalyco/blood>
- Sibling experiment: [`RUST.md`](RUST.md)
