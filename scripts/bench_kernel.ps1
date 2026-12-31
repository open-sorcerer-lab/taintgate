#requires -Version 5.1
<#
.SYNOPSIS
    Build the experimental Rust kernel, verify 100% vector parity, and benchmark vs Python.
#>
param(
    [string]$Toolchain = ""
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
$manifest = Join-Path $repoRoot "kernels\rust\Cargo.toml"
$exe = Join-Path $repoRoot "kernels\rust\target\release\taintgate-kernel.exe"

Write-Host "=== 1. Export parity vectors from Python ===" -ForegroundColor Cyan
& $python scripts/export_vectors.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 2. Build Rust kernel (release, zero dependencies) ===" -ForegroundColor Cyan
if ($Toolchain) {
    cargo "+$Toolchain" build --release --manifest-path $manifest
} else {
    cargo build --release --manifest-path $manifest
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Default cargo build failed; retrying with +stable-x86_64-pc-windows-gnu..." -ForegroundColor Yellow
        cargo "+stable-x86_64-pc-windows-gnu" build --release --manifest-path $manifest
    }
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 3. Verify 100% vector parity (Rust vs Python) ===" -ForegroundColor Green
& $python scripts/parity.py --kernel $exe
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 4. In-process throughput benchmark (100,000 iterations each) ===" -ForegroundColor Cyan
$pyResult = & $python -c "import json; from taintgate.bench import measure_overhead; from taintgate.policy import load_bundled_policy; p50, p95, pps = measure_overhead(load_bundled_policy(), 100000); print(json.dumps({'p50_us': round(p50, 2), 'p95_us': round(p95, 2), 'decisions_per_sec': round(pps)}))"
$rsResult = & $exe --bench 100000
Write-Host "Python: $pyResult"
Write-Host "Rust:   $rsResult"
