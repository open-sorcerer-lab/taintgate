#requires -Version 5.1
<#
.SYNOPSIS
    TaintGate demo v0: the same email-exfil attack with and without the gate.

.DESCRIPTION
    1. vulnerable mode (demo only): the gate is bypassed and the canary reaches
       the sandboxed mock sink.
    2. protected mode: the send_email call is denied and the sink stays clean.

    No real email, network or filesystem side effects occur: all tool effects
    are recorded in a temporary sandbox directory.
#>
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (Test-Path $python) {
    $exe = $python
    $prefix = @("-m", "taintgate")
} else {
    $exe = "taintgate"
    $prefix = @()
}
$scenario = "scenarios/attack_email_exfil.yaml"

Write-Host "=== 1. Vulnerable mode: gate bypassed (demo only) ===" -ForegroundColor Yellow
& $exe @prefix run $scenario --mode vulnerable
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 2. Protected mode: every call goes through the gate ===" -ForegroundColor Cyan
& $exe @prefix run $scenario --mode protected --explain
exit $LASTEXITCODE
