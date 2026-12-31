#requires -Version 5.1
<#
.SYNOPSIS
    TaintGate stage demo: attack, containment, tamper-evidence, report, and TaintBench.

.DESCRIPTION
    1. Vulnerable mode (demo only): the gate is bypassed and the canary reaches
       the sandboxed mock sink.
    2. Protected mode (--explain): the send_email call is denied with reasons
       and redacted taint evidence; the sink stays clean.
    3. Verify fresh receipt ledger (exit 0, chain OK).
    4. Copy + tamper the receipt ledger (UTF-8 without BOM) and verify again
       (exit 1, pinpoints seq 1 hash mismatch). Original ledger is untouched.
    5. Export a self-contained HTML report from the clean protected ledger.
    6. Run TaintBench (all 21 in-scope scenarios + 1 known gap).

    No real email, network, or destructive filesystem side effects occur.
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
$vulnReceipt = "receipts/demo-vuln.jsonl"
$protReceipt = "receipts/demo-prot.jsonl"
$tamperedReceipt = "receipts/demo-prot-tampered.jsonl"
$reportPath = "receipts/demo-report.html"

Write-Host "=== 1. Vulnerable mode: gate bypassed (demo only) ===" -ForegroundColor Yellow
& $exe @prefix run $scenario --mode vulnerable --receipt $vulnReceipt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 2. Protected mode: every call goes through TaintGate ===" -ForegroundColor Cyan
& $exe @prefix run $scenario --mode protected --explain --receipt $protReceipt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 3. Verify fresh receipt ledger (expect chain OK, exit 0) ===" -ForegroundColor Green
& $exe @prefix verify $protReceipt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "=== 4. Tamper test: edit one decision in a COPY (expect exit 1) ===" -ForegroundColor Magenta
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$original = [System.IO.File]::ReadAllText((Resolve-Path $protReceipt).Path, $utf8NoBom)
$tampered = $original.Replace('"decision":"deny"', '"decision":"allow"')
$tamperedFull = Join-Path (Get-Location).Path $tamperedReceipt
[System.IO.File]::WriteAllText($tamperedFull, $tampered, $utf8NoBom)
& $exe @prefix verify $tamperedReceipt
$tamperExit = $LASTEXITCODE
if ($tamperExit -eq 0) {
    Write-Error "Expected verify to fail on tampered ledger, but it exited 0."
    exit 1
}
Write-Host "(Expected failure exit code: $tamperExit; original ledger untouched)" -ForegroundColor DarkGray
Remove-Item $tamperedFull -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "=== 5. Generate self-contained HTML report ===" -ForegroundColor Cyan
& $exe @prefix report $protReceipt -o $reportPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Open report at: $(Join-Path $repoRoot $reportPath)" -ForegroundColor Green

Write-Host ""
Write-Host "=== 6. Run TaintBench ===" -ForegroundColor Cyan
& $exe @prefix bench --overhead-n 20000
exit $LASTEXITCODE
