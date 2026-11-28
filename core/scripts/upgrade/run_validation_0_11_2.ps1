# Full available SafeMeet upgrade test sequence (PowerShell/Windows).
# On failure, this script stops rather than printing a false PASS.
$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$log = Join-Path (Get-Location).Path 'SafeMeet_E2EE_0112_validation.log'
Start-Transcript -Path $log -Force | Out-Null
try {
    function Invoke-Cargo {
        param([string[]]$CargoArgs)
        Write-Host ("`n== cargo " + ($CargoArgs -join ' ') + ' ==') -ForegroundColor Cyan
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) { throw ("FAILED cargo " + ($CargoArgs -join ' ')) }
    }
    & (Join-Path $PSScriptRoot 'prepare_lock_0_11_2.ps1')
    if (-not $?) { throw 'Dependency preparation FAILED.' }
    # Previous baseline test profile; integration tests call test-only helper methods.
    Invoke-Cargo -CargoArgs @('check','--locked','--no-default-features','--features','mlkem-pqcrypto','--examples')
    Invoke-Cargo -CargoArgs @('test','--locked','--no-default-features','--features','mlkem-pqcrypto','--all-targets')
    Invoke-Cargo -CargoArgs @('test','--locked','--no-default-features','--features','mlkem-pqcrypto','--release','--all-targets')
    Invoke-Cargo -CargoArgs @('test','--locked','--no-default-features','--features','mlkem-pqcrypto','--doc')
    # The production library compiles independently of test-only integration helpers.
    Invoke-Cargo -CargoArgs @('check','--locked','--no-default-features','--features','production','--lib')
    Invoke-Cargo -CargoArgs @('test','--locked','--no-default-features','--features','production','--lib')
    Invoke-Cargo -CargoArgs @('check','--locked','--no-default-features','--features','production','--examples')
    # Verify user-established eight SafeMeet scenarios under their baseline feature profile.
    foreach ($i in 1..8) {
        Write-Host "`n=============== FLOW $i ===============" -ForegroundColor Yellow
        Invoke-Cargo -CargoArgs @('run','--locked','--release','--no-default-features','--features','mlkem-pqcrypto','--example',"flow_$i")
    }
    Invoke-Cargo -CargoArgs @('clippy','--locked','--no-default-features','--features','production','--lib','--','-D','warnings')
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python .\scripts\ci\check_release_hygiene.py
        if ($LASTEXITCODE -ne 0) { throw 'Release hygiene FAILED.' }
    }
    Write-Host "`nPASS: all checks executed by this script passed." -ForegroundColor Green
    Write-Host "Log file: $log"
    Write-Host 'NOTE: this does not certify production all-targets integration, state migration or security audit.'
} finally {
    Stop-Transcript | Out-Null
}
