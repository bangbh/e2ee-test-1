# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

if (-not $env:FEATURES) {
    $env:FEATURES = "production"
}

function Run-TestTarget {
    param([string] $Target)

    Write-Host "`n==> cargo test --no-default-features --features `"$env:FEATURES`" --test $Target"
    cargo test --no-default-features --features "$env:FEATURES" --test $Target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Run-TestTarget "e2ee_alice_bob_full_system_flow"
Run-TestTarget "e2ee_p0_common_smoke"
Run-TestTarget "e2ee_p0_room_key_policy"
Run-TestTarget "e2ee_p0_room_epoch_policy"
Run-TestTarget "e2ee_p0_cross_context_replay"
Run-TestTarget "e2ee_p0_storage_rollback"
Run-TestTarget "e2ee_p0_parser_negative_vectors"
Run-TestTarget "e2ee_p0_handshake_downgrade"
Run-TestTarget "e2ee_p0_multi_device_rotation"
Run-TestTarget "e2ee_p0_concurrency_race"
Run-TestTarget "e2ee_p0_anti_rollback_marker"

Write-Host "`n==> Running all integration tests"
cargo test --no-default-features --features "$env:FEATURES" --tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`nP0 E2EE regression completed."
