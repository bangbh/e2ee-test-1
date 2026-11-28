# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

if (-not $env:FEATURES) {
    $env:FEATURES = "production"
}

Write-Host "== P1 E2EE hardening checks =="
Write-Host "features: $env:FEATURES"

cargo test --no-default-features --features $env:FEATURES --test e2ee_p1_backup_export_recovery
cargo test --no-default-features --features $env:FEATURES --test e2ee_p1_identity_evidence_kt_cross_signing
cargo test --no-default-features --features $env:FEATURES --test e2ee_p1_secret_store_redaction_contract
cargo test --no-default-features --features $env:FEATURES --test e2ee_p1_release_audit_gate

$targets = @(
  "e2ee_alice_bob_full_system_flow",
  "e2ee_p0_common_smoke",
  "e2ee_p0_room_key_policy",
  "e2ee_p0_room_epoch_policy",
  "e2ee_p0_cross_context_replay",
  "e2ee_p0_storage_rollback",
  "e2ee_p0_parser_negative_vectors",
  "e2ee_p0_handshake_downgrade",
  "e2ee_p0_multi_device_rotation",
  "e2ee_p0_concurrency_race",
  "e2ee_p0_anti_rollback_marker"
)

foreach ($target in $targets) {
    Write-Host "== cargo test --test $target =="
    cargo test --no-default-features --features $env:FEATURES --test $target
}

Write-Host "== cargo test --tests =="
cargo test --no-default-features --features $env:FEATURES --tests

Write-Host "P1 hardening checks completed."
