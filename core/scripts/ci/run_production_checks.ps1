# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

Write-Host "== cargo fmt =="
cargo fmt --check

Write-Host "== production check =="
cargo check --no-default-features --features production

Write-Host "== production tests =="
cargo test --no-default-features --features production

Write-Host "== phase tests =="
$phaseTests = @(
  "phase1_production_lock",
  "phase2_safe_api_surface",
  "phase3_replay_ratchet_persistence",
  "phase4_e2ee_secret_state_contract",
  "phase5_identity_trust_device_state",
  "phase6_room_group_key_hardening",
  "phase7_parser_envelope_negative_vectors",
  "phase8_key_transparency_cross_signing_interface",
  "phase9_backup_export_encryption_envelope",
  "phase10_release_hygiene_audit_prep"
)
foreach ($test in $phaseTests) {
  cargo test --no-default-features --features production --test $test
}

Write-Host "== release hygiene =="
python .\scripts\ci\check_release_hygiene.py

Write-Host "== negative feature gates =="
$negativeFeatures = @(
  "production test-support",
  "production legacy-migration",
  "production kyber-legacy",
  "production post-quantum-all",
  "production mlkem-rustcrypto"
)
foreach ($features in $negativeFeatures) {
  cargo check --no-default-features --features $features
  if ($LASTEXITCODE -eq 0) {
    throw "negative feature gate unexpectedly passed: $features"
  }
}

Write-Host "Phase 10 production checks passed."
