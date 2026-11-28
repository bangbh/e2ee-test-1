# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

Write-Host "== Sprint 2: format check =="
cargo fmt --all --check

Write-Host "== Sprint 2: existing structural behavior vectors =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production current_behavior_vector_tests::tests::vector_ec_pq_epoch_envelope -- --nocapture

Write-Host "== Sprint 2: HKDF combiner and V2 frame tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint2_hkdf_combiner -- --nocapture

Write-Host "== Sprint 1 regression: crossed sends =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --test e2ee_sprint1_crossed_send -- --nocapture

Write-Host "== Sprint 2: library tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production --lib

Write-Host "== Sprint 2: full production tests =="
cargo test -p safe-e2ee-core --locked --no-default-features --features production

Write-Host "== Sprint 2: clippy =="
cargo clippy -p safe-e2ee-core --locked --no-default-features --features production -- -D warnings

Write-Host "== Sprint 2 checks completed successfully =="
