# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

cargo fmt
cargo check --no-default-features --features production

cargo test --no-default-features --features production --test phase1_production_lock
cargo test --no-default-features --features production --test phase2_safe_api_surface
cargo test --no-default-features --features production --test phase3_replay_ratchet_persistence
cargo test --no-default-features --features production --test phase4_e2ee_secret_state_contract
cargo test --no-default-features --features production --test phase5_identity_trust_device_state
cargo test --no-default-features --features production --test phase6_room_group_key_hardening
cargo test --no-default-features --features production --test phase7_parser_envelope_negative_vectors
cargo test --no-default-features --features production --test phase8_key_transparency_cross_signing_interface
cargo test --no-default-features --features production --test phase9_backup_export_encryption_envelope
