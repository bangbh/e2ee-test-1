# STRUCTURED_SCRIPT_ROOT: run from the project root regardless of invocation directory.
$StructuredScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StructuredRepoRoot = (Resolve-Path (Join-Path $StructuredScriptDir "..\..")).Path
Set-Location $StructuredRepoRoot
[System.Environment]::CurrentDirectory = $StructuredRepoRoot

$ErrorActionPreference = "Stop"

cargo fmt --check
cargo check --no-default-features --features production
cargo test --no-default-features --features production --test phase11_audit_package
python .\scripts\ci\check_release_hygiene.py
python .\scripts\audit\generate_audit_manifest.py

Write-Host "Phase 11 audit package checks passed."
