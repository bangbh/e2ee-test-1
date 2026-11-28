# Prepare SafeMeet v0.1.1 to use the *exact* vodozemac 0.11.2 crate.
# Run from any folder: powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\upgrade\prepare_lock_0_11_2.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Cargo not found. Install Rust using rustup.rs.' }
Write-Host 'Resolving dependencies for pinned vodozemac =0.11.2...' -ForegroundColor Cyan
& cargo generate-lockfile
if ($LASTEXITCODE -ne 0) { throw 'cargo generate-lockfile FAILED (check Internet/crates.io access).' }
& cargo fetch --locked
if ($LASTEXITCODE -ne 0) { throw 'cargo fetch --locked FAILED.' }
$tree = (& cargo tree --locked -i vodozemac 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) { throw "cargo tree FAILED: $tree" }
Write-Host $tree
if ($tree -notmatch 'vodozemac v0\.11\.2') { throw 'Dependency verification FAILED: expected vodozemac 0.11.2.' }
if ($tree -match 'vodozemac v0\.10\.0') { throw 'Detected old vodozemac 0.10.0.' }
Write-Host 'Cargo.lock generated and pinned dependency verified.' -ForegroundColor Green
