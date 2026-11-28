param(
    [Parameter(Mandatory = $false)]
    [string]$ProjectPath = (Get-Location).Path
)

$ErrorActionPreference = "Stop"
$ProjectPath = (Resolve-Path $ProjectPath).Path
$Target = Join-Path $ProjectPath "src\test_support\current_behavior_vector_tests.rs"
$Source = Join-Path $PSScriptRoot "current_behavior_vector_tests.rs"

if (-not (Test-Path (Join-Path $ProjectPath "Cargo.toml"))) {
    throw "ProjectPath does not contain Cargo.toml: $ProjectPath"
}
if (-not (Test-Path $Target)) {
    throw "Target file does not exist: $Target"
}
if (-not (Test-Path $Source)) {
    throw "Repair payload is missing: $Source"
}

$Backup = "$Target.sprint2-backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
Copy-Item $Target $Backup -Force
Copy-Item $Source $Target -Force

$Text = Get-Content $Target -Raw
$VersionOneAssertions = ([regex]::Matches($Text, 'assert_eq!\(env\.version, 1\);')).Count
$PositiveWithout = $Text.Contains('"012a00000000000000')
$PositiveWith = $Text.Contains('"012b00000000000000')
$NegativeV2 = $Text.Contains('"022b00000000000000')

if ($VersionOneAssertions -lt 2 -or -not $PositiveWithout -or -not $PositiveWith -or -not $NegativeV2) {
    Copy-Item $Backup $Target -Force
    throw "Repair verification failed. Original file was restored from $Backup"
}

Write-Host "Sprint 2 behavior-vector repair applied." -ForegroundColor Green
Write-Host "Project : $ProjectPath"
Write-Host "Target  : $Target"
Write-Host "Backup  : $Backup"
Write-Host "Verified: structural payload version 1; negative version 2."

Push-Location $ProjectPath
try {
    cargo fmt --all
    cargo test -p safe-e2ee-core --locked --no-default-features --features production current_behavior_vector_tests::tests::vector_ec_pq_epoch_envelope -- --nocapture
}
finally {
    Pop-Location
}
