$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$FormalDir = Join-Path $RepoRoot "assurance\formal"
$EvidenceDir = Join-Path $RepoRoot "docs\security\evidence\formal"
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null

if (-not (Get-Command tamarin-prover -ErrorAction SilentlyContinue)) {
    throw "tamarin-prover is not installed or not on PATH. No formal-proof claim may be made."
}

$tamarinVersion = (& tamarin-prover --version 2>&1 | Out-String).Trim()
Set-Content -Encoding UTF8 (Join-Path $EvidenceDir "tamarin_version.txt") $tamarinVersion

$models = @(
    "01_olm_mlkem_binding.spthy",
    "02_ec_pq_epoch_ratchet.spthy",
    "03_combined_e2ee.spthy"
)

$summary = @()
foreach ($model in $models) {
    $path = Join-Path $FormalDir $model
    if (-not (Test-Path $path)) { throw "Missing formal model: $path" }

    $hash = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant()
    $base = [IO.Path]::GetFileNameWithoutExtension($model)
    Set-Content -Encoding UTF8 (Join-Path $EvidenceDir "$base.sha256.txt") "$hash  $model"

    $log = Join-Path $EvidenceDir "$base.proof.log"
    & tamarin-prover --prove $path *>&1 | Tee-Object -FilePath $log
    $exitCode = $LASTEXITCODE
    $summary += "$model`tSHA256=$hash`tEXIT=$exitCode"
    if ($exitCode -ne 0) {
        Set-Content -Encoding UTF8 (Join-Path $EvidenceDir "FORMAL_STATUS.txt") "INCOMPLETE: at least one Tamarin model failed to execute/prove. Inspect proof logs."
        throw "Tamarin failed for $model with exit code $exitCode"
    }
}

Set-Content -Encoding UTF8 (Join-Path $EvidenceDir "model_run_summary.tsv") $summary
Set-Content -Encoding UTF8 (Join-Path $EvidenceDir "FORMAL_STATUS.txt") "EXECUTED: all three commands returned exit code 0. Human review of lemma summaries and model-to-code correspondence is still required before any formal-verification claim."
Write-Host "Tamarin evidence written to $EvidenceDir"
