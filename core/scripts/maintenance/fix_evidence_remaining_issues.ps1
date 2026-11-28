param(
    [switch]$RemoveLocalZipArtifacts = $true
)

$ErrorActionPreference = "Stop"

function Replace-InFile {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Old,
        [Parameter(Mandatory=$true)][string]$New
    )
    if (Test-Path $Path) {
        $content = Get-Content $Path -Raw
        if ($content.Contains($Old)) {
            $content = $content.Replace($Old, $New)
            Set-Content -Path $Path -Value $content -NoNewline
            Write-Host "Updated: $Path"
        } else {
            Write-Host "Pattern not found, skipped exact replace: $Path"
        }
    } else {
        Write-Host "Missing file, skipped: $Path"
    }
}

# ---------------------------------------------------------------------------
# 1) Fix Clippy type_complexity in generated_02_room_session_transaction_store.
# ---------------------------------------------------------------------------
$transactionStore = "tests/generated_02_room_session_transaction_store.rs"
if (Test-Path $transactionStore) {
    $content = Get-Content $transactionStore -Raw

    if ($content -notmatch "type\s+GeneratedTransactionRecordKey\s*=") {
        $content = $content -replace "use std::collections::HashMap;\s*`r?`nuse std::sync::Mutex;", "use std::collections::HashMap;`r`nuse std::sync::Mutex;`r`n`r`ntype GeneratedTransactionRecordKey = (String, String);`r`ntype GeneratedTransactionRecordValue = (Vec<u8>, Vec<u8>);`r`ntype GeneratedTransactionRecords = HashMap<GeneratedTransactionRecordKey, GeneratedTransactionRecordValue>;"
    }

    $content = $content.Replace(
        "records: Mutex<HashMap<(String, String), (Vec<u8>, Vec<u8>)>>,",
        "records: Mutex<GeneratedTransactionRecords>,"
    )

    Set-Content -Path $transactionStore -Value $content -NoNewline
    Write-Host "Fixed type_complexity: $transactionStore"
}

# ---------------------------------------------------------------------------
# 2) Fix Clippy manual_is_multiple_of in protocol_test_vectors.
# ---------------------------------------------------------------------------
Replace-InFile `
    -Path "tests/protocol_test_vectors.rs" `
    -Old "hex.len() % 2 == 0" `
    -New "hex.len().is_multiple_of(2)"

# ---------------------------------------------------------------------------
# 3) Fix Clippy manual_contains in e2ee_alice_bob_full_system_flow.
# ---------------------------------------------------------------------------
$fullFlow = "tests/e2ee_alice_bob_full_system_flow.rs"
if (Test-Path $fullFlow) {
    $content = Get-Content $fullFlow -Raw

    $oldBlock = @"
allowed_async_plaintexts
                    .iter()
                    .any(|expected| *expected == plaintext.as_slice())
"@
    $newBlock = @"
allowed_async_plaintexts.contains(&plaintext.as_slice())
"@
    if ($content.Contains($oldBlock)) {
        $content = $content.Replace($oldBlock, $newBlock)
        Set-Content -Path $fullFlow -Value $content -NoNewline
        Write-Host "Fixed manual_contains exact block: $fullFlow"
    } else {
        # More flexible multiline regex fallback.
        $content2 = [regex]::Replace(
            $content,
            "allowed_async_plaintexts\s*\.iter\(\)\s*\.any\(\|expected\|\s*\*expected\s*==\s*plaintext\.as_slice\(\)\)",
            "allowed_async_plaintexts.contains(&plaintext.as_slice())"
        )
        if ($content2 -ne $content) {
            Set-Content -Path $fullFlow -Value $content2 -NoNewline
            Write-Host "Fixed manual_contains regex: $fullFlow"
        } else {
            Write-Host "manual_contains pattern not found: $fullFlow"
        }
    }
}

# ---------------------------------------------------------------------------
# 4) Ensure docs/security/RELEASE_CHECKLIST.md exists for release-hygiene tests.
# ---------------------------------------------------------------------------
$releaseChecklist = "docs/security/RELEASE_CHECKLIST.md"
if (-not (Test-Path $releaseChecklist)) {
    $releaseDir = Split-Path -Parent $releaseChecklist
    New-Item -ItemType Directory -Force $releaseDir | Out-Null
    @"
# Release Checklist

## Required gates

- cargo fmt --check
- cargo clippy --no-default-features --features production --all-targets -- -D warnings
- cargo test --no-default-features --features production --tests
- P0 E2EE regression tests
- P1 hardening tests
- Audit evidence collected under docs/security/evidence/

## Security review status

- P0/P1 test evidence must be attached before release.
- Known limitations must be documented in docs/security/KNOWN_LIMITATIONS.md.
- No local runtime secret artifacts may be committed.
"@ | Set-Content -Path $releaseChecklist -NoNewline
    Write-Host "Created canonical release checklist: $releaseChecklist"
} else {
    Write-Host "Canonical release checklist already exists: $releaseChecklist"
}

# ---------------------------------------------------------------------------
# 5) Remove accidental local zip artifact under tests/, if present.
# ---------------------------------------------------------------------------
if ($RemoveLocalZipArtifacts -and (Test-Path "tests/tests.zip")) {
    Remove-Item "tests/tests.zip" -Force
    Write-Host "Removed local artifact: tests/tests.zip"
}

Write-Host ""
Write-Host "Done. Now run:"
Write-Host "  cargo fmt"
Write-Host "  cargo clippy --no-default-features --features production --all-targets -- -D warnings"
Write-Host "  cargo test --no-default-features --features production --tests"
Write-Host ""
Write-Host "For audit evidence, make sure git has a valid HEAD:"
Write-Host "  git status"
Write-Host "  git add ."
Write-Host "  git commit -m `"security hardening audit baseline`""
