Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Replace-InFile {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Pattern,
        [Parameter(Mandatory=$true)][string]$Replacement
    )
    if (Test-Path $Path) {
        $text = Get-Content -Raw -Path $Path
        $newText = [regex]::Replace($text, $Pattern, $Replacement, [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if ($newText -ne $text) {
            Set-Content -Path $Path -Value $newText -NoNewline
            Write-Host "Updated $Path"
        } else {
            Write-Host "No matching change needed in $Path"
        }
    } else {
        Write-Host "Skip missing $Path"
    }
}

# 1) Clippy: type_complexity in generated_02_room_session_transaction_store.rs
$gen02 = "tests/generated_02_room_session_transaction_store.rs"
if (Test-Path $gen02) {
    $text = Get-Content -Raw -Path $gen02
    if ($text -notmatch "type TransactionStoreRecords") {
        $text = $text -replace "use std::collections::HashMap;", "use std::collections::HashMap;`r`n`r`ntype TransactionStoreRecordKey = (String, String);`r`ntype TransactionStoreRecordValue = (Vec<u8>, Vec<u8>);`r`ntype TransactionStoreRecords = HashMap<TransactionStoreRecordKey, TransactionStoreRecordValue>;"
    }
    $text = $text -replace "Mutex<HashMap<\(String, String\), \(Vec<u8>, Vec<u8>\)>>", "Mutex<TransactionStoreRecords>"
    Set-Content -Path $gen02 -Value $text -NoNewline
    Write-Host "Checked $gen02"
}

# 2) Clippy: manual_is_multiple_of in protocol_test_vectors.rs
$proto = "tests/protocol_test_vectors.rs"
if (Test-Path $proto) {
    $text = Get-Content -Raw -Path $proto
    $text = $text -replace "hex\.len\(\)\s*%\s*2\s*!=\s*0", "!hex.len().is_multiple_of(2)"
    $text = $text -replace "hex\.len\(\)\s*%\s*2\s*==\s*0", "hex.len().is_multiple_of(2)"
    Set-Content -Path $proto -Value $text -NoNewline
    Write-Host "Checked $proto"
}

# 3) Clippy: manual_contains in e2ee_alice_bob_full_system_flow.rs
$flow = "tests/e2ee_alice_bob_full_system_flow.rs"
if (Test-Path $flow) {
    $text = Get-Content -Raw -Path $flow
    $pattern = "allowed_async_plaintexts\s*\.iter\(\)\s*\.any\(\|expected\|\s*\*expected\s*==\s*plaintext\.as_slice\(\)\)"
    $text = [regex]::Replace($text, $pattern, "allowed_async_plaintexts.contains(&plaintext.as_slice())", [System.Text.RegularExpressions.RegexOptions]::Singleline)
    Set-Content -Path $flow -Value $text -NoNewline
    Write-Host "Checked $flow"
}

# 4) Ensure the canonical release checklist exists at docs/security/RELEASE_CHECKLIST.md.
$releaseChecklist = "docs/security/RELEASE_CHECKLIST.md"
if (-not (Test-Path $releaseChecklist)) {
    $releaseDir = Split-Path -Parent $releaseChecklist
    New-Item -ItemType Directory -Force $releaseDir | Out-Null
    @"
# Release Checklist

## Required release gates

- [ ] `cargo fmt --check` passes.
- [ ] `cargo clippy --no-default-features --features production --all-targets -- -D warnings` passes.
- [ ] `cargo test --no-default-features --features production --tests` passes.
- [ ] P0 E2EE regression tests pass.
- [ ] P1 hardening tests pass.
- [ ] Release/audit docs are present.
- [ ] Known limitations are reviewed and accepted.
- [ ] Runtime artifacts, local key material, and zip bundles are not committed.
"@ | Set-Content -Path $releaseChecklist -NoNewline
    Write-Host "Created canonical release checklist: $releaseChecklist"
} else {
    Write-Host "Canonical release checklist already exists: $releaseChecklist"
}

Write-Host "Done. Run: cargo fmt; cargo clippy --no-default-features --features production --all-targets -- -D warnings; cargo test --no-default-features --features production --tests"
