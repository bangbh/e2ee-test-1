param(
    [string]$ProjectRoot = (Get-Location).Path
)

$ErrorActionPreference = "Stop"

$stateFile = Join-Path $ProjectRoot "src/state/e2ee_state_transaction.rs"
if (-not (Test-Path $stateFile)) {
    throw "Cannot find src/state/e2ee_state_transaction.rs. Run this script from the project root or pass -ProjectRoot."
}

$text = Get-Content $stateFile -Raw

# Ensure Zeroize trait import exists. The helper calls Vec<u8>::zeroize().
if ($text -notmatch "use\s+zeroize::Zeroize;") {
    if ($text -match "use\s+anyhow::\{bail,\s*Result\};") {
        $text = $text -replace "use\s+anyhow::\{bail,\s*Result\};", "use anyhow::{bail, Result};`r`nuse zeroize::Zeroize;"
    } elseif ($text -match "use\s+anyhow::Result;") {
        $text = $text -replace "use\s+anyhow::Result;", "use anyhow::Result;`r`nuse zeroize::Zeroize;"
    } else {
        $text = "use zeroize::Zeroize;`r`n" + $text
    }
}

$helperBlock = @'
/// Commit an E2EE state transaction before plaintext is released.
///
/// If the caller-supplied transaction cannot commit, the plaintext buffer is
/// zeroized before the error is returned. This helper keeps production receive
/// paths fail-closed: application code must only receive plaintext after the
/// ratchet/replay/session state has crossed its storage boundary.
pub fn commit_transaction_or_zeroize_plaintext<T: E2eeStateTransaction>(
    tx: &mut T,
    plaintext: &mut Vec<u8>,
) -> Result<()> {
    if let Err(error) = tx.commit() {
        plaintext.zeroize();
        return Err(error);
    }

    Ok(())
}

/// Zeroize every plaintext buffer in-place.
pub fn zeroize_plaintexts(plaintexts: &mut [Vec<u8>]) {
    for plaintext in plaintexts {
        plaintext.zeroize();
    }
}

/// Commit an E2EE state transaction before a batch of plaintexts is released.
///
/// If the transaction fails, every plaintext buffer in the batch is zeroized
/// before the error is returned.
pub fn commit_transaction_or_zeroize_plaintexts<T: E2eeStateTransaction>(
    tx: &mut T,
    plaintexts: &mut [Vec<u8>],
) -> Result<()> {
    if let Err(error) = tx.commit() {
        zeroize_plaintexts(plaintexts);
        return Err(error);
    }

    Ok(())
}

'@

if ($text -notmatch "pub\s+fn\s+commit_transaction_or_zeroize_plaintext") {
    $marker = "#[must_use]`r`npub fn production_receive_marker_record"
    if ($text.Contains($marker)) {
        $text = $text.Replace($marker, $helperBlock + $marker)
    } else {
        $markerLf = "#[must_use]`npub fn production_receive_marker_record"
        if ($text.Contains($markerLf)) {
            $text = $text.Replace($markerLf, ($helperBlock -replace "`r`n", "`n") + $markerLf)
        } else {
            throw "Could not find insertion point production_receive_marker_record in src/state/e2ee_state_transaction.rs"
        }
    }
}

Set-Content -Path $stateFile -Value $text -Encoding utf8

Write-Host "Patched: $stateFile"
Write-Host "Verifying helper symbols..."
Select-String -Path $stateFile -Pattern "commit_transaction_or_zeroize|zeroize_plaintexts" | ForEach-Object { Write-Host $_.Line }
