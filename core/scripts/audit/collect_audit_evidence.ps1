param(
    [string]$Features = "production",
    [string]$EvidenceDir = "docs/security/evidence",
    [switch]$KeepExisting
)

# Robust Windows evidence collector for safe-e2ee-core.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
# Important properties:
# - Always runs cargo/git from the project root.
# - Does not fail Git metadata collection when running from a zip/non-git folder.
# - Avoids PowerShell pipeline capture of native stderr to prevent NUL/garbled evidence files.
# - Writes a SUMMARY.txt file with PASS/FAIL/SKIP results.

$ErrorActionPreference = "Continue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
Set-Location $RepoRoot
[System.Environment]::CurrentDirectory = $RepoRoot

if (-not (Test-Path (Join-Path $RepoRoot "Cargo.toml"))) {
    throw ("Cargo.toml not found at project root: {0}" -f $RepoRoot)
}

$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $CargoBin) -and ($env:PATH -notlike ("*{0}*" -f $CargoBin))) {
    $env:PATH = ("{0};{1}" -f $CargoBin, $env:PATH)
}

$EvidencePath = Join-Path $RepoRoot $EvidenceDir
New-Item -ItemType Directory -Force $EvidencePath | Out-Null

if (-not $KeepExisting) {
    Get-ChildItem -Path $EvidencePath -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @(".gitkeep", "README.md") } |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$Results = New-Object System.Collections.ArrayList
$Failures = New-Object System.Collections.ArrayList

function Evidence-Full-Path {
    param([string]$RelativePath)
    return (Join-Path $RepoRoot $RelativePath)
}

function Append-Text {
    param(
        [string]$Path,
        [string]$Text
    )
    [System.IO.File]::AppendAllText((Evidence-Full-Path $Path), $Text, $Utf8NoBom)
}

function Write-Text {
    param(
        [string]$Path,
        [string]$Text
    )
    [System.IO.File]::WriteAllText((Evidence-Full-Path $Path), $Text, $Utf8NoBom)
}

function New-Evidence-File {
    param(
        [string]$Path,
        [string]$CommandLine
    )
    $Header = "COMMAND: $CommandLine`nTIMESTAMP: $(Get-Date -Format o)`nWORKING_DIRECTORY: $RepoRoot`n`n"
    Write-Text -Path $Path -Text $Header
}

function Quote-Arg {
    param([string]$Arg)
    if ($null -eq $Arg) {
        return '""'
    }
    if ($Arg -match '[\s"]') {
        return '"' + ($Arg -replace '"', '\"') + '"'
    }
    return $Arg
}

function Test-Tool {
    param([string]$Tool)
    return $null -ne (Get-Command $Tool -ErrorAction SilentlyContinue)
}

function Add-Result {
    param(
        [string]$Name,
        [string]$Status,
        [int]$ExitCode,
        [string]$Message
    )
    $line = "{0,-48} {1,-8} exit={2} {3}" -f $Name, $Status, $ExitCode, $Message
    $Results.Add($line) | Out-Null
    if ($Status -eq "FAIL") {
        $Failures.Add(("{0}: {1}" -f $Name, $Message)) | Out-Null
    }
}

function Write-Environment-Error {
    param([string[]]$MissingTools)
    $OutputFile = Join-Path $EvidenceDir "environment_error.txt"
    $Text = @"
COMMAND: environment preflight
TIMESTAMP: $(Get-Date -Format o)
WORKING_DIRECTORY: $RepoRoot

ERROR: required Rust tooling is not visible to PowerShell.

Missing tools: $($MissingTools -join ', ')

PATH: $env:PATH

Fix:
  1. Install Rust via rustup if needed: https://rustup.rs/
  2. Open a new PowerShell window.
  3. Ensure Cargo is visible:
       cargo --version
  4. Re-run from the project root:
       powershell -ExecutionPolicy Bypass -File scripts/audit/collect_audit_evidence.ps1

EXIT_CODE: 127
"@
    Write-Text -Path $OutputFile -Text $Text
}

function Run-And-Capture {
    param(
        [string]$Name,
        [string]$Exe,
        [string[]]$Arguments = @(),
        [switch]$AllowMissing
    )

    $OutputFile = Join-Path $EvidenceDir ("{0}.txt" -f $Name)
    $CommandLine = (($Exe) + " " + (($Arguments | ForEach-Object { Quote-Arg $_ }) -join " ")).Trim()
    Write-Host ("==> Running {0}" -f $Name)
    Write-Host $CommandLine
    New-Evidence-File -Path $OutputFile -CommandLine $CommandLine

    if (-not (Test-Tool $Exe)) {
        Append-Text -Path $OutputFile -Text ("UNAVAILABLE: '{0}' was not found in PATH.`n`nEXIT_CODE: 127`n" -f $Exe)
        if ($AllowMissing) {
            Add-Result -Name $Name -Status "SKIP" -ExitCode 127 -Message ("missing optional tool {0}" -f $Exe)
        } else {
            Write-Warning ("{0} skipped because '{1}' was not found" -f $Name, $Exe)
            Add-Result -Name $Name -Status "FAIL" -ExitCode 127 -Message ("missing tool {0}" -f $Exe)
        }
        return 127
    }

    try {
        $Psi = New-Object System.Diagnostics.ProcessStartInfo
        $Psi.FileName = $Exe
        $Psi.WorkingDirectory = $RepoRoot
        $Psi.Arguments = (($Arguments | ForEach-Object { Quote-Arg $_ }) -join " ")
        $Psi.RedirectStandardOutput = $true
        $Psi.RedirectStandardError = $true
        $Psi.UseShellExecute = $false
        $Psi.CreateNoWindow = $true

        try {
            $Psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
            $Psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        } catch {
            # Older .NET runtimes may not support explicit encoding setters.
        }

        $Process = [System.Diagnostics.Process]::Start($Psi)
        $StdOutTask = $Process.StandardOutput.ReadToEndAsync()
        $StdErrTask = $Process.StandardError.ReadToEndAsync()
        $Process.WaitForExit()
        $StdOut = $StdOutTask.Result
        $StdErr = $StdErrTask.Result
        $ExitCode = $Process.ExitCode

        if ($StdOut) { Append-Text -Path $OutputFile -Text $StdOut }
        if ($StdErr) { Append-Text -Path $OutputFile -Text $StdErr }
        Append-Text -Path $OutputFile -Text ("`nEXIT_CODE: {0}`n" -f $ExitCode)

        if ($ExitCode -eq 0) {
            Add-Result -Name $Name -Status "PASS" -ExitCode 0 -Message "ok"
        } else {
            Write-Warning ("{0} failed with exit code {1}" -f $Name, $ExitCode)
            Add-Result -Name $Name -Status "FAIL" -ExitCode $ExitCode -Message ("exit code {0}" -f $ExitCode)
        }
        return $ExitCode
    }
    catch {
        $Message = $_.Exception.Message
        Append-Text -Path $OutputFile -Text ("ERROR: {0}`n`nEXIT_CODE: 1`n" -f $Message)
        Write-Warning ("{0} failed: {1}" -f $Name, $Message)
        Add-Result -Name $Name -Status "FAIL" -ExitCode 1 -Message $Message
        return 1
    }
}

function Write-Skip-Evidence {
    param(
        [string]$Name,
        [string]$Reason
    )
    $OutputFile = Join-Path $EvidenceDir ("{0}.txt" -f $Name)
    $Text = "COMMAND: {0}`nTIMESTAMP: {1}`nWORKING_DIRECTORY: {2}`n`nSKIPPED: {3}`n`nEXIT_CODE: 0`n" -f $Name, (Get-Date -Format o), $RepoRoot, $Reason
    Write-Text -Path $OutputFile -Text $Text
    Add-Result -Name $Name -Status "SKIP" -ExitCode 0 -Message $Reason
}

$Missing = @()
foreach ($Tool in @("cargo", "rustc")) {
    if (-not (Test-Tool $Tool)) {
        $Missing += $Tool
    }
}

if ($Missing.Count -gt 0) {
    Write-Environment-Error -MissingTools $Missing
    Write-Error ("Missing required tools: {0}. See {1}" -f ($Missing -join ', '), (Join-Path $EvidenceDir "environment_error.txt"))
    exit 127
}

# Git evidence is useful, but zip snapshots are allowed during local development.
if (Test-Tool "git") {
    $InsideGit = $false
    try {
        $GitProbe = & git -C $RepoRoot rev-parse --is-inside-work-tree 2>$null
        $InsideGit = ($LASTEXITCODE -eq 0 -and $GitProbe -match "true")
    } catch {
        $InsideGit = $false
    }

    if ($InsideGit) {
        Run-And-Capture "git_status" "git" @("-C", $RepoRoot, "status", "--short") | Out-Null
        Run-And-Capture "git_rev_parse_head" "git" @("-C", $RepoRoot, "rev-parse", "HEAD") | Out-Null
    } else {
        Write-Skip-Evidence "git_status" "this directory is not a valid Git checkout"
        Write-Skip-Evidence "git_rev_parse_head" "this directory is not a valid Git checkout"
    }
} else {
    Run-And-Capture "git_status" "git" @("status", "--short") -AllowMissing | Out-Null
    Run-And-Capture "git_rev_parse_head" "git" @("rev-parse", "HEAD") -AllowMissing | Out-Null
}

Run-And-Capture "rustc_version" "rustc" @("--version") | Out-Null
Run-And-Capture "cargo_version" "cargo" @("--version") | Out-Null
Run-And-Capture "cargo_fmt_check" "cargo" @("fmt", "--check") | Out-Null
Run-And-Capture "cargo_clippy" "cargo" @("clippy", "--no-default-features", "--features", $Features, "--all-targets", "--", "-D", "warnings") | Out-Null
Run-And-Capture "cargo_test_tests" "cargo" @("test", "--no-default-features", "--features", $Features, "--tests") | Out-Null
Run-And-Capture "cargo_test_full" "cargo" @("test", "--no-default-features", "--features", $Features) | Out-Null

$Targets = @(
    "e2ee_alice_bob_full_system_flow",
    "e2ee_p0_common_smoke",
    "e2ee_p0_room_key_policy",
    "e2ee_p0_room_epoch_policy",
    "e2ee_p0_cross_context_replay",
    "e2ee_p0_storage_rollback",
    "e2ee_p0_parser_negative_vectors",
    "e2ee_p0_handshake_downgrade",
    "e2ee_p0_multi_device_rotation",
    "e2ee_p0_concurrency_race",
    "e2ee_p0_anti_rollback_marker",
    "e2ee_p1_backup_export_recovery",
    "e2ee_p1_identity_evidence_kt_cross_signing",
    "e2ee_p1_secret_store_redaction_contract",
    "e2ee_p1_release_audit_gate",
    "e2ee_p2_production_api_surface",
    "e2ee_p2_transactional_decrypt_contract"
)

foreach ($Target in $Targets) {
    $TargetPath = Join-Path $RepoRoot ("tests\{0}.rs" -f $Target)
    if (Test-Path $TargetPath) {
        Run-And-Capture ("test_{0}" -f $Target) "cargo" @("test", "--no-default-features", "--features", $Features, "--test", $Target) | Out-Null
    } else {
        Write-Skip-Evidence ("test_{0}" -f $Target) ("test target not found: tests/{0}.rs" -f $Target)
    }
}

$SummaryPath = Join-Path $EvidenceDir "SUMMARY.txt"
$Summary = New-Object System.Text.StringBuilder
[void]$Summary.AppendLine("COMMAND: evidence summary")
[void]$Summary.AppendLine(("TIMESTAMP: {0}" -f (Get-Date -Format o)))
[void]$Summary.AppendLine(("WORKING_DIRECTORY: {0}" -f $RepoRoot))
[void]$Summary.AppendLine(("FEATURES: {0}" -f $Features))
[void]$Summary.AppendLine("")
[void]$Summary.AppendLine("RESULTS:")
foreach ($Result in $Results) {
    [void]$Summary.AppendLine($Result)
}
[void]$Summary.AppendLine("")
if ($Failures.Count -eq 0) {
    [void]$Summary.AppendLine("OVERALL: PASS")
    [void]$Summary.AppendLine("EXIT_CODE: 0")
} else {
    [void]$Summary.AppendLine("OVERALL: FAIL")
    foreach ($Failure in $Failures) {
        [void]$Summary.AppendLine(("- {0}" -f $Failure))
    }
    [void]$Summary.AppendLine("EXIT_CODE: 1")
}
Write-Text -Path $SummaryPath -Text $Summary.ToString()

Write-Host ("Evidence written to {0}" -f $EvidenceDir)
if ($Failures.Count -gt 0) {
    Write-Warning ("Evidence collection completed with {0} failure(s). See {1}" -f $Failures.Count, $SummaryPath)
    exit 1
}
exit 0
