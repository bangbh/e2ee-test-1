# Collecting audit evidence on Windows

Use the PowerShell collector on Windows. It captures Cargo/Rust output directly and writes UTF-8 evidence files without PowerShell `NativeCommandError` / NUL-character corruption.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/audit/collect_audit_evidence.ps1
```

Optional feature set:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/audit/collect_audit_evidence.ps1 -Features "production"
```

The script writes fresh files to:

```text
docs/security/evidence/
```

By default the script removes stale files in that directory before writing new evidence, so previous failed runs do not get mixed with the current run.

If PowerShell cannot find Cargo, open a new PowerShell window after installing Rust, then check:

```powershell
cargo --version
rustc --version
```

If those commands work, re-run the collector.

If you run from a ZIP instead of a real Git clone, `git_status.txt` and `git_rev_parse_head.txt` will say Git metadata is unavailable. For production audit sign-off, run from a real Git checkout so the commit hash can be recorded.
