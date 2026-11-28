# Current release evidence directory

This directory is intentionally kept free of historical PASS logs.
Generate evidence from the exact current source tree before release or external review.

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/audit/collect_audit_evidence.ps1
```

Linux/macOS/Git Bash:

```bash
bash scripts/audit/collect_audit_evidence.sh
```

Do not copy evidence from an older source snapshot into this directory. Record the source archive SHA-256, Git commit (when available), toolchain versions, feature set, and clean-tree status together with the generated logs.
