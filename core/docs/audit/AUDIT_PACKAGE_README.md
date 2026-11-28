# SAFE E2EE Core — Audit Package README

This package contains the security review/audit documentation and evidence-collection scripts for the SAFE E2EE core.

Copy the contents of this package into the repository root.

Expected paths after copy:

```text
docs/security/SECURITY_REVIEW_INDEX.md
docs/security/SECURITY_ARCHITECTURE_OVERVIEW.md
docs/security/THREAT_MODEL.md
docs/security/SECURITY_TEST_MATRIX.md
docs/security/KNOWN_LIMITATIONS.md
docs/security/RELEASE_CHECKLIST.md
docs/security/AUDIT_EVIDENCE.md
docs/security/P0_P1_TEST_RESULTS_TEMPLATE.md
scripts/audit/collect_audit_evidence.ps1
scripts/audit/collect_audit_evidence.sh
```

## Recommended workflow

1. Copy all files into the project root.
2. Run formatting and linting:

```powershell
cargo fmt --check
cargo clippy --no-default-features --features production --all-targets -- -D warnings
```

3. Run the full test suite:

```powershell
cargo test --no-default-features --features production --tests
```

If your build requires the PQ feature explicitly:

```powershell
cargo clippy --no-default-features --features "production mlkem-pqcrypto" --all-targets -- -D warnings
cargo test --no-default-features --features "production mlkem-pqcrypto" --tests
```

4. Collect audit evidence:

PowerShell:

```powershell
./scripts/audit/collect_audit_evidence.ps1
```

Bash:

```bash
chmod +x scripts/audit/collect_audit_evidence.sh
./scripts/audit/collect_audit_evidence.sh
```

5. Fill in `docs/security/AUDIT_EVIDENCE.md` with the actual pass/fail outputs and commit hash.

## Important note

These documents are designed to prevent overclaiming. If a security property depends on a production backend that is not yet implemented, record it in `KNOWN_LIMITATIONS.md` instead of marking it as fully complete.
