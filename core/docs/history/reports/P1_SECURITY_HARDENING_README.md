# P1 Security Hardening Files

Copy these files into the repository root.

## Files

```text
tests/e2ee_p1_backup_export_recovery.rs
tests/e2ee_p1_identity_evidence_kt_cross_signing.rs
tests/e2ee_p1_secret_store_redaction_contract.rs
tests/e2ee_p1_release_audit_gate.rs
fuzz/Cargo.toml
fuzz/fuzz_targets/protocol_frame_fuzz.rs
fuzz/fuzz_targets/backup_envelope_fuzz.rs
scripts/run_p1_e2ee_hardening.sh
scripts/run_p1_e2ee_hardening.ps1
docs/security/P1_SECURITY_HARDENING_CHECKLIST.md
docs/security/P1_TEST_MATRIX.md
docs/security/P1_AUDIT_EVIDENCE_GUIDE.md
```

The identity evidence test assumes you already copied the earlier P0 common test
helper:

```text
tests/common/mod.rs
tests/common/e2ee_test_world.rs
```

## Run P1 tests

```bash
cargo test --no-default-features --features production --test e2ee_p1_backup_export_recovery
cargo test --no-default-features --features production --test e2ee_p1_identity_evidence_kt_cross_signing
cargo test --no-default-features --features production --test e2ee_p1_secret_store_redaction_contract
cargo test --no-default-features --features production --test e2ee_p1_release_audit_gate
```

Full P1 gate:

```bash
chmod +x scripts/run_p1_e2ee_hardening.sh
./scripts/run_p1_e2ee_hardening.sh
```

If your local commands require explicit PQ backend:

```bash
FEATURES="production mlkem-pqcrypto" ./scripts/run_p1_e2ee_hardening.sh
```

PowerShell:

```powershell
$env:FEATURES="production mlkem-pqcrypto"
./scripts/run_p1_e2ee_hardening.ps1
```

## Optional fuzzing

```bash
cargo install cargo-fuzz
cargo fuzz run protocol_frame_fuzz -- -max_total_time=300
cargo fuzz run backup_envelope_fuzz -- -max_total_time=300
```

## What these files do

- Backup/export tests verify wrong-key, wrong-context, tamper, ownership, and redaction behavior.
- Identity evidence tests verify key transparency and cross-signing proof binding/downgrade behavior.
- Secret-store tests verify AAD binding, namespace binding, CAS fail-closed default, and redaction.
- Fuzz targets provide parser and backup-envelope fuzzing entrypoints.
- Docs/scripts provide the P1 audit checklist and repeatable commands.

## Important boundary

Passing these tests means the E2EE core satisfies these P1 contracts. It does
not by itself prove that the host app has production secure storage, rollback
resistance, account recovery UX, a real KT backend, or metadata protection.
Those require system/app/backend implementations and deployment evidence.
