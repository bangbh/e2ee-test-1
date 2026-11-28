# Safe E2EE Core — Final Full Project Package

This package is a consolidated project snapshot containing the additions made during the security-hardening conversation.

## Included additions

### P0 integration/security tests
- `tests/common/e2ee_test_world.rs`
- `tests/e2ee_p0_common_smoke.rs`
- `tests/e2ee_p0_room_key_policy.rs`
- `tests/e2ee_p0_room_epoch_policy.rs`
- `tests/e2ee_p0_cross_context_replay.rs`
- `tests/e2ee_p0_storage_rollback.rs`
- `tests/e2ee_p0_parser_negative_vectors.rs`
- `tests/e2ee_p0_handshake_downgrade.rs`
- `tests/e2ee_p0_multi_device_rotation.rs`
- `tests/e2ee_p0_concurrency_race.rs`
- `tests/e2ee_p0_anti_rollback_marker.rs`

### Core hardening additions
- `src/anti_rollback.rs`
- `src/lib.rs` exports `anti_rollback`
- Room-key replay protection additions from the previous core-hardening step are included from the Step 8 base project.

### P1 hardening tests and docs
- `tests/e2ee_p1_backup_export_recovery.rs`
- `tests/e2ee_p1_identity_evidence_kt_cross_signing.rs`
- `tests/e2ee_p1_secret_store_redaction_contract.rs`
- `tests/e2ee_p1_release_audit_gate.rs`
- `docs/security/*`
- `fuzz/*`

### Scripts
- `scripts/run_p0_e2ee_regression.*`
- `scripts/run_p1_e2ee_hardening.*`
- `scripts/collect_audit_evidence.*`

### Clippy cleanup applied
This snapshot includes the local cleanups from the Clippy-fix batches discussed in the conversation, including:
- avoiding local `target/` false-positive in release gate
- unit struct construction fixes
- test helper lint fixes
- anti-rollback scaffold dead-code allowance
- explicit crypto API lint allowances where preserving the security context is preferable to hiding behavior behind generic traits

## Recommended verification commands

Run from the project root:

```powershell
cargo fmt --check
cargo clippy --no-default-features --features production --all-targets -- -D warnings
cargo test --no-default-features --features production --tests
```

If your project requires the PQ feature explicitly:

```powershell
cargo clippy --no-default-features --features "production mlkem-pqcrypto" --all-targets -- -D warnings
cargo test --no-default-features --features "production mlkem-pqcrypto" --tests
```

Collect audit evidence:

```powershell
./scripts/collect_audit_evidence.ps1 -Features "production mlkem-pqcrypto"
```

## Important note

This package was assembled in an environment without a Rust toolchain, so it was not compiled inside this sandbox. You should run the verification commands above locally. If any compiler/test/Clippy error remains, use the log to make one final local fix.
