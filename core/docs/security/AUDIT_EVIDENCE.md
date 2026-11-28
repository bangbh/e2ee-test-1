# Audit Evidence

Fill this file with actual outputs from your environment. Do not mark a gate as pass unless the command was run against the commit under review.

## Review metadata

| Field | Value |
|---|---|
| Repository | safe-e2ee-core |
| Commit hash | _fill in_ |
| Branch | _fill in_ |
| Date | _fill in_ |
| Reviewer | _fill in_ |
| Rust version | _fill in_ |
| Cargo version | _fill in_ |
| Feature set | `production` or `production mlkem-pqcrypto` |
| OS | _fill in_ |

## Commands run

### Formatting

```text
cargo fmt --check
```

Result:

```text
_fill in output or link to docs/security/evidence/cargo_fmt_check.txt_
```

### Clippy

```text
cargo clippy --no-default-features --features production --all-targets -- -D warnings
```

Result:

```text
_fill in output or link to docs/security/evidence/cargo_clippy.txt_
```

### Integration tests

```text
cargo test --no-default-features --features production --tests
```

Result:

```text
_fill in output or link to docs/security/evidence/cargo_test_tests.txt_
```

### Full crate tests

```text
cargo test --no-default-features --features production
```

Result:

```text
_fill in output or link to docs/security/evidence/cargo_test_full.txt_
```

## P0 results summary

| Test target | Result | Evidence file |
|---|---|---|
| `e2ee_alice_bob_full_system_flow` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_room_key_policy` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_room_epoch_policy` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_cross_context_replay` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_storage_rollback` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_parser_negative_vectors` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_handshake_downgrade` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_multi_device_rotation` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_concurrency_race` | _PASS/FAIL_ | _link_ |
| `e2ee_p0_anti_rollback_marker` | _PASS/FAIL_ | _link_ |

## P1 results summary

| Test target | Result | Evidence file |
|---|---|---|
| `e2ee_p1_backup_export_recovery` | _PASS/FAIL_ | _link_ |
| `e2ee_p1_identity_evidence_kt_cross_signing` | _PASS/FAIL_ | _link_ |
| `e2ee_p1_secret_store_redaction_contract` | _PASS/FAIL_ | _link_ |
| `e2ee_p1_release_audit_gate` | _PASS/FAIL_ | _link_ |

## Open findings

| ID | Severity | Finding | Owner | Status |
|---|---|---|---|---|
| _fill in_ | _Critical/High/Medium/Low/Info_ | _fill in_ | _fill in_ | _Open/Accepted/Fixed_ |

## Accepted risks

| ID | Risk | Reason for acceptance | Expiry/review date |
|---|---|---|---|
| _fill in_ | _fill in_ | _fill in_ | _fill in_ |

## Sign-off

Release owner:

```text
Name:
Date:
Decision: APPROVE / BLOCK
```

Security reviewer:

```text
Name:
Date:
Decision: APPROVE / BLOCK
```
