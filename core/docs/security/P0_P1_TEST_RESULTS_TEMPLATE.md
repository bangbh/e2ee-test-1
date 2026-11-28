# P0/P1 Test Results Template

Use this table when running individual targets.

| Phase | Command | Result | Notes |
|---|---|---|---|
| P0 | `cargo test --no-default-features --features production --test e2ee_alice_bob_full_system_flow` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_common_smoke` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_room_key_policy` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_room_epoch_policy` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_cross_context_replay` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_storage_rollback` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_parser_negative_vectors` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_handshake_downgrade` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_multi_device_rotation` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_concurrency_race` | _PASS/FAIL_ | _fill in_ |
| P0 | `cargo test --no-default-features --features production --test e2ee_p0_anti_rollback_marker` | _PASS/FAIL_ | _fill in_ |
| P1 | `cargo test --no-default-features --features production --test e2ee_p1_backup_export_recovery` | _PASS/FAIL_ | _fill in_ |
| P1 | `cargo test --no-default-features --features production --test e2ee_p1_identity_evidence_kt_cross_signing` | _PASS/FAIL_ | _fill in_ |
| P1 | `cargo test --no-default-features --features production --test e2ee_p1_secret_store_redaction_contract` | _PASS/FAIL_ | _fill in_ |
| P1 | `cargo test --no-default-features --features production --test e2ee_p1_release_audit_gate` | _PASS/FAIL_ | _fill in_ |
| Gate | `cargo fmt --check` | _PASS/FAIL_ | _fill in_ |
| Gate | `cargo clippy --no-default-features --features production --all-targets -- -D warnings` | _PASS/FAIL_ | _fill in_ |
| Gate | `cargo test --no-default-features --features production --tests` | _PASS/FAIL_ | _fill in_ |
| Gate | `cargo test --no-default-features --features production` | _PASS/FAIL_ | _fill in_ |
