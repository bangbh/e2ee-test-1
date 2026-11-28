# Security Test Matrix

This matrix maps security invariants to test targets. Update the status column with actual results from your environment.

## P0 test targets

| Area | Test target | Invariant | Expected status |
|---|---|---|---|
| Full system walkthrough | `e2ee_alice_bob_full_system_flow` | Alice/Bob setup, identity binding, initial SafeMeet Olm-ML-KEM Session Binding, 1:1 chat, room key, replay/tamper checks | Required pass |
| Common helper bootstrap | `e2ee_p0_common_smoke` | Shared test world bootstraps correctly | Required pass |
| Room-key policy | `e2ee_p0_room_key_policy` | Only verified, current, exact recipient devices receive room keys | Required pass |
| Room/member epoch | `e2ee_p0_room_epoch_policy` | Stale room/member epoch and non-member contexts fail closed | Required pass |
| Cross-context replay | `e2ee_p0_cross_context_replay` | Ciphertext/key material cannot be replayed across room/session/device contexts | Required pass |
| Storage rollback guard | `e2ee_p0_storage_rollback` | Commit/stale-state guards do not expose plaintext on invalid state | Required pass for implemented guards |
| Parser negative vectors | `e2ee_p0_parser_negative_vectors` | Malformed/truncated/type-confused frames reject without plaintext/panic | Required pass |
| Handshake downgrade | `e2ee_p0_handshake_downgrade` | Missing/wrong PQ material, wrong identities, and session rebinding fail closed | Required pass |
| Multi-device rotation | `e2ee_p0_multi_device_rotation` | Trust does not silently transfer across devices or replacement keys | Required pass |
| Concurrency race | `e2ee_p0_concurrency_race` | Same ciphertext/event exposes plaintext at most once under tested concurrency model | Required pass |
| Anti-rollback marker | `e2ee_p0_anti_rollback_marker` | Monotonic marker contract rejects stale versions | Required pass for scaffold/contract |

## P1 test targets

| Area | Test target | Invariant | Expected status |
|---|---|---|---|
| Backup/export/recovery | `e2ee_p1_backup_export_recovery` | Backup context/key/ciphertext binding; wrong context/key/tamper fails | Required pass |
| Identity evidence / KT / cross-signing | `e2ee_p1_identity_evidence_kt_cross_signing` | Verification evidence policy rejects weak/stale/wrong-subject evidence | Required pass if feature exists |
| Secret-store/redaction | `e2ee_p1_secret_store_redaction_contract` | Secret records redact debug output and bind namespace/AAD | Required pass |
| Release audit gate | `e2ee_p1_release_audit_gate` | Docs present; no forbidden committed runtime/secret artifacts | Required pass |

## Quality gates

| Command | Purpose | Required result |
|---|---|---|
| `cargo fmt --check` | Formatting gate | Pass |
| `cargo clippy --no-default-features --features production --all-targets -- -D warnings` | Lint gate, no warnings | Pass |
| `cargo test --no-default-features --features production --tests` | Integration test suite | Pass |
| `cargo test --no-default-features --features production` | Full crate tests | Pass |

## Fuzz / extended review targets

| Area | Target | Status |
|---|---|---|
| Protocol frame parser | `fuzz/fuzz_targets/protocol_frame_fuzz.rs` | Run before audit if cargo-fuzz is available |
| Backup envelope parser | `fuzz/fuzz_targets/backup_envelope_fuzz.rs` | Run before audit if cargo-fuzz is available |
| Dependency audit | `cargo audit` | Recommended before release |
| Supply-chain review | `cargo deny` or equivalent | Recommended before release |

## Notes for auditors

- Passing tests prove the checked invariants, not total security.
- Backend-dependent properties, especially anti-rollback and Key Transparency, must be reviewed against the actual backend implementation.
- Legacy compatibility APIs should be reviewed to ensure they are not used from production receive paths unless migration policy explicitly permits it.
