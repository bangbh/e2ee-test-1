# Test and Negative Vector Index

Run all production tests:

```bash
cargo test --no-default-features --features production
```

Run phase-specific tests:

```bash
cargo test --no-default-features --features production --test phase1_production_lock
cargo test --no-default-features --features production --test phase2_safe_api_surface
cargo test --no-default-features --features production --test phase3_replay_ratchet_persistence
cargo test --no-default-features --features production --test phase4_e2ee_secret_state_contract
cargo test --no-default-features --features production --test phase5_identity_trust_device_state
cargo test --no-default-features --features production --test phase6_room_group_key_hardening
cargo test --no-default-features --features production --test phase7_parser_envelope_negative_vectors
cargo test --no-default-features --features production --test phase8_key_transparency_cross_signing_interface
cargo test --no-default-features --features production --test phase9_backup_export_encryption_envelope
cargo test --no-default-features --features production --test phase10_release_hygiene_audit_prep
cargo test --no-default-features --features production --test phase11_audit_package
```

## Canonical fixtures

Required public fixtures:

- `tests/test_vectors/canonical/frame_v2_hybrid_envelope.json`
- `tests/test_vectors/canonical/frame_v2_device_bundle_payload_stub.json`

These are not secrets. They must remain in the release repository.

## Negative feature gates

The following commands must fail:

```bash
cargo check --no-default-features --features "production test-support"
cargo check --no-default-features --features "production legacy-migration"
cargo check --no-default-features --features "production kyber-legacy"
cargo check --no-default-features --features "production post-quantum-all"
cargo check --no-default-features --features "production mlkem-rustcrypto"
```

## Manual review focus

Reviewers should prioritize:

1. `src/protocol/protocol_frame.rs`
2. `src/runtime/e2ee_policy.rs`
3. `src/identity/device_bundle.rs`
4. `src/session/hybrid_olm_mlkem.rs`
5. `src/ratchet/ec_pq_epoch_ratchet.rs`
6. `src/state/replay_protection.rs`
7. `src/trust/trust_store.rs`
8. `src/group/room_group_policy.rs`
9. `src/state/e2ee_secret_store.rs`
10. `src/backup/backup_envelope.rs`
