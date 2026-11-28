# Audit Preparation Notes

This document summarizes the areas an external reviewer should inspect.

## Invariants to review

1. Production build rejects test-support, legacy, and experimental feature sets.
2. Production parsing requires canonical MPQFRAME boundaries.
3. Expected identity is checked for device bundles and identity evidence.
4. Replay state is not recorded before AEAD authentication succeeds.
5. Plaintext is not exposed before transactional state commit succeeds.
6. Room keys are withheld from unverified, blocked, revoked, removed,
   non-member, stale-epoch, or non-PQ recipients.
7. Secret/state records are typed and bound by AAD.
8. Backup/export envelopes bind user, device, backup id, version, schema,
   salt, and nonce.
9. Key-transparency and cross-signing are interfaces only; this crate does not
   claim a production transparency backend.

## Suggested review order

1. `src/protocol/protocol_frame.rs`
2. `src/runtime/e2ee_policy.rs`
3. `src/identity/device_bundle.rs`
4. `src/identity/identity_verification.rs`
5. `src/session/hybrid_olm_mlkem.rs`
6. `src/ratchet/ec_pq_epoch_ratchet.rs`
7. `src/state/replay_protection.rs`
8. `src/state/e2ee_state_transaction.rs`
9. `src/state/e2ee_secret_store.rs`
10. `src/group/room_key_distribution.rs`
11. `src/group/room_group_policy.rs`
12. `src/backup/backup_envelope.rs`
13. `src/runtime/production.rs`

## Evidence tests

Run phase tests 1 through 10 plus the protocol vector tests. The Phase 10 test
checks package hygiene and CI/release documentation expectations.
