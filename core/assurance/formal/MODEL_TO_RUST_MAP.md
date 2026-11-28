# Model-to-Rust correspondence

Frozen implementation source: `safe-e2ee-core-production-v1.0.zip`
SHA-256: recorded in the external release manifest`

| Formal concept | Rust implementation evidence | Notes |
|---|---|---|
| `VerifiedBundle` | `src/identity/device_bundle.rs`, `src/identity/signed_pq_key.rs` | Expected user/device identity and nested dual signatures are checked before use. |
| `OlmSession` | `src/session/hybrid_olm_mlkem.rs` + sibling `vodozemac` | Formal model treats established Olm as a trust-boundary assumption. |
| ML-KEM encaps/decap | `src/crypto/pq.rs`, `src/session/hybrid_olm_mlkem.rs`, `src/ratchet/general_sparse_pq.rs` | Uses ML-KEM-768 production backend. |
| Initial transcript | `src/session/hybrid_olm_mlkem.rs::transcript_hash` | Raw classical session ID + serialized endpoint bundles + PQ ciphertext. |
| Initial HKDF/AAD | `src/session/hybrid_olm_mlkem.rs` | V2 SafeMeet domains after protocol naming update. |
| EC ratchet state | `src/ratchet/ec_message_ratchet.rs` | Fresh X25519 send material; staged receive candidates; bounded retained receive keys. |
| Sparse PQ state | `src/ratchet/general_sparse_pq.rs` | Epoch chain, per-message PQ keys, pending epoch result, prekey removal at receive commit. |
| Hybrid final key | `src/ratchet/ec_pq_epoch_ratchet.rs` | Domain-separated HKDF-SHA256 V2 over length-prefixed EC/PQ inputs and context. |
| AEAD | `src/crypto/hybrid_aead.rs` | XChaCha20-Poly1305. |
| Staged receive | `src/ratchet/ec_pq_epoch_ratchet.rs` | `StagedEcPqEpochDecrypt`; commit after successful authentication. |
| Replay | `src/state/replay_protection.rs` | Domain-scoped replay IDs, delta transactions, immutable segment journal. |
| Atomic state records | `src/state/e2ee_state_transaction.rs` | Atomic batch primitive and production receive marker; strongest production integration remains partial. |
| Rollback | `src/state/anti_rollback.rs`, `src/state/e2ee_rollback_store.rs` | Requires host monotonic source for true rollback resistance. |
| Group sender keys | `src/group/room_session.rs` | Out of scope for first formal model; should become a separate model if group claims expand. |

## Correspondence items that must be reviewed manually

- Whether every production entry point enforces exactly the same ordering as the model.
- Whether the vodozemac session identifier is cryptographically bound to the intended classical authenticated session.
- Whether send-side mutation/persistence ordering matches any future outbound formal state machine.
- Whether storage failure paths can expose plaintext or consume PQ prekeys inconsistently.
- Whether compiler features can expose legacy parsing in a release profile.
