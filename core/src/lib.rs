#![forbid(unsafe_code)]

// Production-candidate E2EE core build guards.
//
// This crate intentionally excludes interactive examples, filesystem test-support stores,
// and mock server helpers from production builds. Test-support modules are
// available only while running tests or when explicitly enabling the
// `test-support` feature.
#[cfg(all(
    feature = "production",
    any(
        feature = "test-support",
        feature = "legacy-migration",
        feature = "kyber-legacy",
        feature = "post-quantum-all",
        feature = "mlkem-rustcrypto"
    )
))]
compile_error!(
    "production build must not enable test-support, legacy-migration, kyber-legacy, post-quantum-all, or mlkem-rustcrypto"
);

#[cfg(all(feature = "production", not(feature = "mlkem-pqcrypto")))]
compile_error!("production build requires the mlkem-pqcrypto backend");

#[path = "state/e2ee_secret_store.rs"]
pub mod e2ee_secret_store;

#[path = "runtime/e2ee_security_event.rs"]
pub mod e2ee_security_event;
#[path = "state/e2ee_state_envelope.rs"]
pub mod e2ee_state_envelope;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "trust/verified_room_state.rs"]
pub mod verified_room_state;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "state/e2ee_state_transaction.rs"]
pub mod e2ee_state_transaction;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "state/anti_rollback.rs"]
pub mod anti_rollback;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "state/e2ee_rollback_store.rs"]
pub mod e2ee_rollback_store;
#[path = "protocol/protocol_encoding.rs"]
pub mod protocol_encoding;
#[path = "protocol/protocol_frame.rs"]
pub mod protocol_frame;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "runtime/e2ee_policy.rs"]
pub mod e2ee_policy;

#[cfg(any(
    feature = "production",
    feature = "post-quantum",
    feature = "mlkem-pqcrypto"
))]
#[cfg_attr(all(feature = "production", not(test)), deny(deprecated))]
#[path = "runtime/production.rs"]
pub mod production;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "group/room_session.rs"]
pub mod room_session;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "group/room_key_distribution.rs"]
pub mod room_key_distribution;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "group/room_group_policy.rs"]
pub mod room_group_policy;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "group/room_key_migration_policy.rs"]
pub mod room_key_migration_policy;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "identity/identity_verification.rs"]
pub mod identity_verification;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "backup/backup_envelope.rs"]
pub mod backup_envelope;

#[cfg(all(test, any(feature = "post-quantum", feature = "mlkem-pqcrypto")))]
#[path = "test_support/current_behavior_vector_tests.rs"]
mod current_behavior_vector_tests;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "crypto/kdf.rs"]
pub mod kdf;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "trust/trust_store.rs"]
pub mod trust_store;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "state/replay_protection.rs"]
pub mod replay_protection;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "crypto/mldsa_identity.rs"]
pub mod mldsa_identity;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "protocol/hybrid_envelope.rs"]
pub mod hybrid_envelope;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "session/hybrid_olm_mlkem.rs"]
pub mod hybrid_olm_mlkem;

#[cfg(all(
    any(feature = "post-quantum", feature = "mlkem-pqcrypto"),
    any(test, feature = "test-support")
))]
#[path = "test_support/test_file_key_store.rs"]
pub mod test_file_key_store;

#[cfg(all(
    any(feature = "post-quantum", feature = "mlkem-pqcrypto"),
    any(test, feature = "test-support")
))]
#[path = "test_support/public_key_directory.rs"]
pub mod public_key_directory;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "crypto/pq.rs"]
pub mod pq;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "crypto/hybrid_aead.rs"]
pub mod hybrid_aead;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "identity/signed_pq_key.rs"]
pub mod signed_pq_key;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "identity/device_bundle.rs"]
pub mod device_bundle;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "ratchet/ec_message_ratchet.rs"]
pub mod ec_message_ratchet;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "ratchet/general_sparse_pq.rs"]
pub mod general_sparse_pq;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "ratchet/pq_epoch_transport.rs"]
pub mod pq_epoch_transport;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "protocol/ec_pq_epoch_envelope.rs"]
pub mod ec_pq_epoch_envelope;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "ratchet/ec_pq_epoch_ratchet.rs"]
pub mod ec_pq_epoch_ratchet;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "runtime/types.rs"]
pub mod types;

#[cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]
#[path = "trust/trust_manager.rs"]
pub mod trust_manager;
