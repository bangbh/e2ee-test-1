#![cfg(all(feature = "production", feature = "mlkem-pqcrypto"))]

//! This test intentionally imports only the production prelude. It acts as a
//! compile-time smoke check that the safe production API remains available
//! without requiring applications to import low-level compatibility modules.

use safe_e2ee_core::production::prelude::*;

#[test]
fn production_prelude_exposes_safe_entrypoints() {
    let e2ee = ProductionE2eeContext::new();
    let policy = e2ee.policy();

    assert!(!policy.allow_legacy_frames);
    assert!(policy.require_post_quantum);
    assert!(policy.require_expected_identity_verification);
    assert!(policy.fail_on_identity_change);
    assert!(policy.fail_on_missing_pq_prekey);
    assert!(policy.require_pq_room_key_transport);

    let _state_id = RollbackProtectedStateId::verified_room_state(
        "@alice:example.org",
        "ALICE_PHONE",
        "!room:example.org",
    );
}

#[test]
fn production_prelude_does_not_reexport_raw_or_legacy_helpers() {
    let source =
        std::fs::read_to_string("src/runtime/production.rs").expect("production.rs readable");
    let prelude = source
        .split("pub mod prelude {")
        .nth(1)
        .expect("production prelude module present")
        .split("/// Advanced production imports")
        .next()
        .expect("advanced module marker present");

    for forbidden in [
        "open_e2ee_backup_records",
        "seal_e2ee_backup_records",
        "inspect_versioned_e2ee_state_envelope",
        "encode_versioned_e2ee_state_envelope",
        "decode_versioned_e2ee_state_envelope",
        "evaluate_device_identity_evidence",
        "device_identity_fingerprint",
        "from_canonical_or_legacy_bytes",
        "legacy_migration",
        "test_support",
        "InMemory",
        "Mock",
        "sign_room_state_event",
        "unsigned_room_create_event",
        "unsigned_join_event",
        "unsigned_invite_event",
        "unsigned_kick_event",
        "unsigned_leave_event",
    ] {
        assert!(
            !prelude.contains(forbidden),
            "production::prelude must not re-export raw/helper API: {forbidden}"
        );
    }
}

#[test]
fn sprint1_initial_open_api_requires_replay_state_and_commit() {
    let source =
        std::fs::read_to_string("src/runtime/production.rs").expect("production.rs readable");
    let method = source
        .split("pub fn open_initial_payload(")
        .nth(1)
        .expect("production initial opening API present")
        .split("pub fn decrypt_ec_pq_epoch_message_with_replay")
        .next()
        .expect("initial opening method boundary present");

    assert!(method.contains("replay: &mut ReplayProtectionState"));
    assert!(method.contains("reject_if_seen_initial_hybrid_setup"));
    assert!(method.contains("stage_initial_hybrid_setup"));
    assert!(method.contains("replay_tx.commit()"));
}
