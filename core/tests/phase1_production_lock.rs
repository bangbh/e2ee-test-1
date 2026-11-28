#![cfg(any(
    feature = "production",
    feature = "post-quantum",
    feature = "mlkem-pqcrypto"
))]

use safe_e2ee_core::{e2ee_policy::E2eePolicy, production::ProductionE2eeContext};

#[test]
fn phase1_production_policy_is_strict() {
    let policy = E2eePolicy::production();

    assert!(policy.is_production());
    assert!(!policy.allow_legacy_frames);
    assert!(policy.require_post_quantum);
    assert!(policy.require_expected_identity_verification);
    assert!(policy.fail_on_identity_change);
    assert!(policy.fail_on_missing_pq_prekey);
    assert!(policy.require_pq_room_key_transport);
}

#[test]
fn phase1_production_context_always_returns_production_policy() {
    let context = ProductionE2eeContext::new();
    let policy = context.policy();

    assert!(policy.is_production());
    assert!(!policy.allow_legacy_frames);
    assert!(policy.require_post_quantum);
}

#[test]
fn phase1_production_rejects_legacy_frame_prefix() {
    let policy = E2eePolicy::production();
    let legacy_bytes = b"legacy payload without MPQFRAME";

    assert!(policy
        .ensure_canonical_frame(legacy_bytes, "HybridEnvelope")
        .is_err());
}

#[test]
fn phase1_production_accepts_canonical_frame_prefix() {
    let policy = E2eePolicy::production();
    let canonical_like = b"MPQFRAMEpayload";

    assert!(policy
        .ensure_canonical_frame(canonical_like, "HybridEnvelope")
        .is_ok());
}

#[test]
fn phase1_production_rejects_missing_pq_prekey() {
    let policy = E2eePolicy::production();

    assert!(policy
        .ensure_pq_prekey_available::<Vec<u8>>(None, "claim_pq_epoch_prekey")
        .is_err());
}

#[test]
fn phase1_production_rejects_non_pq_room_key_transport() {
    let policy = E2eePolicy::production();

    assert!(policy.ensure_pq_room_key_transport(false).is_err());
    assert!(policy.ensure_pq_room_key_transport(true).is_ok());
}

#[test]
fn phase1_production_rejects_identity_change() {
    let policy = E2eePolicy::production();

    assert!(policy
        .ensure_identity_change_allowed(true, "trust_store")
        .is_err());
    assert!(policy
        .ensure_identity_change_allowed(false, "trust_store")
        .is_ok());
}
