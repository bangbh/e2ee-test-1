#![cfg(any(
    feature = "production",
    feature = "mlkem-pqcrypto",
    feature = "post-quantum"
))]

use safe_e2ee_core::e2ee_policy::{E2eePolicy, E2eeProfile};
use safe_e2ee_core::production::ProductionE2eeContext;

#[test]
fn phase2_production_context_uses_strict_policy() {
    let policy = ProductionE2eeContext::new().policy();

    assert_eq!(policy.profile, E2eeProfile::Production);
    assert!(!policy.allow_legacy_frames);
    assert!(policy.require_post_quantum);
    assert!(policy.require_expected_identity_verification);
    assert!(policy.fail_on_identity_change);
    assert!(policy.fail_on_missing_pq_prekey);
    assert!(policy.require_pq_room_key_transport);
}

#[test]
fn phase2_prelude_exposes_production_context() {
    let policy: E2eePolicy = ProductionE2eeContext::new().policy();

    assert!(policy.is_production());
}
