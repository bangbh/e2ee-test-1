#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    identity_verification::{
        device_identity_fingerprint, CrossSigningVerification, CrossSigningVerifier,
        DeviceIdentityEvidence, DeviceIdentityFingerprint, IdentityVerificationRequirement,
        KeyTransparencyFreshness, KeyTransparencyVerification, KeyTransparencyVerifier,
    },
};

struct StaticCrossSigningVerifier {
    subject_user_id: String,
    subject_device_id: String,
    fingerprint: DeviceIdentityFingerprint,
    verified: bool,
}

impl CrossSigningVerifier for StaticCrossSigningVerifier {
    fn verify_cross_signing(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> Result<CrossSigningVerification> {
        Ok(CrossSigningVerification {
            subject_user_id: self.subject_user_id.clone(),
            subject_device_id: self.subject_device_id.clone(),
            fingerprint: self.fingerprint.clone(),
            signer_user_id: ALICE_USER_ID.to_owned(),
            signer_device_id: ALICE_DEVICE_ID.to_owned(),
            signature_chain_id: "identity-device-lifecycle-cross-signing".to_owned(),
            verified: self.verified,
        })
    }
}

struct StaticKeyTransparencyVerifier {
    subject_user_id: String,
    subject_device_id: String,
    fingerprint: DeviceIdentityFingerprint,
    inclusion: bool,
    consistency: bool,
    freshness: KeyTransparencyFreshness,
    tree_size: u64,
}

impl KeyTransparencyVerifier for StaticKeyTransparencyVerifier {
    fn verify_key_transparency(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> Result<KeyTransparencyVerification> {
        Ok(KeyTransparencyVerification {
            subject_user_id: self.subject_user_id.clone(),
            subject_device_id: self.subject_device_id.clone(),
            fingerprint: self.fingerprint.clone(),
            log_id: "identity-device-lifecycle-kt-log".to_owned(),
            tree_size: self.tree_size,
            root_hash_hex: "0123456789abcdef".to_owned(),
            inclusion_proof_verified: self.inclusion,
            consistency_proof_verified: self.consistency,
            freshness: self.freshness,
        })
    }
}

fn verified_cross_signing(bundle: &DevicePublicBundle) -> StaticCrossSigningVerifier {
    StaticCrossSigningVerifier {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        verified: true,
    }
}

fn verified_key_transparency(bundle: &DevicePublicBundle) -> StaticKeyTransparencyVerifier {
    StaticKeyTransparencyVerifier {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        inclusion: true,
        consistency: true,
        freshness: KeyTransparencyFreshness::Fresh,
        tree_size: 64,
    }
}

fn expected_bob() -> ExpectedDeviceIdentity<'static> {
    ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID)
}

#[test]
fn unknown_or_observed_new_device_is_not_trusted_for_sensitive_room_keys() -> Result<()> {
    let owner = TestOwner::new("identity-lifecycle-new-device");
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let expected = expected_bob();
    let mut trust_store = TrustStore::load(owner.as_str())?;

    assert!(trust_store.verification_state_for(expected).is_err());
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::AllowTofuPinned,
        )
        .is_err());

    trust_store.observe_unverified_expected_bundle(expected, &bob.bundle)?;
    assert_eq!(
        trust_store.verification_state_for(expected)?,
        VerificationState::Unverified,
    );
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::AllowTofuPinned,
        )
        .is_err());
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::RequireVerified,
        )
        .is_err());

    Ok(())
}

#[test]
fn tofu_pinned_device_needs_explicit_verified_state_for_strict_room_policy() -> Result<()> {
    let owner = TestOwner::new("identity-lifecycle-tofu-vs-verified");
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let expected = expected_bob();
    let mut trust_store = TrustStore::load(owner.as_str())?;

    trust_store.verify_or_pin_expected_bundle(expected, &bob.bundle)?;
    assert_eq!(
        trust_store.verification_state_for(expected)?,
        VerificationState::TofuPinned,
    );

    trust_store.ensure_expected_device_can_receive_room_key_with_policy(
        expected,
        RoomKeySharingPolicy::AllowTofuPinned,
    )?;
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::RequireVerified,
        )
        .is_err());

    trust_store.mark_expected_device_verified(expected)?;
    trust_store.ensure_expected_device_can_receive_room_key_with_policy(
        expected,
        RoomKeySharingPolicy::RequireVerified,
    )?;

    Ok(())
}

#[test]
fn terminal_negative_device_states_block_room_keys_and_identity_evidence() -> Result<()> {
    for terminal_state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        let owner = TestOwner::new("identity-lifecycle-terminal");
        let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
        let expected = expected_bob();
        let mut trust_store = TrustStore::load(owner.as_str())?;
        let kt = verified_key_transparency(&bob.bundle);
        let e2ee = ProductionE2eeContext::new();

        trust_store.verify_or_pin_expected_bundle(expected, &bob.bundle)?;
        trust_store.mark_expected_device_verified(expected)?;

        match terminal_state {
            VerificationState::Blocked => trust_store.block_expected_device(expected)?,
            VerificationState::Revoked => trust_store.revoke_expected_device(expected)?,
            VerificationState::Removed => trust_store.remove_expected_device(expected)?,
            _ => unreachable!("test only covers terminal negative trust states"),
        }

        assert_eq!(
            trust_store.verification_state_for(expected)?,
            terminal_state
        );
        assert!(trust_store
            .ensure_expected_device_can_receive_room_key_with_policy(
                expected,
                RoomKeySharingPolicy::AllowTofuPinned,
            )
            .is_err());
        assert!(trust_store.mark_expected_device_verified(expected).is_err());
        assert!(trust_store
            .verify_or_pin_expected_bundle(expected, &bob.bundle)
            .is_err());
        assert!(e2ee
            .evaluate_device_identity_evidence(
                expected,
                &bob.bundle,
                IdentityVerificationRequirement::RequireKeyTransparency,
                DeviceIdentityEvidence::none()
                    .with_existing_trust_state(terminal_state)
                    .with_key_transparency(&kt),
            )
            .is_err());
    }

    Ok(())
}

#[test]
fn identity_key_replacement_for_existing_device_is_rejected() -> Result<()> {
    let owner = TestOwner::new("identity-lifecycle-replacement");
    let bob_original = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let bob_replacement = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let expected = expected_bob();
    let mut trust_store = TrustStore::load(owner.as_str())?;

    trust_store.observe_unverified_expected_bundle(expected, &bob_original.bundle)?;

    assert!(trust_store
        .observe_unverified_expected_bundle(expected, &bob_replacement.bundle)
        .is_err());
    assert!(trust_store
        .verify_or_pin_expected_bundle(expected, &bob_replacement.bundle)
        .is_err());

    Ok(())
}

#[test]
fn stale_verified_trust_decision_cannot_be_reused_as_tofu_for_new_session() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let e2ee = ProductionE2eeContext::new();

    assert!(e2ee
        .evaluate_device_identity_evidence(
            expected_bob(),
            &bob.bundle,
            IdentityVerificationRequirement::AllowTofu,
            DeviceIdentityEvidence::none().with_existing_trust_state(VerificationState::Verified),
        )
        .is_err());

    let cross_signing = verified_cross_signing(&bob.bundle);
    let decision = e2ee.evaluate_device_identity_evidence(
        expected_bob(),
        &bob.bundle,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none()
            .with_existing_trust_state(VerificationState::Verified)
            .with_cross_signing(&cross_signing),
    )?;

    assert!(decision.production_ready_identity_evidence);
    assert!(decision.can_promote_to_verified);

    Ok(())
}

#[test]
fn cross_signing_and_kt_evidence_must_bind_subject_and_fingerprint() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let e2ee = ProductionE2eeContext::new();

    let mut wrong_subject_cross_signing = verified_cross_signing(&bob.bundle);
    wrong_subject_cross_signing.subject_device_id = "BOB_TABLET".to_owned();
    assert!(e2ee
        .evaluate_device_identity_evidence(
            expected_bob(),
            &bob.bundle,
            IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
            DeviceIdentityEvidence::none().with_cross_signing(&wrong_subject_cross_signing),
        )
        .is_err());

    let mut wrong_fingerprint_cross_signing = verified_cross_signing(&bob.bundle);
    wrong_fingerprint_cross_signing.fingerprint = device_identity_fingerprint(&alice.bundle);
    assert!(e2ee
        .evaluate_device_identity_evidence(
            expected_bob(),
            &bob.bundle,
            IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
            DeviceIdentityEvidence::none().with_cross_signing(&wrong_fingerprint_cross_signing),
        )
        .is_err());

    let mut stale_kt = verified_key_transparency(&bob.bundle);
    stale_kt.freshness = KeyTransparencyFreshness::Stale;
    assert!(e2ee
        .evaluate_device_identity_evidence(
            expected_bob(),
            &bob.bundle,
            IdentityVerificationRequirement::RequireKeyTransparency,
            DeviceIdentityEvidence::none().with_key_transparency(&stale_kt),
        )
        .is_err());

    let mut wrong_fingerprint_kt = verified_key_transparency(&bob.bundle);
    wrong_fingerprint_kt.fingerprint = device_identity_fingerprint(&alice.bundle);
    assert!(e2ee
        .evaluate_device_identity_evidence(
            expected_bob(),
            &bob.bundle,
            IdentityVerificationRequirement::RequireKeyTransparency,
            DeviceIdentityEvidence::none().with_key_transparency(&wrong_fingerprint_kt),
        )
        .is_err());

    Ok(())
}

#[test]
fn valid_verified_device_lifecycle_still_allows_strict_room_key_policy() -> Result<()> {
    let owner = TestOwner::new("identity-lifecycle-valid");
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let expected = expected_bob();
    let mut trust_store = TrustStore::load(owner.as_str())?;
    let e2ee = ProductionE2eeContext::new();
    let kt = verified_key_transparency(&bob.bundle);

    let decision = e2ee.evaluate_device_identity_evidence(
        expected,
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&kt),
    )?;
    assert!(decision.production_ready_identity_evidence);
    assert!(decision.can_promote_to_verified);

    trust_store.verify_or_pin_expected_bundle(expected, &bob.bundle)?;
    trust_store.mark_expected_device_verified(expected)?;
    trust_store.ensure_expected_device_can_receive_room_key_with_policy(
        expected,
        RoomKeySharingPolicy::RequireVerified,
    )?;

    Ok(())
}
