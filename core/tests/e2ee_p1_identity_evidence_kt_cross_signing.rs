#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    identity_verification::{
        device_identity_fingerprint, evaluate_device_identity_evidence, CrossSigningVerification,
        CrossSigningVerifier, DeviceIdentityEvidence, DeviceIdentityFingerprint,
        DeviceIdentityVerificationStatus, IdentityAssuranceLevel, IdentityVerificationRequirement,
        KeyTransparencyFreshness, KeyTransparencyVerification, KeyTransparencyVerifier,
    },
    trust_store::VerificationState,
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
            signer_user_id: BOB_USER_ID.to_owned(),
            signer_device_id: BOB_DEVICE_ID.to_owned(),
            signature_chain_id: "test-cross-signing-chain".to_owned(),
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
    root_hash_hex: String,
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
            log_id: "test-kt-log".to_owned(),
            tree_size: self.tree_size,
            root_hash_hex: self.root_hash_hex.clone(),
            inclusion_proof_verified: self.inclusion,
            consistency_proof_verified: self.consistency,
            freshness: self.freshness,
        })
    }
}

fn cross_signing_verifier_for(bundle: &DevicePublicBundle) -> StaticCrossSigningVerifier {
    StaticCrossSigningVerifier {
        subject_user_id: BOB_USER_ID.to_owned(),
        subject_device_id: BOB_DEVICE_ID.to_owned(),
        fingerprint: device_identity_fingerprint(bundle),
        verified: true,
    }
}

fn kt_verifier_for(bundle: &DevicePublicBundle) -> StaticKeyTransparencyVerifier {
    StaticKeyTransparencyVerifier {
        subject_user_id: BOB_USER_ID.to_owned(),
        subject_device_id: BOB_DEVICE_ID.to_owned(),
        fingerprint: device_identity_fingerprint(bundle),
        inclusion: true,
        consistency: true,
        freshness: KeyTransparencyFreshness::Fresh,
        tree_size: 42,
        root_hash_hex: "0123456789abcdef".to_owned(),
    }
}

#[test]
fn key_transparency_fresh_subject_bound_proof_satisfies_strict_requirement() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let kt = kt_verifier_for(&bob.bundle);

    let decision = evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&kt),
    )?;

    assert_eq!(
        decision.status,
        DeviceIdentityVerificationStatus::VerifiedByKeyTransparency
    );
    assert_eq!(decision.assurance, IdentityAssuranceLevel::KeyTransparency);
    assert!(decision.can_promote_to_verified);
    assert!(decision.production_ready_identity_evidence);

    Ok(())
}

#[test]
fn key_transparency_rejects_stale_unknown_or_incomplete_proofs() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut stale = kt_verifier_for(&bob.bundle);
    stale.freshness = KeyTransparencyFreshness::Stale;
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&stale),
    )
    .is_err());

    let mut unknown = kt_verifier_for(&bob.bundle);
    unknown.freshness = KeyTransparencyFreshness::Unknown;
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&unknown),
    )
    .is_err());

    let mut no_inclusion = kt_verifier_for(&bob.bundle);
    no_inclusion.inclusion = false;
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&no_inclusion),
    )
    .is_err());

    let mut no_consistency = kt_verifier_for(&bob.bundle);
    no_consistency.consistency = false;
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&no_consistency),
    )
    .is_err());

    Ok(())
}

#[test]
fn kt_and_cross_signing_reject_subject_or_fingerprint_substitution() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    let mut wrong_subject_kt = kt_verifier_for(&bob.bundle);
    wrong_subject_kt.subject_user_id = MALLORY_USER_ID.to_owned();
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&wrong_subject_kt),
    )
    .is_err());

    let mut wrong_fingerprint_kt = kt_verifier_for(&bob.bundle);
    wrong_fingerprint_kt
        .fingerprint
        .mldsa_key_hash
        .push_str("-tampered");
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&wrong_fingerprint_kt),
    )
    .is_err());

    let mut wrong_subject_cross = cross_signing_verifier_for(&bob.bundle);
    wrong_subject_cross.subject_device_id = "BOB_LAPTOP".to_owned();
    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&wrong_subject_cross),
    )
    .is_err());

    Ok(())
}

#[test]
fn existing_verified_identity_cannot_be_silently_downgraded_to_tofu() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::AllowTofu,
        DeviceIdentityEvidence::none().with_existing_trust_state(VerificationState::Verified),
    )
    .is_err());

    Ok(())
}

#[test]
fn terminal_trust_state_rejects_even_valid_key_transparency_evidence() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let kt = kt_verifier_for(&bob.bundle);

    for state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        assert!(evaluate_device_identity_evidence(
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &bob.bundle,
            IdentityVerificationRequirement::RequireKeyTransparency,
            DeviceIdentityEvidence::none()
                .with_existing_trust_state(state)
                .with_key_transparency(&kt),
        )
        .is_err());
    }

    Ok(())
}

#[test]
fn safety_number_cannot_satisfy_cross_signing_or_kt_requirement() -> Result<()> {
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    assert!(evaluate_device_identity_evidence(
        ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
        &bob.bundle,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_safety_number("1234", "1234"),
    )
    .is_err());

    Ok(())
}
