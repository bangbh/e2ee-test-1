use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    identity_verification::{
        device_identity_fingerprint, evaluate_device_identity_evidence, CrossSigningVerification,
        CrossSigningVerifier, DeviceIdentityEvidence, DeviceIdentityVerificationStatus,
        IdentityAssuranceLevel, IdentityVerificationRequirement, KeyTransparencyFreshness,
        KeyTransparencyVerification, KeyTransparencyVerifier,
    },
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    production::ProductionE2eeContext,
    trust_store::VerificationState,
};

use vodozemac::olm::Account;

fn sample_bundle(user_id: &str, device_id: &str) -> DevicePublicBundle {
    let mut account = Account::new();
    account.generate_one_time_keys(1);
    let one_time_key = *account
        .one_time_keys()
        .values()
        .next()
        .expect("test account must expose one-time key");

    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let pq_keypair = PQKeyPair::new();

    DevicePublicBundle::create(
        user_id,
        device_id,
        &account,
        &mldsa_identity,
        one_time_key,
        &pq_keypair.pk,
    )
    .expect("test bundle should be valid")
}

struct MockCrossSigningVerifier {
    verification: CrossSigningVerification,
}

impl CrossSigningVerifier for MockCrossSigningVerifier {
    fn verify_cross_signing(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> anyhow::Result<CrossSigningVerification> {
        Ok(self.verification.clone())
    }
}

struct MockKeyTransparencyVerifier {
    verification: KeyTransparencyVerification,
}

impl KeyTransparencyVerifier for MockKeyTransparencyVerifier {
    fn verify_key_transparency(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> anyhow::Result<KeyTransparencyVerification> {
        Ok(self.verification.clone())
    }
}

fn valid_cross_signing(bundle: &DevicePublicBundle) -> CrossSigningVerification {
    CrossSigningVerification {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        signer_user_id: bundle.user_id.clone(),
        signer_device_id: "MASTER_SIGNING_KEY".to_owned(),
        signature_chain_id: "phase8-cross-signing-chain".to_owned(),
        verified: true,
    }
}

fn valid_key_transparency(bundle: &DevicePublicBundle) -> KeyTransparencyVerification {
    KeyTransparencyVerification {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        log_id: "phase8-test-log".to_owned(),
        tree_size: 42,
        root_hash_hex: "0123456789abcdef".to_owned(),
        inclusion_proof_verified: true,
        consistency_proof_verified: true,
        freshness: KeyTransparencyFreshness::Fresh,
    }
}

#[test]
fn phase8_tofu_only_is_rejected_when_key_transparency_is_required() {
    // SERVER: returns a cryptographically valid public device bundle.
    // CLIENT E2EE: refuses to treat TOFU as sufficient when the room/product
    // policy requires key-transparency evidence.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let result = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none(),
    );

    assert!(result.is_err());
}

#[test]
fn phase8_safety_number_evidence_can_promote_to_verified() -> anyhow::Result<()> {
    // CLIENT UI: says the user compared the expected safety number out of band.
    // CLIENT E2EE: only accepts the evidence if the presented and expected
    // values match exactly.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let decision = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireSafetyNumberOrStronger,
        DeviceIdentityEvidence::none().with_safety_number("123456", "123456"),
    )?;

    assert_eq!(
        decision.status,
        DeviceIdentityVerificationStatus::VerifiedBySafetyNumber
    );
    assert_eq!(decision.assurance, IdentityAssuranceLevel::SafetyNumber);
    assert!(decision.can_promote_to_verified);

    let mismatch = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireSafetyNumberOrStronger,
        DeviceIdentityEvidence::none().with_safety_number("123456", "654321"),
    );
    assert!(mismatch.is_err());

    Ok(())
}

#[test]
fn phase8_cross_signing_wrong_subject_is_rejected() {
    // SERVER/APP ATTACK: supplies a cross-signing result for Mallory while the
    // conversation expects Bob's device.
    // CLIENT E2EE: rejects the proof subject mismatch.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut verification = valid_cross_signing(&bob);
    verification.subject_user_id = "@mallory:example.org".to_owned();

    let verifier = MockCrossSigningVerifier { verification };
    let result = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&verifier),
    );

    assert!(result.is_err());
}

#[test]
fn phase8_cross_signing_valid_proof_is_high_assurance() -> anyhow::Result<()> {
    // CLIENT E2EE: accepts cross-signing only after subject and fingerprint
    // binding both match the device bundle being evaluated.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");
    let verifier = MockCrossSigningVerifier {
        verification: valid_cross_signing(&bob),
    };

    let decision = ProductionE2eeContext::new().evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&verifier),
    )?;

    assert_eq!(
        decision.status,
        DeviceIdentityVerificationStatus::VerifiedByCrossSigning
    );
    assert_eq!(decision.assurance, IdentityAssuranceLevel::CrossSigning);
    assert!(decision.production_ready_identity_evidence);

    Ok(())
}

#[test]
fn phase8_key_transparency_wrong_fingerprint_is_rejected() {
    // SERVER/KT ATTACK: proof is for the right user/device id, but the public
    // keys do not match the bundle being evaluated.
    // CLIENT E2EE: rejects proof/bundle fingerprint mismatch.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let alice = sample_bundle("@alice:example.org", "ALICE_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut proof = valid_key_transparency(&bob);
    proof.fingerprint = device_identity_fingerprint(&alice);

    let verifier = MockKeyTransparencyVerifier {
        verification: proof,
    };
    let result = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&verifier),
    );

    assert!(result.is_err());
}

#[test]
fn phase8_stale_or_incomplete_key_transparency_proof_is_rejected() {
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut stale = valid_key_transparency(&bob);
    stale.freshness = KeyTransparencyFreshness::Stale;
    let verifier = MockKeyTransparencyVerifier {
        verification: stale,
    };
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&verifier),
    )
    .is_err());

    let mut missing_consistency = valid_key_transparency(&bob);
    missing_consistency.consistency_proof_verified = false;
    let verifier = MockKeyTransparencyVerifier {
        verification: missing_consistency,
    };
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&verifier),
    )
    .is_err());
}

#[test]
fn phase8_valid_key_transparency_proof_is_highest_assurance() -> anyhow::Result<()> {
    // SYSTEM/BACKEND: provides a KT proof object that has already been verified
    // against a real or test log.
    // CLIENT E2EE: still checks freshness, inclusion/consistency flags, subject
    // binding, and fingerprint binding before accepting it.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");
    let verifier = MockKeyTransparencyVerifier {
        verification: valid_key_transparency(&bob),
    };

    let decision = ProductionE2eeContext::new().evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&verifier),
    )?;

    assert_eq!(
        decision.status,
        DeviceIdentityVerificationStatus::VerifiedByKeyTransparency
    );
    assert_eq!(decision.assurance, IdentityAssuranceLevel::KeyTransparency);
    assert!(decision.can_promote_to_verified);

    Ok(())
}

#[test]
fn phase8_existing_verified_device_cannot_silently_downgrade_to_tofu() {
    // CLIENT E2EE: if a device was already verified, a future lookup that only
    // has TOFU evidence must not silently downgrade the trust basis.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let result = evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::AllowTofu,
        DeviceIdentityEvidence::none().with_existing_trust_state(VerificationState::Verified),
    );

    assert!(result.is_err());
}

#[test]
fn phase8_terminal_negative_trust_state_rejects_all_identity_evidence() {
    // CLIENT E2EE: blocked/revoked/removed devices are terminal negative states
    // for normal flows. A server refresh or new proof cannot silently undo them.
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    for state in [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ] {
        let result = evaluate_device_identity_evidence(
            expected_bob,
            &bob,
            IdentityVerificationRequirement::AllowTofu,
            DeviceIdentityEvidence::none().with_existing_trust_state(state),
        );

        assert!(result.is_err());
    }
}
