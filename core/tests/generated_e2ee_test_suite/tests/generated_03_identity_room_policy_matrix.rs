//! Generated regression tests: identity evidence and room-key policy matrices.
//!
//! Goal:
//! - Exercise table-driven room-key withholding reasons.
//! - Exercise cross-signing/KT subject/fingerprint binding beyond one-off cases.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use safe_e2ee_core::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use safe_e2ee_core::identity_verification::{
    device_identity_fingerprint, evaluate_device_identity_evidence, CrossSigningVerification,
    CrossSigningVerifier, DeviceIdentityEvidence, IdentityVerificationRequirement,
    KeyTransparencyFreshness, KeyTransparencyVerification, KeyTransparencyVerifier,
};
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::pq::PQKeyPair;
use safe_e2ee_core::room_group_policy::{
    decide_room_key_share, RoomKeyShareContext, RoomKeyShareDecision, RoomKeyWithheldReason,
};
use safe_e2ee_core::room_session::RoomOutboundSession;
use safe_e2ee_core::trust_store::{RoomKeySharingPolicy, TrustStore};
use vodozemac::olm::Account;

fn unique_owner(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

fn cleanup_owner(owner: &str) {
    let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(owner));
    let _ = fs::remove_dir(PathBuf::from("test_key_material"));
}

fn sample_bundle(user_id: &str, device_id: &str) -> DevicePublicBundle {
    let mut account = Account::new();
    account.generate_one_time_keys(1);
    let one_time_key = *account
        .one_time_keys()
        .values()
        .next()
        .expect("test account must expose one one-time key");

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
    .unwrap()
}

fn verified_bob_store(owner: &str) -> TrustStore {
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");
    let mut store = TrustStore::load(owner).unwrap();
    store.verify_or_pin_expected_bundle(expected_bob, &bob).unwrap();
    store.mark_expected_device_verified(expected_bob).unwrap();
    store
}

struct StaticCrossSigning(CrossSigningVerification);
impl CrossSigningVerifier for StaticCrossSigning {
    fn verify_cross_signing(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> Result<CrossSigningVerification> {
        Ok(self.0.clone())
    }
}

struct StaticKt(KeyTransparencyVerification);
impl KeyTransparencyVerifier for StaticKt {
    fn verify_key_transparency(
        &self,
        _expected: ExpectedDeviceIdentity<'_>,
        _bundle: &DevicePublicBundle,
    ) -> Result<KeyTransparencyVerification> {
        Ok(self.0.clone())
    }
}

fn valid_cross_signing(bundle: &DevicePublicBundle) -> CrossSigningVerification {
    CrossSigningVerification {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        signer_user_id: bundle.user_id.clone(),
        signer_device_id: "MASTER_SIGNING_KEY".to_owned(),
        signature_chain_id: "generated-cross-signing-chain".to_owned(),
        verified: true,
    }
}

fn valid_kt(bundle: &DevicePublicBundle) -> KeyTransparencyVerification {
    KeyTransparencyVerification {
        subject_user_id: bundle.user_id.clone(),
        subject_device_id: bundle.device_id.clone(),
        fingerprint: device_identity_fingerprint(bundle),
        log_id: "generated-kt-log".to_owned(),
        tree_size: 123,
        root_hash_hex: "0123456789abcdef".to_owned(),
        inclusion_proof_verified: true,
        consistency_proof_verified: true,
        freshness: KeyTransparencyFreshness::Fresh,
    }
}

#[test]
fn generated_room_key_share_policy_matrix_returns_specific_withheld_reasons() {
    let owner = unique_owner("generated-room-policy");
    let store = verified_bob_store(&owner);
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let outbound = RoomOutboundSession::new(
        "!room:example.org",
        "@alice:example.org",
        "ALICE_PHONE",
    );
    let room_key = outbound.room_key_payload();
    let base = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        10,
        10,
        20,
        20,
        true,
    );

    assert_eq!(
        decide_room_key_share(
            &store,
            RoomKeySharingPolicy::RequireVerified,
            &room_key,
            expected_bob,
            &base,
            true,
        ),
        RoomKeyShareDecision::Allowed
    );

    let mut cases: Vec<(RoomKeyShareContext, bool, RoomKeyWithheldReason)> = Vec::new();

    let mut c = base.clone();
    c.recipient_is_room_member = false;
    cases.push((c, true, RoomKeyWithheldReason::NotRoomMember));

    let mut c = base.clone();
    c.room_epoch = 9;
    cases.push((c, true, RoomKeyWithheldReason::StaleRoomEpoch));

    let mut c = base.clone();
    c.member_epoch = 19;
    cases.push((c, true, RoomKeyWithheldReason::StaleMemberEpoch));

    let mut c = base.clone();
    c.room_id = "!other:example.org".to_owned();
    cases.push((c, true, RoomKeyWithheldReason::WrongRoom));

    let mut c = base.clone();
    c.session_id = "other-session".to_owned();
    cases.push((c, true, RoomKeyWithheldReason::WrongSession));

    let mut c = base.clone();
    c.sender_device_id = "MALLORY_PHONE".to_owned();
    cases.push((c, true, RoomKeyWithheldReason::WrongSender));

    let mut c = base.clone();
    c.recipient_device_id = "BOB_TABLET".to_owned();
    cases.push((c, true, RoomKeyWithheldReason::WrongRecipient));

    cases.push((base.clone(), false, RoomKeyWithheldReason::NonPqTransport));

    for (context, transport_is_pq, expected_reason) in cases {
        assert_eq!(
            decide_room_key_share(
                &store,
                RoomKeySharingPolicy::RequireVerified,
                &room_key,
                expected_bob,
                &context,
                transport_is_pq,
            ),
            RoomKeyShareDecision::Withheld {
                reason: expected_reason
            }
        );
    }

    cleanup_owner(&owner);
}

#[test]
fn generated_identity_cross_signing_and_kt_reject_subject_or_fingerprint_confusion() {
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let alice = sample_bundle("@alice:example.org", "ALICE_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    // Cross-signing proof for the wrong subject must not verify Bob.
    let mut wrong_subject_cs = valid_cross_signing(&bob);
    wrong_subject_cs.subject_device_id = "BOB_TABLET".to_owned();
    let wrong_subject_verifier = StaticCrossSigning(wrong_subject_cs);
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&wrong_subject_verifier),
    )
    .is_err());

    // Cross-signing proof for Bob's subject but Alice's public-key fingerprint must fail.
    let mut wrong_fingerprint_cs = valid_cross_signing(&bob);
    wrong_fingerprint_cs.fingerprint = device_identity_fingerprint(&alice);
    let wrong_fingerprint_verifier = StaticCrossSigning(wrong_fingerprint_cs);
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency,
        DeviceIdentityEvidence::none().with_cross_signing(&wrong_fingerprint_verifier),
    )
    .is_err());

    // KT proof must be fresh and complete.
    let mut stale_kt = valid_kt(&bob);
    stale_kt.freshness = KeyTransparencyFreshness::Unknown;
    let stale_kt_verifier = StaticKt(stale_kt);
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&stale_kt_verifier),
    )
    .is_err());

    let mut missing_inclusion = valid_kt(&bob);
    missing_inclusion.inclusion_proof_verified = false;
    let missing_inclusion_verifier = StaticKt(missing_inclusion);
    assert!(evaluate_device_identity_evidence(
        expected_bob,
        &bob,
        IdentityVerificationRequirement::RequireKeyTransparency,
        DeviceIdentityEvidence::none().with_key_transparency(&missing_inclusion_verifier),
    )
    .is_err());
}
