use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    production::ProductionE2eeContext,
    room_key_distribution::OneToOneRoomKeyTransport,
    room_session::RoomKeyPayload,
    trust_store::{RoomKeySharingPolicy, TrustStore, VerificationState},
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

fn unique_owner(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be valid")
        .as_nanos();

    format!("phase5-{prefix}-{}-{nanos}", std::process::id())
}

fn cleanup_owner(owner: &str) {
    let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(owner));
}

fn sample_room_key_payload() -> RoomKeyPayload {
    RoomKeyPayload {
        room_id: "!phase5-room:example.org".to_owned(),
        session_id: "phase5-session".to_owned(),
        sender_user_id: "@alice:example.org".to_owned(),
        sender_device_id: "ALICE_PHONE".to_owned(),
        index: 0,
        chain_key: [7u8; 32],
    }
}

#[derive(Default)]
struct PqIdentityTransport;

impl OneToOneRoomKeyTransport for PqIdentityTransport {
    fn is_pq_protected(&self) -> bool {
        true
    }

    fn seal_to_device(
        &mut self,
        _recipient_user_id: &str,
        _recipient_device_id: &str,
        plaintext: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn open_from_device(
        &mut self,
        _sender_user_id: &str,
        _sender_device_id: &str,
        ciphertext: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        Ok(ciphertext.to_vec())
    }
}

#[test]
fn phase5_unverified_device_is_recorded_but_cannot_receive_room_keys() -> anyhow::Result<()> {
    // CLIENT: Alice downloads Bob's public device bundle from a server-side
    // device directory. The server is not trusted to make E2EE trust decisions,
    // so Alice records the bundle as Unverified first.
    let owner = unique_owner("unverified");
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut trust_store = TrustStore::load(&owner)?;
    trust_store.observe_unverified_expected_bundle(expected_bob, &bob)?;

    assert_eq!(
        trust_store.verification_state_for(expected_bob)?,
        VerificationState::Unverified,
    );

    // CLIENT: Unverified devices are not eligible for room-key sharing under
    // either the compatibility TOFU policy or the stricter verified-only policy.
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected_bob,
            RoomKeySharingPolicy::AllowTofuPinned,
        )
        .is_err());
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected_bob,
            RoomKeySharingPolicy::RequireVerified,
        )
        .is_err());

    cleanup_owner(&owner);
    Ok(())
}

#[test]
fn phase5_tofu_and_verified_policies_are_explicit() -> anyhow::Result<()> {
    let owner = unique_owner("policy");
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut trust_store = TrustStore::load(&owner)?;

    // CLIENT: TOFU pinning promotes the exact observed identity from
    // Unverified/unknown to TofuPinned after signature and expected-identity
    // checks pass.
    trust_store.verify_or_pin_expected_bundle(expected_bob, &bob)?;
    assert_eq!(
        trust_store.verification_state_for(expected_bob)?,
        VerificationState::TofuPinned,
    );

    // CLIENT: Compatibility rooms may allow TOFU-pinned devices, but stricter
    // rooms can require an explicit safety-number/cross-signing verification.
    trust_store.ensure_expected_device_can_receive_room_key_with_policy(
        expected_bob,
        RoomKeySharingPolicy::AllowTofuPinned,
    )?;
    assert!(trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(
            expected_bob,
            RoomKeySharingPolicy::RequireVerified,
        )
        .is_err());

    trust_store.mark_expected_device_verified(expected_bob)?;
    trust_store.ensure_expected_device_can_receive_room_key_with_policy(
        expected_bob,
        RoomKeySharingPolicy::RequireVerified,
    )?;

    cleanup_owner(&owner);
    Ok(())
}

#[test]
fn phase5_terminal_negative_states_cannot_be_silently_reauthorized() -> anyhow::Result<()> {
    let cases = [
        ("terminal-blocked", VerificationState::Blocked),
        ("terminal-revoked", VerificationState::Revoked),
        ("terminal-removed", VerificationState::Removed),
    ];

    for (suffix, target_state) in cases {
        let owner = unique_owner(suffix);
        let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
        let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");
        let mut trust_store = TrustStore::load(&owner)?;

        trust_store.verify_or_pin_expected_bundle(expected_bob, &bob)?;

        match target_state {
            VerificationState::Blocked => trust_store.block_expected_device(expected_bob)?,
            VerificationState::Revoked => trust_store.revoke_expected_device(expected_bob)?,
            VerificationState::Removed => trust_store.remove_expected_device(expected_bob)?,
            _ => unreachable!("test only covers terminal negative states"),
        }

        assert_eq!(
            trust_store.verification_state_for(expected_bob)?,
            target_state
        );
        assert!(trust_store
            .mark_expected_device_verified(expected_bob)
            .is_err());
        assert!(trust_store
            .verify_or_pin_expected_bundle(expected_bob, &bob)
            .is_err());
        assert!(trust_store
            .ensure_expected_device_can_receive_room_key(expected_bob)
            .is_err());

        cleanup_owner(&owner);
    }

    Ok(())
}

#[test]
fn phase5_identity_replacement_is_rejected_even_before_verification() -> anyhow::Result<()> {
    // SERVER ATTACK: the directory returns a different internally valid bundle
    // for the same user/device after Alice has already observed Bob once.
    let owner = unique_owner("replacement");
    let bob_original = sample_bundle("@bob:example.org", "BOB_PHONE");
    let bob_replacement = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    let mut trust_store = TrustStore::load(&owner)?;
    trust_store.observe_unverified_expected_bundle(expected_bob, &bob_original)?;

    assert!(trust_store
        .observe_unverified_expected_bundle(expected_bob, &bob_replacement)
        .is_err());
    assert!(trust_store
        .verify_or_pin_expected_bundle(expected_bob, &bob_replacement)
        .is_err());

    cleanup_owner(&owner);
    Ok(())
}

#[test]
fn phase5_production_wrapper_refuses_to_seal_room_key_for_ineligible_device() -> anyhow::Result<()>
{
    let owner = unique_owner("wrapper");
    let bob = sample_bundle("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");
    let room_key = sample_room_key_payload();
    let e2ee = ProductionE2eeContext::new();
    let mut transport = PqIdentityTransport;
    let mut trust_store = TrustStore::load(&owner)?;

    // CLIENT/SERVER BOUNDARY: observing a server-provided bundle is not enough
    // to share room keys. The E2EE client must promote it to an allowed trust
    // state first.
    trust_store.observe_unverified_expected_bundle(expected_bob, &bob)?;

    assert!(e2ee
        .seal_room_key_for_trusted_device(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut transport,
            &room_key,
            expected_bob,
        )
        .is_err());

    // CLIENT: after explicit verification, production wrapper permits sealing
    // the room key over a PQ-protected transport.
    trust_store.mark_expected_device_verified(expected_bob)?;

    let encrypted = e2ee.seal_room_key_for_trusted_device(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        &room_key,
        expected_bob,
    )?;

    assert_eq!(encrypted.recipient_user_id, "@bob:example.org");
    assert_eq!(encrypted.recipient_device_id, "BOB_PHONE");

    cleanup_owner(&owner);
    Ok(())
}
