//! Phase 6 end-to-end policy tests for room/group-key hardening.
//!
//! These tests deliberately separate CLIENT and SERVER responsibilities:
//!
//! - SERVER: may provide membership/device metadata and relay ciphertext.
//! - CLIENT E2EE: must decide whether to share a room key and must reject stale
//!   room/member epochs, wrong recipients, non-members, revoked devices, and
//!   non-PQ room-key transport.
//!
//! The tests use an in-memory transport and a local trust store so no real chat
//! server is required.

use anyhow::Result;
use pqcrypto_mlkem::mlkem768;
use safe_e2ee_core::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use safe_e2ee_core::mldsa_identity::MLDSAIdentityKeyPair;
use safe_e2ee_core::production::ProductionE2eeContext;
use safe_e2ee_core::room_group_policy::{
    decide_room_key_share, RoomKeyShareContext, RoomKeyShareDecision, RoomKeyWithheldReason,
};
use safe_e2ee_core::room_key_distribution::OneToOneRoomKeyTransport;
use safe_e2ee_core::room_session::RoomOutboundSession;
use safe_e2ee_core::trust_store::{RoomKeySharingPolicy, TrustStore};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use vodozemac::olm::Account;

#[derive(Debug, Clone)]
struct TestTransport {
    pq_protected: bool,
}

impl TestTransport {
    fn pq() -> Self {
        Self { pq_protected: true }
    }

    fn non_pq() -> Self {
        Self {
            pq_protected: false,
        }
    }
}

impl OneToOneRoomKeyTransport for TestTransport {
    fn is_pq_protected(&self) -> bool {
        self.pq_protected
    }

    fn seal_to_device(
        &mut self,
        _recipient_user_id: &str,
        _recipient_device_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        // CLIENT E2EE test transport: identity transform. Real production
        // clients must use an authenticated PQ-protected one-to-one channel.
        Ok(plaintext.to_vec())
    }

    fn open_from_device(
        &mut self,
        _sender_user_id: &str,
        _sender_device_id: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(ciphertext.to_vec())
    }
}

fn sample_device_bundle_for(user_id: &str, device_id: &str) -> DevicePublicBundle {
    let account = Account::new();
    let one_time_account = Account::new();
    let one_time_key = one_time_account.curve25519_key();
    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

    DevicePublicBundle::create(
        user_id,
        device_id,
        &account,
        &mldsa_identity,
        one_time_key,
        &pq_public_key,
    )
    .unwrap()
}

fn unique_owner(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    format!("{}-{}-{}", prefix, std::process::id(), nanos)
}

fn cleanup_owner(owner: &str) {
    let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(owner));
}

fn verified_bob_trust_store(owner: &str) -> TrustStore {
    let mut store = TrustStore::load(owner).unwrap();
    let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    // SERVER: could publish Bob's public bundle.
    // CLIENT E2EE: verifies expected identity and pins/promotes it locally.
    store
        .verify_or_pin_expected_bundle(expected_bob, &bob)
        .unwrap();
    store.mark_expected_device_verified(expected_bob).unwrap();

    store
}

fn sample_room_key() -> safe_e2ee_core::room_session::RoomKeyPayload {
    let outbound =
        RoomOutboundSession::new("!room:example.org", "@alice:example.org", "ALICE_PHONE");

    outbound.room_key_payload()
}

fn valid_context_for(
    room_key: &safe_e2ee_core::room_session::RoomKeyPayload,
) -> RoomKeyShareContext {
    RoomKeyShareContext::from_room_key_payload(
        room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        7,
        7,
        3,
        3,
        true,
    )
}

#[test]
fn client_e2ee_allows_current_epoch_verified_member_over_pq_transport() {
    let owner = unique_owner("phase6-allow");
    let store = verified_bob_trust_store(&owner);
    let e2ee = ProductionE2eeContext::new();
    let mut transport = TestTransport::pq();
    let room_key = sample_room_key();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        7,
        7,
        3,
        3,
        true,
    );

    // CLIENT E2EE: room key is sealed only after trust, membership, epoch, and
    // PQ transport checks pass. SERVER only relays the returned ciphertext.
    let encrypted = e2ee
        .seal_room_key_for_room_epoch(
            &store,
            RoomKeySharingPolicy::RequireVerified,
            &mut transport,
            &room_key,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &context,
        )
        .unwrap();

    assert_eq!(encrypted.room_epoch, 7);
    assert_eq!(encrypted.member_epoch, 3);
    assert_eq!(encrypted.encrypted.room_id, room_key.room_id);
    assert_eq!(encrypted.encrypted.session_id, room_key.session_id);
    assert_eq!(encrypted.encrypted.recipient_user_id, "@bob:example.org");
    assert_eq!(encrypted.encrypted.recipient_device_id, "BOB_PHONE");

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_withholds_room_key_from_non_member_even_if_device_is_verified() {
    let owner = unique_owner("phase6-not-member");
    let store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let mut context = valid_context_for(&room_key);
    context.recipient_is_room_member = false;

    // SERVER: may claim a device exists.
    // CLIENT E2EE: still refuses to share room key when membership says the
    // recipient device is not currently in the room.
    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::NotRoomMember,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_rejects_stale_room_epoch() {
    let owner = unique_owner("phase6-stale-room");
    let store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let mut context = valid_context_for(&room_key);
    context.room_epoch = 6;
    context.current_room_epoch = 7;

    // SERVER: might replay an old encrypted-room-key event.
    // CLIENT E2EE: rejects it because the room epoch is stale.
    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleRoomEpoch,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_rejects_stale_member_epoch() {
    let owner = unique_owner("phase6-stale-member");
    let store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let mut context = valid_context_for(&room_key);
    context.member_epoch = 2;
    context.current_member_epoch = 3;

    // CLIENT E2EE: a removed/re-added device must not receive a key from an old
    // membership epoch.
    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleMemberEpoch,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_rejects_wrong_room_binding() {
    let owner = unique_owner("phase6-wrong-room");
    let store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let mut context = valid_context_for(&room_key);
    context.room_id = "!other-room:example.org".to_owned();

    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongRoom,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_rejects_wrong_recipient_binding() {
    let owner = unique_owner("phase6-wrong-recipient");
    let store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let mut context = valid_context_for(&room_key);
    context.recipient_device_id = "MALLORY_PHONE".to_owned();

    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongRecipient,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn client_e2ee_withholds_room_key_from_revoked_device() {
    let owner = unique_owner("phase6-revoked");
    let mut store = verified_bob_trust_store(&owner);
    let room_key = sample_room_key();
    let context = valid_context_for(&room_key);
    let expected_bob = ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE");

    // CLIENT E2EE: once revoked, the device must not be reauthorized by a stale
    // server response or a fresh room-key share request.
    store.revoke_expected_device(expected_bob).unwrap();

    let decision = decide_room_key_share(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &room_key,
        expected_bob,
        &context,
        true,
    );

    assert_eq!(
        decision,
        RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::TrustStoreRejected,
        }
    );

    cleanup_owner(&owner);
}

#[test]
fn production_wrapper_rejects_non_pq_room_key_transport_before_sealing() {
    let owner = unique_owner("phase6-non-pq");
    let store = verified_bob_trust_store(&owner);
    let e2ee = ProductionE2eeContext::new();
    let mut transport = TestTransport::non_pq();
    let room_key = sample_room_key();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        7,
        7,
        3,
        3,
        true,
    );

    // CLIENT E2EE: room-key transport must be PQ-protected. SERVER routing does
    // not get to downgrade this transport requirement.
    let result = e2ee.seal_room_key_for_room_epoch(
        &store,
        RoomKeySharingPolicy::RequireVerified,
        &mut transport,
        &room_key,
        ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
        &context,
    );

    assert!(result.is_err());

    cleanup_owner(&owner);
}
