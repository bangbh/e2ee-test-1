//! Migration-time downgrade: device hiding by the homeserver vs. room-key recipient policies.

#![cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]

use safe_e2ee_core::mldsa_identity::{verify_detached, MLDSAIdentityKeyPair};
use safe_e2ee_core::room_key_migration_policy::*;
use vodozemac::Ed25519Keypair;

fn dev(u: &str, d: &str, c: DeviceCapability) -> RecipientDevice {
    RecipientDevice {
        user_id: u.into(),
        device_id: d.into(),
        capability: c,
        cross_signed: true,
    }
}

fn honest_room() -> Vec<RecipientDevice> {
    vec![
        dev("@bob", "PHONE", DeviceCapability::Pq),
        dev("@bob", "TABLET", DeviceCapability::LegacyClassical),
        dev("@carol", "PHONE", DeviceCapability::Pq),
        dev("@dave", "PHONE", DeviceCapability::LegacyClassical),
    ]
}

fn hide_pq_of(devs: &[RecipientDevice], victim: &str) -> Vec<RecipientDevice> {
    devs.iter()
        .filter(|d| !(d.user_id == victim && d.capability == DeviceCapability::Pq))
        .cloned()
        .collect()
}

fn pin_with_real_commitment(pins: &mut PqCapabilityPins, user: &str) -> MLDSAIdentityKeyPair {
    let id = MLDSAIdentityKeyPair::new();
    let pk = id.public_key_bytes();
    let msg = pq_capability_commitment_message(user, &pk);
    let sig = id.sign(&msg);
    verify_detached(&pk, &msg, &sig).expect("commitment verifies");
    pins.pin_verified(user, &pk).expect("pin");
    id
}

#[test]
fn honest_server_user_fallback_never_sends_classical_to_pq_users() {
    let p = plan_room_key_recipients(
        RoomKeyMigrationPolicy::UserFallback,
        &honest_room(),
        &PqCapabilityPins::new(),
    );
    assert_eq!(
        p.classical,
        vec![("@dave".to_string(), "PHONE".to_string())]
    );
}

#[test]
fn hiding_pq_device_downgrades_user_fallback_silently() {
    let devs = hide_pq_of(&honest_room(), "@bob");
    let p = plan_room_key_recipients(
        RoomKeyMigrationPolicy::UserFallback,
        &devs,
        &PqCapabilityPins::new(),
    );
    assert!(p
        .classical
        .contains(&("@bob".to_string(), "TABLET".to_string())));
    assert!(
        p.alerts.is_empty(),
        "user_fallback cannot notice the downgrade"
    );
}

#[test]
fn sticky_blocks_and_reports_downgrade_for_pinned_user() {
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let devs = hide_pq_of(&honest_room(), "@bob");
    let p = plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &devs, &pins);
    assert!(!p.classical.iter().any(|(u, _)| u == "@bob"));
    assert!(p
        .withheld
        .contains(&("@bob".to_string(), "TABLET".to_string())));
    assert!(p.alerts.contains(&MigrationAlert::PqCapabilityWithdrawn {
        user_id: "@bob".into()
    }));
    // Not-yet-upgraded users keep working exactly as with user_fallback.
    assert!(p
        .classical
        .contains(&("@dave".to_string(), "PHONE".to_string())));
}

#[test]
fn sticky_equals_user_fallback_for_unpinned_users() {
    let devs = hide_pq_of(&honest_room(), "@bob");
    let a = plan_room_key_recipients(
        RoomKeyMigrationPolicy::StickyPq,
        &devs,
        &PqCapabilityPins::new(),
    );
    let b = plan_room_key_recipients(
        RoomKeyMigrationPolicy::UserFallback,
        &devs,
        &PqCapabilityPins::new(),
    );
    assert_eq!(a.classical, b.classical);
}

#[test]
fn injected_unsigned_device_is_ignored_by_every_policy() {
    let mut devs = honest_room();
    devs.push(RecipientDevice {
        user_id: "@carol".into(),
        device_id: "EVIL".into(),
        capability: DeviceCapability::LegacyClassical,
        cross_signed: false,
    });
    for policy in [
        RoomKeyMigrationPolicy::StrictPq,
        RoomKeyMigrationPolicy::UserFallback,
        RoomKeyMigrationPolicy::StickyPq,
    ] {
        let p = plan_room_key_recipients(policy, &devs, &PqCapabilityPins::new());
        assert!(!p.classical.iter().any(|(_, d)| d == "EVIL"));
        assert!(!p.pq.iter().any(|(_, d)| d == "EVIL"));
    }
}

#[test]
fn strict_never_plans_classical_even_under_attack() {
    let devs = hide_pq_of(&honest_room(), "@bob");
    let p = plan_room_key_recipients(
        RoomKeyMigrationPolicy::StrictPq,
        &devs,
        &PqCapabilityPins::new(),
    );
    assert!(p.classical.is_empty());
}

#[test]
fn pin_key_change_is_rejected() {
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let other = MLDSAIdentityKeyPair::new();
    assert!(pins
        .pin_verified("@bob", &other.public_key_bytes())
        .is_err());
}

#[test]
fn forged_commitment_fails_verification() {
    let id = MLDSAIdentityKeyPair::new();
    let pk = id.public_key_bytes();
    let sig = id.sign(&pq_capability_commitment_message("@bob", &pk));
    assert!(verify_detached(
        &pk,
        &pq_capability_commitment_message("@mallory", &pk),
        &sig
    )
    .is_err());
}

#[test]
fn bound_commitment_accepts_trusted_master_and_rejects_forgery() {
    let master = Ed25519Keypair::new();
    let pq = MLDSAIdentityKeyPair::new();
    let pk = pq.public_key_bytes();
    let msg = pq_capability_commitment_message("@bob", &pk);
    let (pq_sig, m_sig) = (pq.sign(&msg), master.sign(&msg));
    let trusted = master.public_key();
    verify_bound_commitment(
        "@bob",
        &pk,
        &pq_sig,
        &master.public_key(),
        &m_sig,
        Some(&trusted),
    )
    .expect("genuine");

    // Server substitutes a commitment made entirely from attacker keys.
    let evil_master = Ed25519Keypair::new();
    let evil_pq = MLDSAIdentityKeyPair::new();
    let evil_pk = evil_pq.public_key_bytes();
    let evil_msg = pq_capability_commitment_message("@bob", &evil_pk);
    assert!(verify_bound_commitment(
        "@bob",
        &evil_pk,
        &evil_pq.sign(&evil_msg),
        &evil_master.public_key(),
        &evil_master.sign(&evil_msg),
        Some(&trusted)
    )
    .is_err());
    // No trusted master yet: rejected rather than trusted on first use.
    assert!(
        verify_bound_commitment("@bob", &pk, &pq_sig, &master.public_key(), &m_sig, None).is_err()
    );
}

// ---------------- v6: authenticated gate, tombstones, verified identity change ----------------

use anyhow::Result;
use safe_e2ee_core::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use safe_e2ee_core::e2ee_policy::E2eePolicy;
use safe_e2ee_core::pq::PQKeyPair;
use safe_e2ee_core::room_key_distribution::OneToOneRoomKeyTransport;
use safe_e2ee_core::room_session::{RoomKeyPayload, RoomOutboundSession};
use safe_e2ee_core::trust_store::{RoomKeySharingPolicy, TrustStore};
use vodozemac::olm::Account;

struct Probe {
    pq: bool,
    sealed: Vec<(String, String)>,
}
impl OneToOneRoomKeyTransport for Probe {
    fn is_pq_protected(&self) -> bool {
        self.pq
    }
    fn seal_to_device(&mut self, u: &str, d: &str, pt: &[u8]) -> Result<Vec<u8>> {
        self.sealed.push((u.into(), d.into()));
        Ok(pt.to_vec())
    }
    fn open_from_device(&mut self, _: &str, _: &str, ct: &[u8]) -> Result<Vec<u8>> {
        Ok(ct.to_vec())
    }
}

/// A device with its secrets, recorded in a trust store.
struct Dev {
    user: String,
    id: String,
    account: Account,
    mldsa: MLDSAIdentityKeyPair,
}
impl Dev {
    fn new(user: &str, id: &str) -> Self {
        Dev {
            user: user.into(),
            id: id.into(),
            account: Account::new(),
            mldsa: MLDSAIdentityKeyPair::new(),
        }
    }
    fn bundle(&mut self) -> DevicePublicBundle {
        self.account.generate_one_time_keys(1);
        let otk = *self.account.one_time_keys().values().next().unwrap();
        DevicePublicBundle::create(
            &self.user,
            &self.id,
            &self.account,
            &self.mldsa,
            otk,
            &PQKeyPair::new().pk,
        )
        .unwrap()
    }
    fn expected(&self) -> ExpectedDeviceIdentity<'_> {
        ExpectedDeviceIdentity::new(&self.user, &self.id)
    }
}

struct World {
    owner: String,
    trust: TrustStore,
    alice: Dev,
    laptop: Dev,
    bob_phone: Dev,
    bob_tablet: Dev,
}
impl World {
    fn new(tag: &str) -> Self {
        let owner = format!(
            "research-v6-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut trust = TrustStore::load(&owner).unwrap();
        let mut alice = Dev::new("@alice", "ALICE");
        let mut laptop = Dev::new("@alice", "LAPTOP");
        let mut bob_phone = Dev::new("@bob", "PHONE");
        let mut bob_tablet = Dev::new("@bob", "TABLET");
        for d in [&mut alice, &mut laptop, &mut bob_phone, &mut bob_tablet] {
            let b = d.bundle();
            trust
                .verify_or_pin_expected_bundle(d.expected(), &b)
                .unwrap();
        }
        World {
            owner,
            trust,
            alice,
            laptop,
            bob_phone,
            bob_tablet,
        }
    }
    fn sender(&self) -> LocalSenderIdentity {
        LocalSenderIdentity::prove(
            &self.trust,
            "@alice",
            "ALICE",
            &self.alice.account,
            &self.alice.mldsa,
        )
        .unwrap()
    }
}
impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(
            std::path::PathBuf::from("test_key_material").join(&self.owner),
        );
    }
}

fn members() -> Vec<String> {
    ["@alice", "@bob", "@carol", "@dave"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn migration_profile() -> E2eePolicy {
    E2eePolicy {
        require_pq_room_key_transport: false,
        ..E2eePolicy::production()
    }
}
fn room_key() -> RoomKeyPayload {
    RoomOutboundSession::new("!r", "@alice", "ALICE").room_key_payload()
}
fn take(shares: &mut AuthorizedShares, u: &str, d: &str) -> Option<ShareAuthorization> {
    let i = shares
        .authorizations
        .iter()
        .position(|a| a.user_id() == u && a.device_id() == d)?;
    Some(shares.authorizations.remove(i))
}
fn no_classical_to(a: &AuthorizedShares, u: &str) -> bool {
    a.authorizations
        .iter()
        .all(|x| !(x.user_id() == u && x.channel() == ShareChannel::Classical))
}

#[test]
fn every_share_path_respects_pins() {
    let w = World::new("paths");
    let sender = w.sender();
    let rk = room_key();
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    pin_with_real_commitment(&mut pins, "@alice");
    let attacked = hide_pq_of(&honest_room(), "@bob");
    for path in [
        RoomKeySharePath::InitialDistribution,
        RoomKeySharePath::Reshare,
    ] {
        let a = authorize_room_key_share(
            &sender,
            &path,
            &rk,
            RoomKeyMigrationPolicy::StickyPq,
            &members(),
            &attacked,
            &pins,
        )
        .unwrap();
        assert!(no_classical_to(&a, "@bob"));
        assert!(a
            .alerts
            .iter()
            .any(|x| matches!(x, MigrationAlert::PqCapabilityWithdrawn { .. })));
        assert!(
            !a.alerts
                .contains(&MigrationAlert::PinnedMemberWithoutDevices {
                    user_id: "@alice".into()
                }),
            "sender without other devices is not an attack"
        );
    }
    // Forward to Alice's own legacy laptop.
    let laptop = vec![dev("@alice", "LAPTOP", DeviceCapability::LegacyClassical)];
    let fwd = RoomKeySharePath::ForwardToOwnDevice {
        trust: &w.trust,
        trust_policy: RoomKeySharingPolicy::AllowTofuPinned,
    };
    let a = authorize_room_key_share(
        &sender,
        &fwd,
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &laptop,
        &pins,
    )
    .unwrap();
    assert!(a.authorizations.is_empty());
    assert_eq!(
        a.alerts,
        vec![MigrationAlert::PqCapabilityWithdrawn {
            user_id: "@alice".into()
        }]
    );
    // Key request from Bob's legacy tablet, authenticated.
    let req = KeyRequest::sign(
        &rk.room_id,
        &rk.session_id,
        "@bob",
        "TABLET",
        "req-1",
        &w.bob_tablet.mldsa,
    );
    let auth = authenticate_key_request(
        &w.trust,
        RoomKeySharingPolicy::AllowTofuPinned,
        &req,
        &w.bob_tablet.mldsa.public_key_bytes(),
    )
    .unwrap();
    let tablet = vec![dev("@bob", "TABLET", DeviceCapability::LegacyClassical)];
    let a = authorize_room_key_share(
        &sender,
        &RoomKeySharePath::KeyRequestResponse(&auth),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &tablet,
        &pins,
    )
    .unwrap();
    assert!(a.authorizations.is_empty());
    assert_eq!(
        a.alerts,
        vec![MigrationAlert::PqCapabilityWithdrawn {
            user_id: "@bob".into()
        }]
    );
    // Under user fallback the same key-request answer would go out classically (the leak sticky prevents).
    let a = authorize_room_key_share(
        &sender,
        &RoomKeySharePath::KeyRequestResponse(&auth),
        &rk,
        RoomKeyMigrationPolicy::UserFallback,
        &members(),
        &tablet,
        &PqCapabilityPins::new(),
    )
    .unwrap();
    assert_eq!(a.authorizations.len(), 1);
    assert_eq!(a.authorizations[0].channel(), ShareChannel::Classical);
}

#[test]
fn sender_identity_must_be_proven_and_match_the_room_key() {
    let w = World::new("sender");
    // Wrong secrets for Alice's device record.
    let stranger = Dev::new("@alice", "ALICE");
    assert!(LocalSenderIdentity::prove(
        &w.trust,
        "@alice",
        "ALICE",
        &stranger.account,
        &stranger.mldsa
    )
    .is_err());
    // Bob's keys cannot be presented as Alice's device.
    assert!(LocalSenderIdentity::prove(
        &w.trust,
        "@alice",
        "ALICE",
        &w.bob_phone.account,
        &w.bob_phone.mldsa
    )
    .is_err());
    // A room key of another sender cannot be authorized under Alice's identity.
    let other = RoomOutboundSession::new("!r", "@mallory", "M").room_key_payload();
    let e = authorize_room_key_share(
        &w.sender(),
        &RoomKeySharePath::InitialDistribution,
        &other,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &honest_room(),
        &PqCapabilityPins::new(),
    )
    .unwrap_err();
    assert!(e.to_string().contains("not to the local sender"), "{e}");
}

fn fwd(t: &TrustStore, pol: RoomKeySharingPolicy) -> RoomKeySharePath<'_> {
    RoomKeySharePath::ForwardToOwnDevice {
        trust: t,
        trust_policy: pol,
    }
}

#[test]
fn forward_is_bound_to_the_proven_user_and_the_trust_store() {
    let mut w = World::new("forward");
    let sender = w.sender();
    let rk = room_key();
    let pins = PqCapabilityPins::new();
    let pol = RoomKeySharingPolicy::AllowTofuPinned;
    // Another user's device.
    let e = authorize_room_key_share(
        &sender,
        &fwd(&w.trust, pol),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &[dev("@bob", "TABLET", DeviceCapability::LegacyClassical)],
        &pins,
    )
    .unwrap_err();
    assert!(e.to_string().contains("not a device of @alice"), "{e}");
    // A device the trust store does not know (injected by the server).
    let e = authorize_room_key_share(
        &sender,
        &fwd(&w.trust, pol),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &[dev("@alice", "EVIL", DeviceCapability::LegacyClassical)],
        &pins,
    )
    .unwrap_err();
    assert!(e.to_string().contains("unknown device"), "{e}");
    // A blocked own device.
    w.trust
        .block_expected_device(ExpectedDeviceIdentity::new("@alice", "LAPTOP"))
        .unwrap();
    let e = authorize_room_key_share(
        &sender,
        &fwd(&w.trust, pol),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &[dev("@alice", "LAPTOP", DeviceCapability::Pq)],
        &pins,
    )
    .unwrap_err();
    assert!(e.to_string().contains("trust state"), "{e}");
    let _ = &w.laptop;
}

#[test]
fn key_requests_must_be_signed_by_the_recorded_device_key() {
    let w = World::new("request");
    let sender = w.sender();
    let rk = room_key();
    let pol = RoomKeySharingPolicy::AllowTofuPinned;
    // Signed by an attacker key, presented with the attacker key: key does not match the record.
    let attacker = MLDSAIdentityKeyPair::new();
    let req = KeyRequest::sign(
        &rk.room_id,
        &rk.session_id,
        "@bob",
        "TABLET",
        "r",
        &attacker,
    );
    assert!(authenticate_key_request(&w.trust, pol, &req, &attacker.public_key_bytes()).is_err());
    // Signed by an attacker key, presented with the real key: signature fails.
    assert!(
        authenticate_key_request(&w.trust, pol, &req, &w.bob_tablet.mldsa.public_key_bytes())
            .is_err()
    );
    // Tampered field after signing.
    let mut req = KeyRequest::sign(
        &rk.room_id,
        &rk.session_id,
        "@bob",
        "TABLET",
        "r",
        &w.bob_tablet.mldsa,
    );
    req.requester_device_id = "PHONE".into();
    assert!(
        authenticate_key_request(&w.trust, pol, &req, &w.bob_phone.mldsa.public_key_bytes())
            .is_err()
    );
    // A valid request for another session cannot be used for this room key.
    let req = KeyRequest::sign(
        &rk.room_id,
        "other-session",
        "@bob",
        "TABLET",
        "r",
        &w.bob_tablet.mldsa,
    );
    let auth =
        authenticate_key_request(&w.trust, pol, &req, &w.bob_tablet.mldsa.public_key_bytes())
            .unwrap();
    let e = authorize_room_key_share(
        &sender,
        &RoomKeySharePath::KeyRequestResponse(&auth),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &[dev("@bob", "TABLET", DeviceCapability::LegacyClassical)],
        &PqCapabilityPins::new(),
    )
    .unwrap_err();
    assert!(e.to_string().contains("another room session"), "{e}");
    // The answer may name only the requesting device.
    let req = KeyRequest::sign(
        &rk.room_id,
        &rk.session_id,
        "@bob",
        "TABLET",
        "r",
        &w.bob_tablet.mldsa,
    );
    let auth =
        authenticate_key_request(&w.trust, pol, &req, &w.bob_tablet.mldsa.public_key_bytes())
            .unwrap();
    assert!(authorize_room_key_share(
        &sender,
        &RoomKeySharePath::KeyRequestResponse(&auth),
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &honest_room(),
        &PqCapabilityPins::new()
    )
    .is_err());
}

#[test]
fn gate_refuses_shares_that_bypass_the_decision() {
    let w = World::new("gate");
    let sender = w.sender();
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let rk = room_key();
    let attacked = hide_pq_of(&honest_room(), "@bob");
    let mut a = authorize_room_key_share(
        &sender,
        &RoomKeySharePath::InitialDistribution,
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &attacked,
        &pins,
    )
    .unwrap();
    assert!(take(&mut a, "@bob", "TABLET").is_none());
    let mut classical = Probe {
        pq: false,
        sealed: vec![],
    };
    let carol = take(&mut a, "@carol", "PHONE").unwrap();
    assert!(seal_authorized_room_key_share(
        carol,
        migration_profile(),
        &mut classical,
        &rk,
        "@bob",
        "TABLET"
    )
    .unwrap_err()
    .to_string()
    .contains("authorization is for"));
    let mut a2 = authorize_room_key_share(
        &sender,
        &RoomKeySharePath::Reshare,
        &rk,
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &attacked,
        &pins,
    )
    .unwrap();
    let carol = take(&mut a2, "@carol", "PHONE").unwrap();
    assert!(seal_authorized_room_key_share(
        carol,
        migration_profile(),
        &mut classical,
        &rk,
        "@carol",
        "PHONE"
    )
    .unwrap_err()
    .to_string()
    .contains("classical transport"));
    let dave = take(&mut a, "@dave", "PHONE").unwrap();
    assert!(seal_authorized_room_key_share(
        dave,
        migration_profile(),
        &mut classical,
        &room_key(),
        "@dave",
        "PHONE"
    )
    .unwrap_err()
    .to_string()
    .contains("another room session"));
    assert!(classical.sealed.is_empty());
}

#[test]
fn production_policy_rejects_even_authorized_classical_shares() {
    let w = World::new("prod");
    let rk = room_key();
    let mut a = authorize_room_key_share(
        &w.sender(),
        &RoomKeySharePath::InitialDistribution,
        &rk,
        RoomKeyMigrationPolicy::UserFallback,
        &members(),
        &honest_room(),
        &PqCapabilityPins::new(),
    )
    .unwrap();
    let dave = take(&mut a, "@dave", "PHONE").unwrap();
    let mut classical = Probe {
        pq: false,
        sealed: vec![],
    };
    assert!(seal_authorized_room_key_share(
        dave,
        E2eePolicy::production(),
        &mut classical,
        &rk,
        "@dave",
        "PHONE"
    )
    .is_err());
    assert!(classical.sealed.is_empty());
    let carol = take(&mut a, "@carol", "PHONE").unwrap();
    let mut pq = Probe {
        pq: true,
        sealed: vec![],
    };
    seal_authorized_room_key_share(
        carol,
        E2eePolicy::production(),
        &mut pq,
        &rk,
        "@carol",
        "PHONE",
    )
    .unwrap();
}

#[test]
fn hiding_all_devices_of_a_pinned_member_is_reported() {
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let all_hidden: Vec<RecipientDevice> = honest_room()
        .into_iter()
        .filter(|d| d.user_id != "@bob")
        .collect();
    assert!(
        plan_room_key_recipients(RoomKeyMigrationPolicy::StickyPq, &all_hidden, &pins)
            .alerts
            .is_empty()
    );
    let p = plan_room_key_recipients_for_members(
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &all_hidden,
        &pins,
    );
    assert!(p
        .alerts
        .contains(&MigrationAlert::PinnedMemberWithoutDevices {
            user_id: "@bob".into()
        }));
    let p = plan_room_key_recipients_for_members(
        RoomKeyMigrationPolicy::StickyPq,
        &members(),
        &hide_pq_of(&honest_room(), "@bob"),
        &pins,
    );
    assert!(p.alerts.contains(&MigrationAlert::PqCapabilityWithdrawn {
        user_id: "@bob".into()
    }));
}

#[test]
fn devices_of_non_members_are_ignored() {
    let mut devs = honest_room();
    devs.push(dev("@mallory", "X", DeviceCapability::LegacyClassical));
    let p = plan_room_key_recipients_for_members(
        RoomKeyMigrationPolicy::UserFallback,
        &members(),
        &devs,
        &PqCapabilityPins::new(),
    );
    assert!(p.classical.iter().all(|d| d.0 != "@mallory"));
    assert!(p
        .alerts
        .iter()
        .any(|a| matches!(a, MigrationAlert::NonMemberDeviceIgnored { .. })));
}

const K: [u8; 32] = [7u8; 32];

fn sync(from: &mut PinSyncState, to: &mut PinSyncState) -> PinImport {
    let blob = from.export_encrypted(&K).unwrap();
    to.import_encrypted(&K, &blob).unwrap()
}

fn signed_reset(pins: &mut PqCapabilityPins, user: &str, master: &Ed25519Keypair) {
    let e = pins.entry(user).unwrap().clone();
    let key = match e.state {
        PinState::Pinned(k) => k,
        _ => panic!("not pinned"),
    };
    pins.pin_master_first_use(user, &master.public_key())
        .unwrap();
    let sig = master.sign(&pq_capability_reset_message(user, &key, e.version));
    pins.reset_user_signed(user, &sig)
        .unwrap();
}

#[test]
fn reset_is_not_resurrected_by_any_sync_order() {
    let master = Ed25519Keypair::new();
    let bob_k1 = MLDSAIdentityKeyPair::new().public_key_bytes();
    // All six orders in which A1 resets, A1 syncs to A2 and A2 syncs to A1 can interleave.
    let ops = ["reset", "a1_to_a2", "a2_to_a1"];
    let perms = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for p in perms {
        let mut a1 = PinSyncState::new();
        let mut a2 = PinSyncState::new();
        a1.pins.pin_verified("@bob", &bob_k1).unwrap();
        a2.pins.pin_verified("@bob", &bob_k1).unwrap();
        for i in p {
            match ops[i] {
                "reset" => signed_reset(&mut a1.pins, "@bob", &master),
                "a1_to_a2" => {
                    sync(&mut a1, &mut a2);
                }
                _ => {
                    sync(&mut a2, &mut a1);
                }
            }
        }
        // Final exchange, then both must agree, and A1's reset must hold.
        sync(&mut a1, &mut a2);
        sync(&mut a2, &mut a1);
        assert!(
            !a1.pins.is_pinned("@bob"),
            "order {p:?}: reset resurrected on A1"
        );
        assert!(
            !a2.pins.is_pinned("@bob"),
            "order {p:?}: reset not propagated to A2"
        );
        assert_eq!(a1.pins.entry("@bob"), a2.pins.entry("@bob"));
    }
}

#[test]
fn repin_after_reset_converges_and_old_reset_cannot_be_replayed() {
    let master = Ed25519Keypair::new();
    let k1 = MLDSAIdentityKeyPair::new().public_key_bytes();
    let k2 = MLDSAIdentityKeyPair::new().public_key_bytes();
    let mut a1 = PinSyncState::new();
    let mut a2 = PinSyncState::new();
    a1.pins.pin_verified("@bob", &k1).unwrap();
    a2.pins.pin_verified("@bob", &k1).unwrap();
    a1.pins
        .pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    let old_sig = master.sign(&pq_capability_reset_message("@bob", &k1, 1));
    a1.pins
        .reset_user_signed("@bob", &old_sig)
        .unwrap();
    assert!(
        a1.pins.pin_verified("@bob", &k1).is_err(),
        "withdrawn key must not be re-pinned (replayed commitment)"
    );
    a1.pins.pin_verified("@bob", &k2).unwrap(); // Bob upgrades again with a new key: version 3
                                                // A2, still at version 1, receives A1's state; and A1 receives A2's stale state.
    let stale = a2.export_encrypted(&K).unwrap();
    sync(&mut a1, &mut a2);
    a1.import_encrypted(&K, &stale).unwrap();
    assert_eq!(a1.pins.pinned_key("@bob"), Some(k2.as_slice()));
    assert_eq!(a2.pins.pinned_key("@bob"), Some(k2.as_slice()));
    // The reset signed for version 1 cannot remove the version-3 pin.
    assert!(a1
        .pins
        .reset_user_signed("@bob", &old_sig)
        .is_err());
    assert!(a1.pins.is_pinned("@bob"));
}

#[test]
fn concurrent_conflicting_entries_converge_and_are_reported() {
    let master = Ed25519Keypair::new();
    let k1 = MLDSAIdentityKeyPair::new().public_key_bytes();
    let mut a1 = PinSyncState::new();
    let mut a2 = PinSyncState::new();
    a1.pins.pin_verified("@bob", &k1).unwrap();
    a2.pins.pin_verified("@bob", &k1).unwrap();
    // Both devices reset concurrently, then each re-pins a different key at the same version.
    signed_reset(&mut a1.pins, "@bob", &master);
    signed_reset(&mut a2.pins, "@bob", &master);
    a1.pins
        .pin_verified("@bob", &MLDSAIdentityKeyPair::new().public_key_bytes())
        .unwrap();
    a2.pins
        .pin_verified("@bob", &MLDSAIdentityKeyPair::new().public_key_bytes())
        .unwrap();
    let b1 = a1.export_encrypted(&K).unwrap();
    let b2 = a2.export_encrypted(&K).unwrap();
    let i2 = a2.import_encrypted(&K, &b1).unwrap();
    let i1 = a1.import_encrypted(&K, &b2).unwrap();
    assert_eq!(i1.conflicts.len(), 1);
    assert_eq!(i2.conflicts.len(), 1);
    assert_eq!(
        a1.pins.entry("@bob"),
        a2.pins.entry("@bob"),
        "devices must converge"
    );
    assert!(a1.pins.is_pinned("@bob"), "a conflict never unpins");
}

#[test]
fn stale_or_tampered_stores_never_remove_pins_and_state_survives_restart() {
    let k = MLDSAIdentityKeyPair::new().public_key_bytes();
    let mut a1 = PinSyncState::new();
    let gen1 = a1.export_encrypted(&K).unwrap(); // empty store
    a1.pins.pin_verified("@bob", &k).unwrap();
    let gen2 = a1.export_encrypted(&K).unwrap();
    let mut a2 = PinSyncState::new();
    a2.import_encrypted(&K, &gen2).unwrap();
    let mut a2 = PinSyncState::from_local_record(&a2.to_local_record()).unwrap();
    assert_eq!(a2.max_seen_generation(), 2);
    let r = a2.import_encrypted(&K, &gen1).unwrap();
    assert!(r.stale);
    assert!(a2.pins.is_pinned("@bob"));
    let mut tampered = gen2.clone();
    tampered.ciphertext[0] ^= 1;
    assert!(a2
        .import_encrypted(&K, &tampered)
        .unwrap_err()
        .to_string()
        .contains("authentication"));
    let mut relabeled = gen1.clone();
    relabeled.generation = 9;
    assert!(a2.import_encrypted(&K, &relabeled).is_err());
    assert!(!gen2.ciphertext.windows(4).any(|w| w == b"@bob"));
}

fn id_msg(
    ed: &vodozemac::Ed25519PublicKey,
    old: &Ed25519Keypair,
    new: &vodozemac::Ed25519PublicKey,
) -> Vec<u8> {
    identity_change_message(
        "@bob",
        "TABLET",
        &ed.to_base64(),
        &old.public_key().to_base64(),
        &new.to_base64(),
    )
}

#[test]
fn identity_change_requires_an_out_of_band_verified_device() {
    let mut w = World::new("identity");
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let old_master = Ed25519Keypair::new();
    let new_master = Ed25519Keypair::new();
    let tablet_ed = w.bob_tablet.account.ed25519_key();
    let msg = id_msg(&tablet_ed, &old_master, &new_master.public_key());
    let dev_sig = w.bob_tablet.account.sign(&msg);
    let sig = new_master.sign(&msg);
    // No master recorded yet: there is nothing to change from.
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &new_master.public_key(),
            &dev_sig,
            &sig
        )
        .is_err());
    pins.pin_master_first_use("@bob", &old_master.public_key())
        .unwrap();
    // The tablet is only TOFU-pinned: rejected.
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &new_master.public_key(),
            &dev_sig,
            &sig
        )
        .is_err());
    w.trust
        .mark_expected_device_verified(ExpectedDeviceIdentity::new("@bob", "TABLET"))
        .unwrap();
    // A new master without proof of possession: rejected.
    let attacker = Ed25519Keypair::new();
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &attacker.public_key(),
            &dev_sig,
            &sig
        )
        .is_err());
    // A device key other than the recorded one: rejected.
    let fake = Account::new();
    let fake_ed = fake.ed25519_key();
    let fmsg = id_msg(&fake_ed, &old_master, &new_master.public_key());
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &fake_ed,
            &new_master.public_key(),
            &fake.sign(&fmsg),
            &new_master.sign(&fmsg)
        )
        .is_err());
    // A device authorization for a different transition (other old master): rejected.
    let other_old = Ed25519Keypair::new();
    let omsg = id_msg(&tablet_ed, &other_old, &new_master.public_key());
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &new_master.public_key(),
            &w.bob_tablet.account.sign(&omsg),
            &new_master.sign(&omsg)
        )
        .is_err());
    let change = pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &new_master.public_key(),
            &dev_sig,
            &sig,
        )
        .unwrap();
    pins.apply_identity_change(change).unwrap();
    assert!(!pins.is_pinned("@bob"));
    assert_eq!(pins.trusted_master("@bob"), Some(new_master.public_key()));
    assert!(matches!(
        pins.entry("@bob").unwrap().state,
        PinState::Reset {
            reason: ResetReason::IdentityChange,
            ..
        }
    ));
}

#[test]
fn identity_change_rejects_self_signed_attacker_master() {
    // Regression for the v11 flaw: an attacker (e.g. a malicious homeserver) knows only public data
    // -- the verified device's id and Ed25519 key -- and signs everything with a master key of its
    // own. It must be rejected, and the floor must stay.
    let mut w = World::new("identity_attacker");
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    w.trust
        .mark_expected_device_verified(ExpectedDeviceIdentity::new("@bob", "TABLET"))
        .unwrap();
    let old_master = Ed25519Keypair::new();
    pins.pin_master_first_use("@bob", &old_master.public_key())
        .unwrap();
    let attacker = Ed25519Keypair::new();
    let tablet_ed = w.bob_tablet.account.ed25519_key();
    let msg = id_msg(&tablet_ed, &old_master, &attacker.public_key());
    let self_sig = attacker.sign(&msg);
    let r = pins.verify_identity_change(
        &w.trust,
        "@bob",
        "TABLET",
        &tablet_ed,
        &attacker.public_key(),
        &self_sig,
        &self_sig,
    );
    assert!(r
        .unwrap_err()
        .to_string()
        .contains("verified device did not authorize"));
    let phone_sig = w.bob_phone.account.sign(&msg);
    assert!(pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &attacker.public_key(),
            &phone_sig,
            &self_sig
        )
        .is_err());
    assert!(pins.is_pinned("@bob"));
    assert_eq!(pins.trusted_master("@bob"), Some(old_master.public_key()));
}

#[test]
fn identity_change_authorization_is_single_use_and_bound_to_the_state() {
    // v13 review, issue A: an authorization must not be reusable, nor applicable after the
    // master record or the pin entry has changed.
    let mut w = World::new("identity_reuse");
    w.trust
        .mark_expected_device_verified(ExpectedDeviceIdentity::new("@bob", "TABLET"))
        .unwrap();
    let tablet_ed = w.bob_tablet.account.ed25519_key();
    let m1 = Ed25519Keypair::new();
    let m2 = Ed25519Keypair::new();
    let mut pins = PqCapabilityPins::new();
    pins.pin_master_first_use("@bob", &m1.public_key()).unwrap();
    pin_with_real_commitment(&mut pins, "@bob");
    let msg = id_msg(&tablet_ed, &m1, &m2.public_key());
    let (d, n) = (w.bob_tablet.account.sign(&msg), m2.sign(&msg));
    let a1 = pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &m2.public_key(),
            &d,
            &n,
        )
        .unwrap();
    let a2 = pins
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &m2.public_key(),
            &d,
            &n,
        )
        .unwrap();
    // The pin changes after the authorization was issued (Bob re-upgrades): stale.
    let mut later = pins.clone();
    let k = later.pinned_key("@bob").unwrap().to_vec();
    later
        .reset_user_signed(
            "@bob",
            &m1.sign(&pq_capability_reset_message("@bob", &k, 1)),
        )
        .unwrap();
    later
        .pin_verified("@bob", &MLDSAIdentityKeyPair::new().public_key_bytes())
        .unwrap();
    let a3 = later
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &m2.public_key(),
            &d,
            &n,
        )
        .unwrap();
    assert!(
        later.apply_identity_change(a1).is_err(),
        "authorization issued for an older pin"
    );
    assert!(later.is_pinned("@bob"));
    later.apply_identity_change(a3).unwrap();
    // On the original state, the first application succeeds and a second authorization for the
    // same transition is refused afterwards (`apply_identity_change` consumes it by value, and
    // the state it names is gone).
    let mut fresh = pins.clone();
    let a4 = fresh
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &m2.public_key(),
            &d,
            &n,
        )
        .unwrap();
    fresh.apply_identity_change(a4).unwrap();
    assert!(
        fresh.apply_identity_change(a2).is_err(),
        "second use of an authorization"
    );
    // Once applied, the transition old -> new can no longer be verified (old is no longer recorded).
    assert!(fresh
        .verify_identity_change(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &m2.public_key(),
            &d,
            &n
        )
        .is_err());
}

#[test]
fn master_signed_inputs_are_checked_only_against_the_stored_master() {
    // v13 review, issue B: no API takes the "trusted" master from the caller any more.
    let mut w = World::new("stored_master");
    let master = Ed25519Keypair::new();
    let attacker = Ed25519Keypair::new();
    let mut pins = PqCapabilityPins::new();
    // First use records the master; a different key afterwards needs a verified identity change.
    pins.pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    assert!(pins
        .pin_master_first_use("@bob", &attacker.public_key())
        .is_err());
    // A verified device can vouch for the recorded master (upgrading it to verified), but not for
    // a different one.
    let tablet_ed = w.bob_tablet.account.ed25519_key();
    let att = |k: &vodozemac::Ed25519PublicKey| {
        master_attestation_message("@bob", "TABLET", &tablet_ed.to_base64(), &k.to_base64())
    };
    let sig_m = w.bob_tablet.account.sign(&att(&master.public_key()));
    assert!(
        pins.pin_master_verified(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &master.public_key(),
            &sig_m
        )
        .is_err(),
        "tablet only TOFU-pinned"
    );
    w.trust
        .mark_expected_device_verified(ExpectedDeviceIdentity::new("@bob", "TABLET"))
        .unwrap();
    let sig_a = w.bob_tablet.account.sign(&att(&attacker.public_key()));
    assert!(pins
        .pin_master_verified(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &attacker.public_key(),
            &sig_a
        )
        .is_err());
    assert!(
        pins.pin_master_verified(
            &w.trust,
            "@bob",
            "TABLET",
            &tablet_ed,
            &master.public_key(),
            &attacker.sign(&att(&master.public_key()))
        )
        .is_err(),
        "attestation must come from the device key"
    );
    pins.pin_master_verified(
        &w.trust,
        "@bob",
        "TABLET",
        &tablet_ed,
        &master.public_key(),
        &sig_m,
    )
    .unwrap();
    assert!(pins.master_record("@bob").unwrap().verified);
    // Floors, resets and commitments signed by the attacker fail; by the stored master succeed.
    let c1 = pq_floor_claim_message("@bob", 1);
    assert!(pins
        .pin_floor_from_master_claim("@bob", 1, &attacker.public_key(), &attacker.sign(&c1))
        .is_err());
    pins.pin_floor_from_master_claim("@bob", 1, &master.public_key(), &master.sign(&c1))
        .unwrap();
    let k = pins.pinned_key("@bob").unwrap().to_vec();
    let v = pins.entry("@bob").unwrap().version;
    let rmsg = pq_capability_reset_message("@bob", &k, v);
    assert!(pins
        .reset_user_signed("@bob", &attacker.sign(&rmsg))
        .is_err());
    assert!(pins.is_pinned("@bob"));
    // An unknown user has no master: nothing master-signed is accepted for them.
    let c = pq_floor_claim_message("@carol", 1);
    assert!(pins
        .pin_floor_from_master_claim("@carol", 1, &attacker.public_key(), &attacker.sign(&c))
        .is_err());
    // Masters sync with the store and survive restart.
    let mut a = PinSyncState::new();
    a.pins = pins.clone();
    let mut b = PinSyncState::new();
    sync(&mut a, &mut b);
    let b = PinSyncState::from_local_record(&b.to_local_record()).unwrap();
    assert_eq!(b.pins.trusted_master("@bob"), Some(master.public_key()));
    assert!(b.pins.master_record("@bob").unwrap().verified);
}

#[test]
fn old_floor_claims_are_never_accepted_again_across_cycles() {
    // v13 review, issue C: epochs must be monotonic over pin -> reset -> repin -> reset cycles,
    // also when the intermediate pin came from other evidence, and across own devices.
    let w = World::new("epochs");
    let master = Ed25519Keypair::new();
    let claim = |e: u64| (pq_floor_claim_message("@bob", e), e);
    let mut pins = PqCapabilityPins::new();
    pins.pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    let (m5, e5) = claim(5);
    pins.pin_floor_from_master_claim("@bob", e5, &master.public_key(), &master.sign(&m5))
        .unwrap();
    signed_reset(&mut pins, "@bob", &master);
    // Re-upgrade learned from a verified PQ device (other evidence), then a second reset.
    pins.pin_floor_from_trusted_pq_device(
        &w.trust,
        RoomKeySharingPolicy::AllowTofuPinned,
        "@bob",
        "PHONE",
        &w.bob_phone.mldsa.public_key_bytes(),
    )
    .unwrap();
    signed_reset(&mut pins, "@bob", &master);
    // Replays of epoch 5 and anything older are refused; the tombstone no longer names epoch 5.
    for e in [5u64, 4, 0] {
        let (m, _) = claim(e);
        assert!(
            pins.pin_floor_from_master_claim("@bob", e, &master.public_key(), &master.sign(&m))
                .is_err(),
            "epoch {e} replayed after two cycles"
        );
    }
    assert!(!pins.is_pinned("@bob"));
    // Another own device that never saw epoch 5 learns the bound by syncing, and refuses it too.
    let mut a = PinSyncState::new();
    a.pins = pins.clone();
    let mut b = PinSyncState::new();
    b.pins
        .pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    sync(&mut a, &mut b);
    assert!(b
        .pins
        .pin_floor_from_master_claim("@bob", e5, &master.public_key(), &master.sign(&m5))
        .is_err());
    assert_eq!(b.pins.entry("@bob").unwrap().claim_epoch_seen, Some(5));
    // A newer epoch pins again.
    let (m6, e6) = claim(6);
    b.pins
        .pin_floor_from_master_claim("@bob", e6, &master.public_key(), &master.sign(&m6))
        .unwrap();
    assert!(b.pins.is_pinned("@bob"));
}

#[test]
fn signed_reset_requires_the_trusted_master() {
    let mut pins = PqCapabilityPins::new();
    pin_with_real_commitment(&mut pins, "@bob");
    let master = Ed25519Keypair::new();
    let attacker = Ed25519Keypair::new();
    let msg = pq_capability_reset_message("@bob", pins.pinned_key("@bob").unwrap(), 1);
    // Without a recorded master, no reset is possible, whatever the signature.
    assert!(pins.reset_user_signed("@bob", &master.sign(&msg)).is_err());
    pins.pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    assert!(pins
        .reset_user_signed("@bob", &attacker.sign(&msg))
        .is_err());
    assert!(pins.is_pinned("@bob"));
    pins.reset_user_signed("@bob", &master.sign(&msg)).unwrap();
    assert!(!pins.is_pinned("@bob"));
}

#[test]
fn production_core_rejects_forwarded_room_keys() {
    assert!(safe_e2ee_core::production::ProductionE2eeContext::new()
        .reject_forwarded_room_key_unsupported()
        .is_err());
}

#[test]
fn random_three_device_histories_converge_without_resurrection() {
    // Three own devices, random pins/resets/re-pins of three contacts and random pairwise syncs.
    let masters: Vec<Ed25519Keypair> = (0..3).map(|_| Ed25519Keypair::new()).collect();
    let users = ["@b", "@c", "@d"];
    let mut x: u64 = 0x9E37_79B9;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for _trial in 0..200 {
        let mut devs: Vec<PinSyncState> = (0..3).map(|_| PinSyncState::new()).collect();
        for dv in devs.iter_mut() {
            for (ui, u) in users.iter().enumerate() {
                dv.pins
                    .pin_master_first_use(u, &masters[ui].public_key())
                    .unwrap();
            }
        }
        let mut max_version = std::collections::BTreeMap::new();
        for _ in 0..12 {
            let d = rnd(3) as usize;
            let ui = rnd(3) as usize;
            let u = users[ui];
            match rnd(3) {
                0 => {
                    let _ = devs[d]
                        .pins
                        .pin_verified(u, &MLDSAIdentityKeyPair::new().public_key_bytes());
                }
                1 => {
                    if let Some(PinEntry {
                        version,
                        state: PinState::Pinned(k),
                        ..
                    }) = devs[d].pins.entry(u).cloned()
                    {
                        let sig = masters[ui].sign(&pq_capability_reset_message(u, &k, version));
                        devs[d]
                            .pins
                            .reset_user_signed(u, &sig)
                            .unwrap();
                    }
                }
                _ => {
                    let (a, b) = (d, (d + 1 + rnd(2) as usize) % 3);
                    let blob = devs[a].export_encrypted(&K).unwrap();
                    devs[b].import_encrypted(&K, &blob).unwrap();
                }
            }
            for dv in &devs {
                for u in users {
                    if let Some(e) = dv.pins.entry(u) {
                        let m = max_version.entry(u).or_insert(0u64);
                        *m = (*m).max(e.version);
                    }
                }
            }
        }
        // Full exchange in a fixed ring, twice.
        for _ in 0..2 {
            for a in 0..3 {
                let b = (a + 1) % 3;
                let blob = devs[a].export_encrypted(&K).unwrap();
                devs[b].import_encrypted(&K, &blob).unwrap();
            }
        }
        for u in users {
            let e0 = devs[0].pins.entry(u).cloned();
            assert!(
                devs.iter().all(|dv| dv.pins.entry(u).cloned() == e0),
                "devices diverge on {u}"
            );
            if let Some(e) = e0 {
                assert_eq!(e.version, max_version[u], "a newer entry for {u} was lost");
            }
        }
    }
}

// ---------------- v7: account-level PQ floor (two ways to learn it) ----------------

#[test]
fn account_floor_from_trusted_pq_device_blocks_downgrade_like_sticky() {
    let w = World::new("floor-device");
    let mut floor = PqCapabilityPins::new();
    // Wrong key for the recorded device: rejected; unknown device: rejected.
    assert!(floor
        .pin_floor_from_trusted_pq_device(
            &w.trust,
            RoomKeySharingPolicy::AllowTofuPinned,
            "@bob",
            "PHONE",
            &MLDSAIdentityKeyPair::new().public_key_bytes()
        )
        .is_err());
    assert!(floor
        .pin_floor_from_trusted_pq_device(
            &w.trust,
            RoomKeySharingPolicy::AllowTofuPinned,
            "@bob",
            "EVIL",
            &w.bob_phone.mldsa.public_key_bytes()
        )
        .is_err());
    // RequireVerified policy rejects a TOFU-pinned device.
    assert!(floor
        .pin_floor_from_trusted_pq_device(
            &w.trust,
            RoomKeySharingPolicy::RequireVerified,
            "@bob",
            "PHONE",
            &w.bob_phone.mldsa.public_key_bytes()
        )
        .is_err());
    floor
        .pin_floor_from_trusted_pq_device(
            &w.trust,
            RoomKeySharingPolicy::AllowTofuPinned,
            "@bob",
            "PHONE",
            &w.bob_phone.mldsa.public_key_bytes(),
        )
        .unwrap();
    let mut sticky = PqCapabilityPins::new();
    pin_with_real_commitment(&mut sticky, "@bob");
    for view in [
        hide_pq_of(&honest_room(), "@bob"),
        honest_room()
            .into_iter()
            .filter(|d| d.user_id != "@bob")
            .collect(),
    ] {
        let a = plan_room_key_recipients_for_members(
            RoomKeyMigrationPolicy::StickyPq,
            &members(),
            &view,
            &floor,
        );
        let b = plan_room_key_recipients_for_members(
            RoomKeyMigrationPolicy::StickyPq,
            &members(),
            &view,
            &sticky,
        );
        assert_eq!(a, b, "floor and sticky must decide identically");
        assert!(a.classical.iter().all(|d| d.0 != "@bob"));
    }
}

#[test]
fn account_floor_from_master_claim_requires_trusted_master() {
    let master = Ed25519Keypair::new();
    let attacker = Ed25519Keypair::new();
    let mut floor = PqCapabilityPins::new();
    let msg = pq_floor_claim_message("@bob", 1);
    // No master recorded for Bob: rejected even with a valid signature.
    assert!(floor
        .pin_floor_from_master_claim("@bob", 1, &master.public_key(), &master.sign(&msg))
        .is_err());
    floor
        .pin_master_first_use("@bob", &master.public_key())
        .unwrap();
    // An attacker's self-made master: rejected, and it cannot replace the recorded one.
    assert!(floor
        .pin_floor_from_master_claim("@bob", 1, &attacker.public_key(), &attacker.sign(&msg))
        .is_err());
    assert!(floor
        .pin_master_first_use("@bob", &attacker.public_key())
        .is_err());
    assert!(floor
        .pin_floor_from_master_claim(
            "@bob",
            1,
            &master.public_key(),
            &master.sign(&pq_floor_claim_message("@carol", 1))
        )
        .is_err());
    assert!(
        floor
            .pin_floor_from_master_claim("@bob", 2, &master.public_key(), &master.sign(&msg))
            .is_err(),
        "epoch is signed"
    );
    floor
        .pin_floor_from_master_claim("@bob", 1, &master.public_key(), &master.sign(&msg))
        .unwrap();
    assert!(floor.is_pinned("@bob"));
    // Reset; the old claim cannot be replayed; a new-epoch claim pins again.
    signed_reset(&mut floor, "@bob", &master);
    assert!(!floor.is_pinned("@bob"));
    assert!(
        floor
            .pin_floor_from_master_claim("@bob", 1, &master.public_key(), &master.sign(&msg))
            .is_err(),
        "replayed claim"
    );
    let msg2 = pq_floor_claim_message("@bob", 2);
    floor
        .pin_floor_from_master_claim("@bob", 2, &master.public_key(), &master.sign(&msg2))
        .unwrap();
    assert!(floor.is_pinned("@bob"));
}

#[test]
fn account_floor_reset_converges_across_devices() {
    let master = Ed25519Keypair::new();
    let msg = pq_floor_claim_message("@bob", 1);
    let mut a = PinSyncState::new();
    let mut b = PinSyncState::new();
    for d in [&mut a, &mut b] {
        d.pins
            .pin_master_first_use("@bob", &master.public_key())
            .unwrap();
        d.pins
            .pin_floor_from_master_claim("@bob", 1, &master.public_key(), &master.sign(&msg))
            .unwrap();
    }
    signed_reset(&mut a.pins, "@bob", &master);
    sync(&mut b, &mut a);
    sync(&mut a, &mut b);
    assert!(
        !a.pins.is_pinned("@bob") && !b.pins.is_pinned("@bob"),
        "an older floor must not undo the reset"
    );
}
