//! Example only: how app code should use VerifiedRoomState before sharing a room key.
//! Do not let the chat server provide recipient_is_room_member / room_epoch / member_epoch directly.

use anyhow::Result;
use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    production::ProductionE2eeContext,
    room_key_distribution::OneToOneRoomKeyTransport,
    room_session::RoomKeyPayload,
    trust_store::{RoomKeySharingPolicy, TrustStore},
    verified_room_state::{TrustedRoomSigners, VerifiedRoomState},
};

pub fn add_verified_bundle_as_room_signer(
    signers: &mut TrustedRoomSigners,
    expected: ExpectedDeviceIdentity<'_>,
    bundle: &DevicePublicBundle,
    trust_store: &TrustStore,
) -> Result<()> {
    // 1) Hard-bind downloaded bundle to the expected user/device.
    bundle.verify_expected(expected)?;

    // 2) Require the existing device trust policy before this device may sign room state.
    trust_store.ensure_expected_verified_device_can_receive_room_key(expected)?;

    // 3) Only now trust this device's ML-DSA key for signed room-state events.
    signers.add_verified_device(expected, bundle.mldsa_identity_public_key_bytes.clone());
    Ok(())
}

pub fn seal_room_key_only_after_verified_membership<T: OneToOneRoomKeyTransport>(
    e2ee: &ProductionE2eeContext,
    trust_store: &TrustStore,
    transport: &mut T,
    verified_room_state: &VerifiedRoomState,
    room_key: &RoomKeyPayload,
    recipient: ExpectedDeviceIdentity<'_>,
) -> Result<()> {
    // Prefer this production-safe wrapper: the share context is derived from
    // VerifiedRoomState, not from chat-server membership JSON.
    let _encrypted = e2ee.seal_room_key_for_verified_room_member(
        trust_store,
        RoomKeySharingPolicy::RequireVerified,
        verified_room_state,
        transport,
        room_key,
        recipient,
    )?;

    Ok(())
}

fn main() {
    // This file is an example/snippet. Cargo still compiles examples as binary
    // targets during `cargo test --features "production mlkem-pqcrypto"`, so a
    // minimal main is intentionally present.
}
