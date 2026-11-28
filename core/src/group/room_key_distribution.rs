use anyhow::{bail, Result};

use crate::e2ee_policy::E2eePolicy;
use crate::room_session::{RoomInboundSession, RoomKeyPayload};

pub trait OneToOneRoomKeyTransport {
    /// Returns whether this 1:1 room-key transport is post-quantum protected.
    ///
    /// Production room-key distribution should require this to be true.
    fn is_pq_protected(&self) -> bool;

    fn seal_to_device(
        &mut self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>>;

    fn open_from_device(
        &mut self,
        sender_user_id: &str,
        sender_device_id: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>>;
}

#[derive(Debug, Clone)]
pub struct EncryptedRoomKeyForDevice {
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub room_id: String,
    pub session_id: String,
    pub ciphertext: Vec<u8>,
}

/// New canonical sender.
///
/// The plaintext carried by the transport is now:
///
/// ```text
/// Frame {
///   protocol_version = V1,
///   cipher_suite     = canonical suite,
///   frame_type       = RoomKeyPayload,
///   payload          = legacy RoomKeyPayload bytes
/// }
/// ```
///
/// That is:
///
/// - The new network/to-device payload has a global Frame.
/// - The legacy RoomKeyPayload payload remains inside the Frame.
/// - The receiver uses `from_canonical_or_legacy_bytes`, so older data remains readable.
pub fn seal_room_key_for_device<T: OneToOneRoomKeyTransport>(
    transport: &mut T,
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<EncryptedRoomKeyForDevice> {
    seal_room_key_for_device_with_policy(
        E2eePolicy::production(),
        transport,
        room_key,
        recipient_user_id,
        recipient_device_id,
    )
}

fn seal_room_key_for_device_canonical_unchecked<T: OneToOneRoomKeyTransport>(
    transport: &mut T,
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<EncryptedRoomKeyForDevice> {
    let plaintext = room_key.to_canonical_frame_bytes()?;

    let ciphertext =
        transport.seal_to_device(recipient_user_id, recipient_device_id, &plaintext)?;

    Ok(EncryptedRoomKeyForDevice {
        recipient_user_id: recipient_user_id.to_owned(),
        recipient_device_id: recipient_device_id.to_owned(),
        sender_user_id: room_key.sender_user_id.clone(),
        sender_device_id: room_key.sender_device_id.clone(),
        room_id: room_key.room_id.clone(),
        session_id: room_key.session_id.clone(),
        ciphertext,
    })
}

/// Production-aware canonical sender.
///
/// In production mode, this rejects room-key distribution over a transport that
/// is not explicitly marked as PQ-protected.
pub fn seal_room_key_for_device_with_policy<T: OneToOneRoomKeyTransport>(
    policy: E2eePolicy,
    transport: &mut T,
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<EncryptedRoomKeyForDevice> {
    policy.ensure_pq_room_key_transport(transport.is_pq_protected())?;

    seal_room_key_for_device_canonical_unchecked(
        transport,
        room_key,
        recipient_user_id,
        recipient_device_id,
    )
}

/// The legacy sender is retained for compatibility testing when needed.
///
/// This function still sends the legacy `RoomKeyPayload::to_bytes()` plaintext,
/// without the global Frame.
///
/// New code should use `seal_room_key_for_device`.
#[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
pub fn seal_room_key_for_device_legacy<T: OneToOneRoomKeyTransport>(
    transport: &mut T,
    room_key: &RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<EncryptedRoomKeyForDevice> {
    let plaintext = room_key.to_bytes()?;

    let ciphertext =
        transport.seal_to_device(recipient_user_id, recipient_device_id, &plaintext)?;

    Ok(EncryptedRoomKeyForDevice {
        recipient_user_id: recipient_user_id.to_owned(),
        recipient_device_id: recipient_device_id.to_owned(),
        sender_user_id: room_key.sender_user_id.clone(),
        sender_device_id: room_key.sender_device_id.clone(),
        room_id: room_key.room_id.clone(),
        session_id: room_key.session_id.clone(),
        ciphertext,
    })
}

/// Compatibility receiver.
///
/// This function accepts both:
///
/// - the new canonical RoomKeyPayload Frame
/// - legacy RoomKeyPayload bytes
pub fn open_room_key_from_device<T: OneToOneRoomKeyTransport>(
    transport: &mut T,
    encrypted: &EncryptedRoomKeyForDevice,
    expected_recipient_user_id: &str,
    expected_recipient_device_id: &str,
) -> Result<RoomInboundSession> {
    open_room_key_from_device_with_policy(
        E2eePolicy::production(),
        transport,
        encrypted,
        expected_recipient_user_id,
        expected_recipient_device_id,
    )
}

/// Explicit legacy/migration receiver.
///
/// This accepts legacy RoomKeyPayload plaintext after transport decryption.
#[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
pub fn open_room_key_from_device_legacy_migration<T: OneToOneRoomKeyTransport>(
    transport: &mut T,
    encrypted: &EncryptedRoomKeyForDevice,
    expected_recipient_user_id: &str,
    expected_recipient_device_id: &str,
) -> Result<RoomInboundSession> {
    open_room_key_from_device_internal(
        None,
        transport,
        encrypted,
        expected_recipient_user_id,
        expected_recipient_device_id,
    )
}

/// Production-aware receiver.
///
/// In production mode, this rejects:
///
/// - non-PQ room-key transport;
/// - legacy/non-canonical RoomKeyPayload plaintext after transport decryption.
pub fn open_room_key_from_device_with_policy<T: OneToOneRoomKeyTransport>(
    policy: E2eePolicy,
    transport: &mut T,
    encrypted: &EncryptedRoomKeyForDevice,
    expected_recipient_user_id: &str,
    expected_recipient_device_id: &str,
) -> Result<RoomInboundSession> {
    policy.ensure_pq_room_key_transport(transport.is_pq_protected())?;

    open_room_key_from_device_internal(
        Some(policy),
        transport,
        encrypted,
        expected_recipient_user_id,
        expected_recipient_device_id,
    )
}

#[allow(deprecated)]
fn open_room_key_from_device_internal<T: OneToOneRoomKeyTransport>(
    policy: Option<E2eePolicy>,
    transport: &mut T,
    encrypted: &EncryptedRoomKeyForDevice,
    expected_recipient_user_id: &str,
    expected_recipient_device_id: &str,
) -> Result<RoomInboundSession> {
    if encrypted.recipient_user_id != expected_recipient_user_id {
        bail!("Room key recipient user mismatch");
    }

    if encrypted.recipient_device_id != expected_recipient_device_id {
        bail!("Room key recipient device mismatch");
    }

    let plaintext = transport.open_from_device(
        &encrypted.sender_user_id,
        &encrypted.sender_device_id,
        &encrypted.ciphertext,
    )?;

    let payload = match policy {
        Some(policy) if !policy.allow_legacy_frames => {
            policy.ensure_canonical_frame(&plaintext, "RoomKeyPayload")?;
            RoomKeyPayload::from_canonical_frame_bytes(&plaintext)?
        }
        _ => {
            #[cfg(any(test, not(feature = "production")))]
            {
                RoomKeyPayload::from_canonical_or_legacy_bytes(&plaintext)?
            }
            #[cfg(all(feature = "production", not(test)))]
            {
                bail!("RoomKeyPayload rejected: legacy parsing is not compiled in production");
            }
        }
    };

    if payload.room_id != encrypted.room_id {
        bail!("Room key room_id mismatch");
    }

    if payload.session_id != encrypted.session_id {
        bail!("Room key session_id mismatch");
    }

    if payload.sender_user_id != encrypted.sender_user_id {
        bail!("Room key sender user mismatch");
    }

    if payload.sender_device_id != encrypted.sender_device_id {
        bail!("Room key sender device mismatch");
    }

    Ok(RoomInboundSession::from_room_key_payload(payload))
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct IdentityTransport;

    impl OneToOneRoomKeyTransport for IdentityTransport {
        fn is_pq_protected(&self) -> bool {
            false
        }

        fn seal_to_device(
            &mut self,
            _recipient_user_id: &str,
            _recipient_device_id: &str,
            plaintext: &[u8],
        ) -> Result<Vec<u8>> {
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
        ) -> Result<Vec<u8>> {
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

    fn sample_room_key_payload() -> RoomKeyPayload {
        RoomKeyPayload {
            room_id: "!room:example.org".to_owned(),
            session_id: "session".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            index: 7,
            chain_key: [9u8; 32],
        }
    }

    #[test]
    fn seal_room_key_for_device_uses_canonical_frame() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted =
            seal_room_key_for_device(&mut transport, &room_key, "@bob:example.org", "BOB_DEVICE")
                .unwrap();

        let decoded = RoomKeyPayload::from_canonical_frame_bytes(&encrypted.ciphertext).unwrap();

        assert_eq!(decoded.room_id, room_key.room_id);
        assert_eq!(decoded.session_id, room_key.session_id);
        assert_eq!(decoded.sender_user_id, room_key.sender_user_id);
        assert_eq!(decoded.sender_device_id, room_key.sender_device_id);
        assert_eq!(decoded.index, room_key.index);
        assert_eq!(decoded.chain_key, room_key.chain_key);
    }

    #[test]
    fn open_room_key_from_device_accepts_canonical_frame() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted =
            seal_room_key_for_device(&mut transport, &room_key, "@bob:example.org", "BOB_DEVICE")
                .unwrap();

        let inbound =
            open_room_key_from_device(&mut transport, &encrypted, "@bob:example.org", "BOB_DEVICE")
                .unwrap();

        assert_eq!(inbound.room_id, room_key.room_id);
        assert_eq!(inbound.session_id, room_key.session_id);
        assert_eq!(inbound.sender_user_id, room_key.sender_user_id);
        assert_eq!(inbound.sender_device_id, room_key.sender_device_id);
        assert_eq!(inbound.current_index, room_key.index);
        assert_eq!(inbound.chain_key, room_key.chain_key);
    }

    #[test]
    fn open_room_key_from_device_legacy_migration_accepts_legacy_payload() {
        let mut transport = IdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted = seal_room_key_for_device_legacy(
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        let inbound = open_room_key_from_device_legacy_migration(
            &mut transport,
            &encrypted,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        assert_eq!(inbound.room_id, room_key.room_id);
        assert_eq!(inbound.session_id, room_key.session_id);
        assert_eq!(inbound.sender_user_id, room_key.sender_user_id);
        assert_eq!(inbound.sender_device_id, room_key.sender_device_id);
        assert_eq!(inbound.current_index, room_key.index);
        assert_eq!(inbound.chain_key, room_key.chain_key);
    }

    #[test]
    fn open_room_key_from_device_rejects_wrong_recipient_user() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted =
            seal_room_key_for_device(&mut transport, &room_key, "@bob:example.org", "BOB_DEVICE")
                .unwrap();

        let result = open_room_key_from_device(
            &mut transport,
            &encrypted,
            "@mallory:example.org",
            "BOB_DEVICE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn open_room_key_from_device_rejects_wrong_recipient_device() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted =
            seal_room_key_for_device(&mut transport, &room_key, "@bob:example.org", "BOB_DEVICE")
                .unwrap();

        let result = open_room_key_from_device(
            &mut transport,
            &encrypted,
            "@bob:example.org",
            "MALLORY_DEVICE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_rejects_non_pq_room_key_transport_on_seal() {
        let mut transport = IdentityTransport;
        let room_key = sample_room_key_payload();

        let result = seal_room_key_for_device_with_policy(
            E2eePolicy::production(),
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_pq_room_key_transport_on_seal() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let result = seal_room_key_for_device_with_policy(
            E2eePolicy::production(),
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        );

        assert!(result.is_ok());
    }

    #[test]
    fn production_policy_rejects_non_pq_room_key_transport_on_open() {
        let mut seal_transport = PqIdentityTransport;
        let mut open_transport = IdentityTransport;
        let room_key = sample_room_key_payload();

        // Create valid canonical ciphertext with the PQ transport so the seal step succeeds.
        // Then open it with a non-PQ transport to test the open-path policy.
        let encrypted = seal_room_key_for_device_with_policy(
            E2eePolicy::production(),
            &mut seal_transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        let result = open_room_key_from_device_with_policy(
            E2eePolicy::production(),
            &mut open_transport,
            &encrypted,
            "@bob:example.org",
            "BOB_DEVICE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_pq_room_key_transport_on_open() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted = seal_room_key_for_device_with_policy(
            E2eePolicy::production(),
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        let inbound = open_room_key_from_device_with_policy(
            E2eePolicy::production(),
            &mut transport,
            &encrypted,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        assert_eq!(inbound.room_id, room_key.room_id);
        assert_eq!(inbound.session_id, room_key.session_id);
        assert_eq!(inbound.sender_user_id, room_key.sender_user_id);
        assert_eq!(inbound.sender_device_id, room_key.sender_device_id);
        assert_eq!(inbound.current_index, room_key.index);
        assert_eq!(inbound.chain_key, room_key.chain_key);
    }

    #[test]
    fn production_policy_rejects_legacy_room_key_payload_on_open() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted = seal_room_key_for_device_legacy(
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        let result = open_room_key_from_device_with_policy(
            E2eePolicy::production(),
            &mut transport,
            &encrypted,
            "@bob:example.org",
            "BOB_DEVICE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_support_policy_accepts_legacy_room_key_payload_on_open() {
        let mut transport = PqIdentityTransport;
        let room_key = sample_room_key_payload();

        let encrypted = seal_room_key_for_device_legacy(
            &mut transport,
            &room_key,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        let inbound = open_room_key_from_device_with_policy(
            E2eePolicy::legacy_migration(),
            &mut transport,
            &encrypted,
            "@bob:example.org",
            "BOB_DEVICE",
        )
        .unwrap();

        assert_eq!(inbound.room_id, room_key.room_id);
        assert_eq!(inbound.session_id, room_key.session_id);
        assert_eq!(inbound.sender_user_id, room_key.sender_user_id);
        assert_eq!(inbound.sender_device_id, room_key.sender_device_id);
        assert_eq!(inbound.current_index, room_key.index);
        assert_eq!(inbound.chain_key, room_key.chain_key);
    }
}
