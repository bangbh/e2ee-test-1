//! Phase 6 room/group-key hardening policy.
//!
//! This module is intentionally an E2EE-side policy layer, not a chat-server
//! implementation. The server may maintain room membership metadata and relay
//! ciphertext, but the client-side E2EE core decides whether a room key may be
//! shared to a particular device for a particular room/member epoch.
//!
//! The existing `RoomKeyPayload` wire format is kept compatible. Phase 6 adds a
//! production integration wrapper that binds a room-key send operation to:
//!
//! - the expected room/session/sender/recipient;
//! - the current room epoch;
//! - the current membership/device epoch;
//! - the recipient's room membership;
//! - the recipient's local trust-store state;
//! - a PQ-protected one-to-one transport.
//!
//! These checks prevent common group-E2EE mistakes such as sharing a fresh room
//! key with a removed device, reusing a key from an old room epoch, sending a key
//! to a non-member, or allowing the server to cause key shares merely by
//! returning a public bundle.

use anyhow::{bail, Result};

use crate::device_bundle::ExpectedDeviceIdentity;
use crate::e2ee_policy::E2eePolicy;
use crate::room_key_distribution::{
    open_room_key_from_device_with_policy, seal_room_key_for_device_with_policy,
    EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport,
};
use crate::room_session::{
    RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession,
};
use crate::trust_store::{RoomKeySharingPolicy, TrustStore};

/// Reason a room key is withheld from a device.
///
/// This is a client-side E2EE decision. A server may relay a withheld event or
/// metadata, but it must not override the reason or generate the room key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomKeyWithheldReason {
    NonPqTransport,
    NotRoomMember,
    WrongRoom,
    WrongSession,
    WrongSender,
    WrongRecipient,
    StaleRoomEpoch,
    StaleMemberEpoch,
    TrustStoreRejected,
    SenderNotRoomMember,
    RecipientNotRoomMember,
    SenderDeviceNotAllowed,
    SessionRetired,
    UnsupportedKeyRequest,
    UnsupportedForwardedRoomKey,
}

impl RoomKeyWithheldReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RoomKeyWithheldReason::NonPqTransport => "non_pq_transport",
            RoomKeyWithheldReason::NotRoomMember => "not_room_member",
            RoomKeyWithheldReason::WrongRoom => "wrong_room",
            RoomKeyWithheldReason::WrongSession => "wrong_session",
            RoomKeyWithheldReason::WrongSender => "wrong_sender",
            RoomKeyWithheldReason::WrongRecipient => "wrong_recipient",
            RoomKeyWithheldReason::StaleRoomEpoch => "stale_room_epoch",
            RoomKeyWithheldReason::StaleMemberEpoch => "stale_member_epoch",
            RoomKeyWithheldReason::TrustStoreRejected => "trust_store_rejected",
            RoomKeyWithheldReason::SenderNotRoomMember => "sender_not_room_member",
            RoomKeyWithheldReason::RecipientNotRoomMember => "recipient_not_room_member",
            RoomKeyWithheldReason::SenderDeviceNotAllowed => "sender_device_not_allowed",
            RoomKeyWithheldReason::SessionRetired => "session_retired",
            RoomKeyWithheldReason::UnsupportedKeyRequest => "unsupported_key_request",
            RoomKeyWithheldReason::UnsupportedForwardedRoomKey => "unsupported_forwarded_room_key",
        }
    }
}

/// Explicit room/member epoch context for a room-key share.
///
/// `room_epoch` and `member_epoch` are local E2EE policy values derived from the
/// room/membership state that the client trusts. Phase 6 does not implement the
/// chat server or the room-state sync protocol; it only makes the E2EE send path
/// reject stale or mismatched epochs once the app supplies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomKeyShareContext {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    pub room_epoch: u64,
    pub current_room_epoch: u64,
    pub member_epoch: u64,
    pub current_member_epoch: u64,
    /// Optional verified room-state hash. Compatibility callers may leave this
    /// as `None`; production-safe callers should derive it from
    /// `VerifiedRoomState::state_hash()` so room-key events are bound to the
    /// exact signed membership state head, not only to numeric epochs.
    pub room_state_hash: Option<[u8; 32]>,
    pub recipient_is_room_member: bool,
}

impl RoomKeyShareContext {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        room_id: impl Into<String>,
        session_id: impl Into<String>,
        sender_user_id: impl Into<String>,
        sender_device_id: impl Into<String>,
        recipient_user_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        recipient_is_room_member: bool,
    ) -> Self {
        Self {
            room_id: room_id.into(),
            session_id: session_id.into(),
            sender_user_id: sender_user_id.into(),
            sender_device_id: sender_device_id.into(),
            recipient_user_id: recipient_user_id.into(),
            recipient_device_id: recipient_device_id.into(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            room_state_hash: None,
            recipient_is_room_member,
        }
    }

    #[must_use]
    pub fn from_room_key_payload(
        payload: &RoomKeyPayload,
        recipient_expected: ExpectedDeviceIdentity<'_>,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        recipient_is_room_member: bool,
    ) -> Self {
        Self::new(
            payload.room_id.clone(),
            payload.session_id.clone(),
            payload.sender_user_id.clone(),
            payload.sender_device_id.clone(),
            recipient_expected.user_id.to_owned(),
            recipient_expected.device_id.to_owned(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            recipient_is_room_member,
        )
    }

    #[must_use]
    pub fn with_room_state_hash(mut self, room_state_hash: [u8; 32]) -> Self {
        self.room_state_hash = Some(room_state_hash);
        self
    }
}

/// Caller-supplied receive context for installing a room key.
///
/// This is intentionally not a server membership implementation. The app/server
/// layer supplies the current membership/device facts; the E2EE core enforces
/// them fail-closed before it installs the decrypted room key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomKeyReceiveContext {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub recipient_user_id: String,
    pub recipient_device_id: String,
    pub room_epoch: u64,
    pub current_room_epoch: u64,
    pub member_epoch: u64,
    pub current_member_epoch: u64,
    /// Optional verified room-state hash expected by the receiver.
    /// When present, inbound epoch-bound room-key events must carry the same
    /// hash. Compatibility callers may leave it as `None`; verified production
    /// paths should set it from `VerifiedRoomState::state_hash()`.
    pub current_room_state_hash: Option<[u8; 32]>,
    pub sender_is_room_member: bool,
    pub recipient_is_room_member: bool,
    pub sender_device_is_allowed: bool,
}

impl RoomKeyReceiveContext {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        room_id: impl Into<String>,
        session_id: impl Into<String>,
        sender_user_id: impl Into<String>,
        sender_device_id: impl Into<String>,
        recipient_user_id: impl Into<String>,
        recipient_device_id: impl Into<String>,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        recipient_is_room_member: bool,
        sender_device_is_allowed: bool,
    ) -> Self {
        Self {
            room_id: room_id.into(),
            session_id: session_id.into(),
            sender_user_id: sender_user_id.into(),
            sender_device_id: sender_device_id.into(),
            recipient_user_id: recipient_user_id.into(),
            recipient_device_id: recipient_device_id.into(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            current_room_state_hash: None,
            sender_is_room_member,
            recipient_is_room_member,
            sender_device_is_allowed,
        }
    }

    #[must_use]
    pub fn from_epoch_bound_event(
        event: &EpochBoundEncryptedRoomKeyForDevice,
        current_room_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        recipient_is_room_member: bool,
        sender_device_is_allowed: bool,
    ) -> Self {
        Self::new(
            event.encrypted.room_id.clone(),
            event.encrypted.session_id.clone(),
            event.encrypted.sender_user_id.clone(),
            event.encrypted.sender_device_id.clone(),
            event.encrypted.recipient_user_id.clone(),
            event.encrypted.recipient_device_id.clone(),
            event.room_epoch,
            current_room_epoch,
            event.member_epoch,
            current_member_epoch,
            sender_is_room_member,
            recipient_is_room_member,
            sender_device_is_allowed,
        )
    }

    #[must_use]
    pub fn from_epoch_bound_event_with_state_hash(
        event: &EpochBoundEncryptedRoomKeyForDevice,
        current_room_epoch: u64,
        current_member_epoch: u64,
        current_room_state_hash: [u8; 32],
        sender_is_room_member: bool,
        recipient_is_room_member: bool,
        sender_device_is_allowed: bool,
    ) -> Self {
        let mut context = Self::from_epoch_bound_event(
            event,
            current_room_epoch,
            current_member_epoch,
            sender_is_room_member,
            recipient_is_room_member,
            sender_device_is_allowed,
        );
        context.current_room_state_hash = Some(current_room_state_hash);
        context
    }
}

/// Caller-supplied policy context for decrypting an already installed room
/// session. The E2EE core checks this before attempting AEAD open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomMessageReceiveContext {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub room_epoch: u64,
    pub current_room_epoch: u64,
    pub member_epoch: u64,
    pub current_member_epoch: u64,
    pub sender_is_room_member: bool,
    pub sender_device_is_allowed: bool,
    pub session_is_allowed: bool,
}

impl RoomMessageReceiveContext {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        room_id: impl Into<String>,
        session_id: impl Into<String>,
        sender_user_id: impl Into<String>,
        sender_device_id: impl Into<String>,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        sender_device_is_allowed: bool,
        session_is_allowed: bool,
    ) -> Self {
        Self {
            room_id: room_id.into(),
            session_id: session_id.into(),
            sender_user_id: sender_user_id.into(),
            sender_device_id: sender_device_id.into(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            sender_is_room_member,
            sender_device_is_allowed,
            session_is_allowed,
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_envelope(
        envelope: &RoomMessageEnvelope,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        sender_device_is_allowed: bool,
        session_is_allowed: bool,
    ) -> Self {
        Self::new(
            envelope.room_id.clone(),
            envelope.session_id.clone(),
            envelope.sender_user_id.clone(),
            envelope.sender_device_id.clone(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            sender_is_room_member,
            sender_device_is_allowed,
            session_is_allowed,
        )
    }
}

/// Caller-supplied policy context for outbound room-message encryption.
/// This lets the core fail closed when the app has retired a session after a
/// membership/device epoch change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomOutboundEncryptContext {
    pub room_id: String,
    pub session_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub room_epoch: u64,
    pub current_room_epoch: u64,
    pub member_epoch: u64,
    pub current_member_epoch: u64,
    pub sender_is_room_member: bool,
    pub sender_device_is_allowed: bool,
    pub session_is_active: bool,
}

impl RoomOutboundEncryptContext {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        room_id: impl Into<String>,
        session_id: impl Into<String>,
        sender_user_id: impl Into<String>,
        sender_device_id: impl Into<String>,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        sender_device_is_allowed: bool,
        session_is_active: bool,
    ) -> Self {
        Self {
            room_id: room_id.into(),
            session_id: session_id.into(),
            sender_user_id: sender_user_id.into(),
            sender_device_id: sender_device_id.into(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            sender_is_room_member,
            sender_device_is_allowed,
            session_is_active,
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_outbound_session(
        session: &RoomOutboundSession,
        room_epoch: u64,
        current_room_epoch: u64,
        member_epoch: u64,
        current_member_epoch: u64,
        sender_is_room_member: bool,
        sender_device_is_allowed: bool,
        session_is_active: bool,
    ) -> Self {
        Self::new(
            session.room_id.clone(),
            session.session_id.clone(),
            session.sender_user_id.clone(),
            session.sender_device_id.clone(),
            room_epoch,
            current_room_epoch,
            member_epoch,
            current_member_epoch,
            sender_is_room_member,
            sender_device_is_allowed,
            session_is_active,
        )
    }
}

/// Room-key share outcome that can be used by app code to send a withheld event
/// without exposing the room key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomKeyShareDecision {
    Allowed,
    Withheld { reason: RoomKeyWithheldReason },
}

impl RoomKeyShareDecision {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, RoomKeyShareDecision::Allowed)
    }

    #[must_use]
    pub fn withheld_reason(&self) -> Option<RoomKeyWithheldReason> {
        match self {
            RoomKeyShareDecision::Allowed => None,
            RoomKeyShareDecision::Withheld { reason } => Some(*reason),
        }
    }
}

/// Epoch-bound room-key event returned by the Phase 6 production wrapper.
///
/// The embedded `encrypted` field is still the existing ciphertext envelope, so
/// network compatibility is preserved. The additional epoch fields are client
/// metadata that the app/server can store and sync, while the E2EE client uses
/// them to reject stale shares.
#[derive(Debug, Clone)]
pub struct EpochBoundEncryptedRoomKeyForDevice {
    pub encrypted: EncryptedRoomKeyForDevice,
    pub room_epoch: u64,
    pub member_epoch: u64,
    /// Hash of the verified room-state head used when this room key was
    /// produced. The all-zero value is reserved for legacy/manual callers that
    /// do not bind room keys to `VerifiedRoomState`; production-safe wrappers
    /// always set a real hash and receivers verify it.
    pub room_state_hash: [u8; 32],
}

/// Check room-key sharing policy without producing ciphertext.
pub fn decide_room_key_share(
    trust_store: &TrustStore,
    trust_policy: RoomKeySharingPolicy,
    room_key: &RoomKeyPayload,
    recipient_expected: ExpectedDeviceIdentity<'_>,
    context: &RoomKeyShareContext,
    transport_is_pq_protected: bool,
) -> RoomKeyShareDecision {
    if !transport_is_pq_protected {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::NonPqTransport,
        };
    }

    if !context.recipient_is_room_member {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::NotRoomMember,
        };
    }

    if context.room_epoch != context.current_room_epoch {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleRoomEpoch,
        };
    }

    if context.member_epoch != context.current_member_epoch {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::StaleMemberEpoch,
        };
    }

    if context.room_id != room_key.room_id {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongRoom,
        };
    }

    if context.session_id != room_key.session_id {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongSession,
        };
    }

    if context.sender_user_id != room_key.sender_user_id
        || context.sender_device_id != room_key.sender_device_id
    {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongSender,
        };
    }

    if context.recipient_user_id != recipient_expected.user_id
        || context.recipient_device_id != recipient_expected.device_id
    {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::WrongRecipient,
        };
    }

    if trust_store
        .ensure_expected_device_can_receive_room_key_with_policy(recipient_expected, trust_policy)
        .is_err()
    {
        return RoomKeyShareDecision::Withheld {
            reason: RoomKeyWithheldReason::TrustStoreRejected,
        };
    }

    RoomKeyShareDecision::Allowed
}

/// Fail-closed version of `decide_room_key_share`.
pub fn ensure_room_key_share_allowed(
    trust_store: &TrustStore,
    trust_policy: RoomKeySharingPolicy,
    room_key: &RoomKeyPayload,
    recipient_expected: ExpectedDeviceIdentity<'_>,
    context: &RoomKeyShareContext,
    transport_is_pq_protected: bool,
) -> Result<()> {
    match decide_room_key_share(
        trust_store,
        trust_policy,
        room_key,
        recipient_expected,
        context,
        transport_is_pq_protected,
    ) {
        RoomKeyShareDecision::Allowed => Ok(()),
        RoomKeyShareDecision::Withheld { reason } => {
            bail!("room-key share withheld: {}", reason.as_str())
        }
    }
}

/// Production Phase 6 sender: trust-gated, membership-gated, epoch-bound, and
/// PQ-transport-gated.
pub fn seal_room_key_for_room_epoch<T: OneToOneRoomKeyTransport>(
    policy: E2eePolicy,
    trust_store: &TrustStore,
    trust_policy: RoomKeySharingPolicy,
    transport: &mut T,
    room_key: &RoomKeyPayload,
    recipient_expected: ExpectedDeviceIdentity<'_>,
    context: &RoomKeyShareContext,
) -> Result<EpochBoundEncryptedRoomKeyForDevice> {
    ensure_room_key_share_allowed(
        trust_store,
        trust_policy,
        room_key,
        recipient_expected,
        context,
        transport.is_pq_protected(),
    )?;

    let encrypted = seal_room_key_for_device_with_policy(
        policy,
        transport,
        room_key,
        recipient_expected.user_id,
        recipient_expected.device_id,
    )?;

    Ok(EpochBoundEncryptedRoomKeyForDevice {
        encrypted,
        room_epoch: context.room_epoch,
        member_epoch: context.member_epoch,
        room_state_hash: context.room_state_hash.unwrap_or([0u8; 32]),
    })
}

/// Fail-closed inbound room-key receive policy.
pub fn ensure_room_key_receive_allowed(
    encrypted: &EpochBoundEncryptedRoomKeyForDevice,
    context: &RoomKeyReceiveContext,
) -> Result<()> {
    if !context.sender_is_room_member {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::SenderNotRoomMember.as_str()
        );
    }

    if !context.recipient_is_room_member {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::RecipientNotRoomMember.as_str()
        );
    }

    if !context.sender_device_is_allowed {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::SenderDeviceNotAllowed.as_str()
        );
    }

    if context.room_epoch != context.current_room_epoch
        || encrypted.room_epoch != context.room_epoch
    {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::StaleRoomEpoch.as_str()
        );
    }

    if context.member_epoch != context.current_member_epoch
        || encrypted.member_epoch != context.member_epoch
    {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::StaleMemberEpoch.as_str()
        );
    }

    if let Some(expected_room_state_hash) = context.current_room_state_hash {
        if encrypted.room_state_hash != expected_room_state_hash {
            bail!("room-key receive withheld: verified room-state hash mismatch");
        }
    }

    if encrypted.encrypted.room_id != context.room_id {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::WrongRoom.as_str()
        );
    }

    if encrypted.encrypted.session_id != context.session_id {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::WrongSession.as_str()
        );
    }

    if encrypted.encrypted.sender_user_id != context.sender_user_id
        || encrypted.encrypted.sender_device_id != context.sender_device_id
    {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::WrongSender.as_str()
        );
    }

    if encrypted.encrypted.recipient_user_id != context.recipient_user_id
        || encrypted.encrypted.recipient_device_id != context.recipient_device_id
    {
        bail!(
            "room-key receive withheld: {}",
            RoomKeyWithheldReason::WrongRecipient.as_str()
        );
    }

    Ok(())
}

/// Production inbound room-key opener with caller-supplied membership/device
/// context. This does not implement server membership; it enforces facts given
/// by the app layer before installing the room key.
pub fn open_room_key_for_room_epoch<T: OneToOneRoomKeyTransport>(
    policy: E2eePolicy,
    transport: &mut T,
    encrypted: &EpochBoundEncryptedRoomKeyForDevice,
    context: &RoomKeyReceiveContext,
) -> Result<RoomInboundSession> {
    ensure_room_key_receive_allowed(encrypted, context)?;

    open_room_key_from_device_with_policy(
        policy,
        transport,
        &encrypted.encrypted,
        &context.recipient_user_id,
        &context.recipient_device_id,
    )
}

/// Fail-closed room-message receive policy before AEAD open.
pub fn ensure_room_message_receive_allowed(
    envelope: &RoomMessageEnvelope,
    context: &RoomMessageReceiveContext,
) -> Result<()> {
    if !context.sender_is_room_member {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::SenderNotRoomMember.as_str()
        );
    }

    if !context.sender_device_is_allowed {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::SenderDeviceNotAllowed.as_str()
        );
    }

    if !context.session_is_allowed {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::SessionRetired.as_str()
        );
    }

    if context.room_epoch != context.current_room_epoch {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::StaleRoomEpoch.as_str()
        );
    }

    if context.member_epoch != context.current_member_epoch {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::StaleMemberEpoch.as_str()
        );
    }

    if envelope.room_id != context.room_id {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::WrongRoom.as_str()
        );
    }

    if envelope.session_id != context.session_id {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::WrongSession.as_str()
        );
    }

    if envelope.sender_user_id != context.sender_user_id
        || envelope.sender_device_id != context.sender_device_id
    {
        bail!(
            "room-message receive withheld: {}",
            RoomKeyWithheldReason::WrongSender.as_str()
        );
    }

    Ok(())
}

/// Policy-gated room-message decrypt helper. The actual message authentication
/// is still performed by `RoomInboundSession`; this wrapper prevents installing
/// or using messages outside the caller-supplied membership/session policy.
pub fn decrypt_room_message_with_policy(
    session: &mut RoomInboundSession,
    envelope: &RoomMessageEnvelope,
    context: &RoomMessageReceiveContext,
) -> Result<Vec<u8>> {
    ensure_room_message_receive_allowed(envelope, context)?;

    session.decrypt(envelope)
}

/// Fail-closed outbound room-message policy before encryption.
pub fn ensure_room_outbound_encrypt_allowed(
    session: &RoomOutboundSession,
    context: &RoomOutboundEncryptContext,
) -> Result<()> {
    if !context.sender_is_room_member {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::SenderNotRoomMember.as_str()
        );
    }

    if !context.sender_device_is_allowed {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::SenderDeviceNotAllowed.as_str()
        );
    }

    if !context.session_is_active {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::SessionRetired.as_str()
        );
    }

    if context.room_epoch != context.current_room_epoch {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::StaleRoomEpoch.as_str()
        );
    }

    if context.member_epoch != context.current_member_epoch {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::StaleMemberEpoch.as_str()
        );
    }

    if session.room_id != context.room_id {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::WrongRoom.as_str()
        );
    }

    if session.session_id != context.session_id {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::WrongSession.as_str()
        );
    }

    if session.sender_user_id != context.sender_user_id
        || session.sender_device_id != context.sender_device_id
    {
        bail!(
            "room-message encrypt withheld: {}",
            RoomKeyWithheldReason::WrongSender.as_str()
        );
    }

    Ok(())
}

/// Policy-gated outbound room-message encrypt helper. Use this from production
/// group-chat integrations instead of calling `RoomOutboundSession::encrypt_next`
/// directly when a room/member epoch or session retirement state is available.
pub fn encrypt_room_message_with_policy(
    session: &mut RoomOutboundSession,
    plaintext: &[u8],
    context: &RoomOutboundEncryptContext,
) -> Result<RoomMessageEnvelope> {
    ensure_room_outbound_encrypt_allowed(session, context)?;

    session.encrypt_next(plaintext)
}

/// Explicit fail-closed key-request hook. The core does not implement server
/// key-request routing; until a full policy is added, callers can use this to
/// reject key requests without exposing room keys.
pub fn reject_room_key_request_unsupported() -> Result<()> {
    bail!(
        "room-key request rejected: {}",
        RoomKeyWithheldReason::UnsupportedKeyRequest.as_str()
    )
}

/// Explicit fail-closed forwarded-key hook. The core does not implement a
/// forwarded-room-key protocol yet; accepting forwarded keys without a policy
/// would bypass sender/device/membership checks.
pub fn reject_forwarded_room_key_unsupported() -> Result<()> {
    bail!(
        "forwarded room key rejected: {}",
        RoomKeyWithheldReason::UnsupportedForwardedRoomKey.as_str()
    )
}
