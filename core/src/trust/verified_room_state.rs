//! Minimal client-side verified room membership.
//!
//! This module is intentionally simpler than MLS/DMLS. It closes the most
//! important gap in the current sender-key design: application/server code must
//! not pass `recipient_is_room_member = true` directly into the E2EE room-key
//! policy. Instead, the client applies signed room-state events, derives the
//! current member epoch locally, and only then builds `RoomKeyShareContext`.
//!
//! Threat model covered by this minimal module:
//! - a malicious chat server may invent membership rows;
//! - a malicious chat server may replay old invite/join/kick events;
//! - a malicious chat server may reorder a simple linear room-state chain;
//! - only events signed by trusted device identity keys are accepted;
//! - only the room creator/admin may invite or kick in this minimal policy.
//!
//! This is not MLS/DMLS. It is a small authorization layer that can be added
//! before the current room-key distribution path.

use std::collections::{HashMap, HashSet};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::mldsa_identity::{verify_detached as verify_mldsa_detached, MLDSAIdentityKeyPair};
use crate::protocol_encoding::{
    append_bytes, append_string, append_u64_le, append_u8, ProtocolEncodingResult,
};
use crate::room_group_policy::{
    EpochBoundEncryptedRoomKeyForDevice, RoomKeyReceiveContext, RoomKeyShareContext,
    RoomMessageReceiveContext, RoomOutboundEncryptContext,
};
use crate::room_key_distribution::EncryptedRoomKeyForDevice;
use crate::room_session::{RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession};
use crate::trust_store::{RoomKeySharingPolicy, TrustStore};

const ROOM_STATE_EVENT_DOMAIN: &[u8] = b"safe-e2ee-verified-room-state-event-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RoomStateEventKind {
    RoomCreate = 1,
    Invite = 2,
    Join = 3,
    Kick = 4,
    Leave = 5,
}

impl RoomStateEventKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RoomStateEventKind::RoomCreate => "m.room.create",
            RoomStateEventKind::Invite => "m.room.member.invite",
            RoomStateEventKind::Join => "m.room.member.join",
            RoomStateEventKind::Kick => "m.room.member.kick",
            RoomStateEventKind::Leave => "m.room.member.leave",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifiedMemberState {
    Invited,
    Joined,
    Left,
    Kicked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifiedDeviceMembershipState {
    Invited,
    Active,
    Removed,
}

/// The event body that is signed by the sender device.
///
/// `prev_event_id = None` is valid only for `RoomCreate`. This minimal module
/// uses a linear state chain to stay easy to audit. A future DAG implementation
/// can replace this field with `prev_event_ids` without changing the room-key
/// policy boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedRoomStateEvent {
    pub room_id: String,
    pub event_id: String,
    pub prev_event_id: Option<String>,
    pub kind: RoomStateEventKind,

    pub sender_user_id: String,
    pub sender_device_id: String,

    /// Target user for Invite/Join/Kick/Leave. For RoomCreate this may be None.
    pub target_user_id: Option<String>,

    /// Target device for Invite/Join/Kick/Leave. For RoomCreate this may be None.
    pub target_device_id: Option<String>,

    /// Kept separate from membership epoch so you can later increment this for
    /// non-membership state changes. The minimal policy keeps it at 1.
    pub room_epoch: u64,

    /// Incremented by exactly 1 for every accepted membership transition.
    pub member_epoch: u64,

    /// Optional canonical extension bytes reserved for app-specific data.
    /// Keep empty until you define and audit a schema.
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRoomStateEvent {
    pub unsigned: UnsignedRoomStateEvent,
    pub signature: Vec<u8>,
}

impl SignedRoomStateEvent {
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.unsigned.event_id
    }

    #[must_use]
    pub fn sender(&self) -> ExpectedDeviceIdentity<'_> {
        ExpectedDeviceIdentity::new(
            &self.unsigned.sender_user_id,
            &self.unsigned.sender_device_id,
        )
    }

    #[must_use]
    pub fn target(&self) -> Option<ExpectedDeviceIdentity<'_>> {
        Some(ExpectedDeviceIdentity::new(
            self.unsigned.target_user_id.as_ref()?,
            self.unsigned.target_device_id.as_ref()?,
        ))
    }
}

/// Trusted signing keys for room-state authorization.
///
/// Populate this from already verified device bundles / cross-signing evidence.
/// Do not populate it from a server-supplied event field.
#[derive(Debug, Clone, Default)]
pub struct TrustedRoomSigners {
    mldsa_public_keys: HashMap<(String, String), Vec<u8>>,
}

impl TrustedRoomSigners {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_verified_device(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        mldsa_public_key_bytes: impl Into<Vec<u8>>,
    ) {
        self.mldsa_public_keys.insert(
            (expected.user_id.to_owned(), expected.device_id.to_owned()),
            mldsa_public_key_bytes.into(),
        );
    }

    /// Add a room-state signer only after the device bundle is bound to the
    /// caller-supplied expected user/device and the local trust-store policy
    /// allows that device to receive room keys.
    ///
    /// This is the production-safe signer-registration path. It prevents an app
    /// from accidentally populating `TrustedRoomSigners` from an untrusted
    /// server-provided public key.
    pub fn add_trusted_device_from_bundle(
        &mut self,
        trust_store: &TrustStore,
        trust_policy: RoomKeySharingPolicy,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        bundle.verify_expected(expected)?;
        trust_store
            .ensure_expected_device_can_receive_room_key_with_policy(expected, trust_policy)?;
        self.add_verified_device(expected, bundle.mldsa_identity_public_key_bytes.clone());
        Ok(())
    }

    /// Strict convenience wrapper for rooms that require explicit verification.
    pub fn add_verified_device_from_bundle(
        &mut self,
        trust_store: &TrustStore,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        self.add_trusted_device_from_bundle(
            trust_store,
            RoomKeySharingPolicy::RequireVerified,
            expected,
            bundle,
        )
    }

    #[must_use]
    pub fn contains_device(&self, expected: ExpectedDeviceIdentity<'_>) -> bool {
        self.mldsa_public_keys
            .contains_key(&(expected.user_id.to_owned(), expected.device_id.to_owned()))
    }

    pub fn verify_event_signature(&self, event: &SignedRoomStateEvent) -> Result<()> {
        let expected = event.sender();
        let key = self
            .mldsa_public_keys
            .get(&(expected.user_id.to_owned(), expected.device_id.to_owned()))
            .ok_or_else(|| {
                anyhow!(
                    "room-state event signer is not trusted: {} {}",
                    expected.user_id,
                    expected.device_id,
                )
            })?;

        let payload = room_state_event_signing_payload(&event.unsigned)
            .context("failed to encode room-state signing payload")?;

        verify_mldsa_detached(key, &payload, &event.signature)
            .context("room-state event signature verification failed")
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedRoomState {
    room_id: String,
    creator_user_id: String,
    creator_device_id: String,
    room_epoch: u64,
    member_epoch: u64,
    last_event_id: String,
    seen_event_ids: HashSet<String>,
    admins: HashSet<String>,
    members: HashMap<String, VerifiedMemberState>,
    devices: HashMap<(String, String), VerifiedDeviceMembershipState>,
}

impl VerifiedRoomState {
    pub fn from_create_event(
        signers: &TrustedRoomSigners,
        event: &SignedRoomStateEvent,
    ) -> Result<Self> {
        signers.verify_event_signature(event)?;

        let unsigned = &event.unsigned;

        if unsigned.kind != RoomStateEventKind::RoomCreate {
            bail!("first verified room-state event must be RoomCreate");
        }

        if unsigned.prev_event_id.is_some() {
            bail!("RoomCreate must not have prev_event_id");
        }

        if unsigned.room_epoch != 1 || unsigned.member_epoch != 1 {
            bail!("RoomCreate must start at room_epoch=1 and member_epoch=1");
        }

        let sender = event.sender();
        if !signers.contains_device(sender) {
            bail!("RoomCreate signer is not a trusted device");
        }

        let mut seen_event_ids = HashSet::new();
        seen_event_ids.insert(unsigned.event_id.clone());

        let mut admins = HashSet::new();
        admins.insert(unsigned.sender_user_id.clone());

        let mut members = HashMap::new();
        members.insert(unsigned.sender_user_id.clone(), VerifiedMemberState::Joined);

        let mut devices = HashMap::new();
        devices.insert(
            (
                unsigned.sender_user_id.clone(),
                unsigned.sender_device_id.clone(),
            ),
            VerifiedDeviceMembershipState::Active,
        );

        Ok(Self {
            room_id: unsigned.room_id.clone(),
            creator_user_id: unsigned.sender_user_id.clone(),
            creator_device_id: unsigned.sender_device_id.clone(),
            room_epoch: unsigned.room_epoch,
            member_epoch: unsigned.member_epoch,
            last_event_id: unsigned.event_id.clone(),
            seen_event_ids,
            admins,
            members,
            devices,
        })
    }

    #[must_use]
    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    #[must_use]
    pub fn room_epoch(&self) -> u64 {
        self.room_epoch
    }

    #[must_use]
    pub fn member_epoch(&self) -> u64 {
        self.member_epoch
    }

    #[must_use]
    pub fn last_event_id(&self) -> &str {
        &self.last_event_id
    }

    #[must_use]
    pub fn is_joined_member(&self, user_id: &str) -> bool {
        matches!(self.members.get(user_id), Some(VerifiedMemberState::Joined))
    }

    #[must_use]
    pub fn is_active_device(&self, user_id: &str, device_id: &str) -> bool {
        matches!(
            self.devices
                .get(&(user_id.to_owned(), device_id.to_owned())),
            Some(VerifiedDeviceMembershipState::Active)
        )
    }

    #[must_use]
    pub fn is_active_member_device(&self, expected: ExpectedDeviceIdentity<'_>) -> bool {
        self.is_joined_member(expected.user_id)
            && self.is_active_device(expected.user_id, expected.device_id)
    }

    pub fn apply_event(
        &mut self,
        signers: &TrustedRoomSigners,
        event: &SignedRoomStateEvent,
    ) -> Result<()> {
        self.verify_common_event_invariants(signers, event)?;

        match event.unsigned.kind {
            RoomStateEventKind::RoomCreate => bail!("RoomCreate cannot be applied twice"),
            RoomStateEventKind::Invite => self.apply_invite(event),
            RoomStateEventKind::Join => self.apply_join(event),
            RoomStateEventKind::Kick => self.apply_kick(event),
            RoomStateEventKind::Leave => self.apply_leave(event),
        }?;

        self.seen_event_ids.insert(event.unsigned.event_id.clone());
        self.last_event_id = event.unsigned.event_id.clone();
        self.member_epoch = event.unsigned.member_epoch;

        Ok(())
    }

    /// Build the only `RoomKeyShareContext` that app code should pass into
    /// `seal_room_key_for_room_epoch` for this room.
    pub fn build_room_key_share_context(
        &self,
        room_key: &RoomKeyPayload,
        recipient_expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<RoomKeyShareContext> {
        if room_key.room_id != self.room_id {
            bail!(
                "room-key payload is for a different room: expected {}, got {}",
                self.room_id,
                room_key.room_id,
            );
        }

        let sender =
            ExpectedDeviceIdentity::new(&room_key.sender_user_id, &room_key.sender_device_id);
        if !self.is_active_member_device(sender) {
            bail!(
                "room-key sender is not an active verified room member: {} {}",
                sender.user_id,
                sender.device_id,
            );
        }

        if !self.is_active_member_device(recipient_expected) {
            bail!(
                "room-key recipient is not an active verified room member: {} {}",
                recipient_expected.user_id,
                recipient_expected.device_id,
            );
        }

        Ok(RoomKeyShareContext::from_room_key_payload(
            room_key,
            recipient_expected,
            self.room_epoch,
            self.room_epoch,
            self.member_epoch,
            self.member_epoch,
            true,
        )
        .with_room_state_hash(self.state_hash()))
    }

    /// Build a receiver-side policy context from verified membership state.
    ///
    /// This is the receiver analogue of `build_room_key_share_context`: callers
    /// should prefer this over manually constructing `RoomKeyReceiveContext` in
    /// production paths. It binds the encrypted room-key event to the exact
    /// verified room-state hash.
    pub fn build_room_key_receive_context(
        &self,
        event: &EpochBoundEncryptedRoomKeyForDevice,
        local_recipient: ExpectedDeviceIdentity<'_>,
    ) -> Result<RoomKeyReceiveContext> {
        self.ensure_can_accept_epoch_bound_room_key(event, local_recipient)?;

        Ok(
            RoomKeyReceiveContext::from_epoch_bound_event_with_state_hash(
                event,
                self.room_epoch,
                self.member_epoch,
                self.state_hash(),
                true,
                true,
                true,
            ),
        )
    }

    /// Build a room-message receive policy context from verified membership
    /// state. The caller still supplies whether the installed session is
    /// locally allowed/non-retired, because session storage is outside this
    /// minimal membership module.
    pub fn build_room_message_receive_context(
        &self,
        envelope: &RoomMessageEnvelope,
        session_is_allowed: bool,
    ) -> Result<RoomMessageReceiveContext> {
        if envelope.room_id != self.room_id {
            bail!("room-message envelope is for a different room");
        }

        let sender =
            ExpectedDeviceIdentity::new(&envelope.sender_user_id, &envelope.sender_device_id);
        if !self.is_active_member_device(sender) {
            bail!("room-message sender is not an active verified room member");
        }

        Ok(RoomMessageReceiveContext::from_envelope(
            envelope,
            self.room_epoch,
            self.room_epoch,
            self.member_epoch,
            self.member_epoch,
            true,
            true,
            session_is_allowed,
        ))
    }

    /// Build a room-message outbound encryption policy context from verified
    /// membership state. The caller still supplies whether the outbound session
    /// is active/non-retired.
    pub fn build_room_outbound_encrypt_context(
        &self,
        session: &RoomOutboundSession,
        session_is_active: bool,
    ) -> Result<RoomOutboundEncryptContext> {
        if session.room_id != self.room_id {
            bail!("room outbound session is for a different room");
        }

        let sender =
            ExpectedDeviceIdentity::new(&session.sender_user_id, &session.sender_device_id);
        if !self.is_active_member_device(sender) {
            bail!("room outbound sender is not an active verified room member");
        }

        Ok(RoomOutboundEncryptContext::from_outbound_session(
            session,
            self.room_epoch,
            self.room_epoch,
            self.member_epoch,
            self.member_epoch,
            true,
            true,
            session_is_active,
        ))
    }

    /// Receiver-side metadata check for epoch-bound room-key events before the
    /// caller accepts/decrypts/stores the resulting inbound room session.
    pub fn ensure_can_accept_epoch_bound_room_key(
        &self,
        event: &EpochBoundEncryptedRoomKeyForDevice,
        local_recipient: ExpectedDeviceIdentity<'_>,
    ) -> Result<()> {
        if event.room_state_hash != self.state_hash() {
            bail!("epoch-bound room-key event room_state_hash does not match verified room state");
        }

        self.ensure_can_accept_encrypted_room_key(
            &event.encrypted,
            local_recipient,
            event.room_epoch,
            event.member_epoch,
        )
    }

    /// Receiver-side metadata check for encrypted room-key events.
    pub fn ensure_can_accept_encrypted_room_key(
        &self,
        event: &EncryptedRoomKeyForDevice,
        local_recipient: ExpectedDeviceIdentity<'_>,
        event_room_epoch: u64,
        event_member_epoch: u64,
    ) -> Result<()> {
        if event.room_id != self.room_id {
            bail!("encrypted room-key event is for a different room");
        }

        if event_room_epoch != self.room_epoch {
            bail!("encrypted room-key event has stale or future room epoch");
        }

        if event_member_epoch != self.member_epoch {
            bail!("encrypted room-key event has stale or future member epoch");
        }

        if event.recipient_user_id != local_recipient.user_id
            || event.recipient_device_id != local_recipient.device_id
        {
            bail!("encrypted room-key event is not addressed to the local device");
        }

        let sender = ExpectedDeviceIdentity::new(&event.sender_user_id, &event.sender_device_id);
        if !self.is_active_member_device(sender) {
            bail!("encrypted room-key sender is not an active verified room member");
        }

        if !self.is_active_member_device(local_recipient) {
            bail!("local recipient is not an active verified room member");
        }

        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"safe-e2ee-verified-room-state-hash-v1");
        hasher.update(self.room_id.as_bytes());
        hasher.update(self.room_epoch.to_le_bytes());
        hasher.update(self.member_epoch.to_le_bytes());
        hasher.update(self.last_event_id.as_bytes());
        hasher.finalize().into()
    }

    fn verify_common_event_invariants(
        &self,
        signers: &TrustedRoomSigners,
        event: &SignedRoomStateEvent,
    ) -> Result<()> {
        signers.verify_event_signature(event)?;

        let unsigned = &event.unsigned;

        if unsigned.room_id != self.room_id {
            bail!("room-state event room_id does not match verified room");
        }

        if self.seen_event_ids.contains(&unsigned.event_id) {
            bail!("room-state event replay rejected: duplicate event_id");
        }

        match &unsigned.prev_event_id {
            Some(prev) if prev == &self.last_event_id => {}
            Some(_) => bail!("room-state event is not linked to current state head"),
            None => bail!("non-create room-state event must include prev_event_id"),
        }

        if unsigned.room_epoch != self.room_epoch {
            bail!("room-state event has stale or future room_epoch");
        }

        if unsigned.member_epoch != self.member_epoch + 1 {
            bail!("room-state event must increment member_epoch by exactly 1");
        }

        Ok(())
    }

    fn apply_invite(&mut self, event: &SignedRoomStateEvent) -> Result<()> {
        let sender = event.sender();
        self.ensure_active_admin(sender)?;

        let target = event
            .target()
            .ok_or_else(|| anyhow!("Invite must include target user/device"))?;

        if self.is_active_member_device(target) {
            bail!("Invite target is already an active member device");
        }

        self.members
            .insert(target.user_id.to_owned(), VerifiedMemberState::Invited);
        self.devices.insert(
            (target.user_id.to_owned(), target.device_id.to_owned()),
            VerifiedDeviceMembershipState::Invited,
        );

        Ok(())
    }

    fn apply_join(&mut self, event: &SignedRoomStateEvent) -> Result<()> {
        let sender = event.sender();
        let target = event
            .target()
            .ok_or_else(|| anyhow!("Join must include target user/device"))?;

        if sender.user_id != target.user_id || sender.device_id != target.device_id {
            bail!("Join must be signed by the target device itself");
        }

        if !matches!(
            self.devices
                .get(&(target.user_id.to_owned(), target.device_id.to_owned())),
            Some(VerifiedDeviceMembershipState::Invited)
        ) {
            bail!("Join rejected: target device was not invited in verified state");
        }

        self.members
            .insert(target.user_id.to_owned(), VerifiedMemberState::Joined);
        self.devices.insert(
            (target.user_id.to_owned(), target.device_id.to_owned()),
            VerifiedDeviceMembershipState::Active,
        );

        Ok(())
    }

    fn apply_kick(&mut self, event: &SignedRoomStateEvent) -> Result<()> {
        let sender = event.sender();
        self.ensure_active_admin(sender)?;

        let target = event
            .target()
            .ok_or_else(|| anyhow!("Kick must include target user/device"))?;

        if target.user_id == self.creator_user_id && target.device_id == self.creator_device_id {
            bail!("minimal policy does not allow kicking the room creator device");
        }

        self.devices.insert(
            (target.user_id.to_owned(), target.device_id.to_owned()),
            VerifiedDeviceMembershipState::Removed,
        );

        if !self.user_has_any_active_device(target.user_id) {
            self.members
                .insert(target.user_id.to_owned(), VerifiedMemberState::Kicked);
        }

        Ok(())
    }

    fn apply_leave(&mut self, event: &SignedRoomStateEvent) -> Result<()> {
        let sender = event.sender();
        let target = event
            .target()
            .ok_or_else(|| anyhow!("Leave must include target user/device"))?;

        if sender.user_id != target.user_id || sender.device_id != target.device_id {
            bail!("Leave must be signed by the leaving device itself");
        }

        if !self.is_active_member_device(target) {
            bail!("Leave rejected: target is not an active member device");
        }

        self.devices.insert(
            (target.user_id.to_owned(), target.device_id.to_owned()),
            VerifiedDeviceMembershipState::Removed,
        );

        if !self.user_has_any_active_device(target.user_id) {
            self.members
                .insert(target.user_id.to_owned(), VerifiedMemberState::Left);
        }

        Ok(())
    }

    fn ensure_active_admin(&self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        if !self.is_active_member_device(expected) {
            bail!("sender is not an active verified room member device");
        }

        if !self.admins.contains(expected.user_id) {
            bail!("sender is not allowed to change verified membership");
        }

        Ok(())
    }

    fn user_has_any_active_device(&self, user_id: &str) -> bool {
        self.devices.iter().any(|((candidate_user_id, _), state)| {
            candidate_user_id == user_id && *state == VerifiedDeviceMembershipState::Active
        })
    }
}

pub fn sign_room_state_event(
    unsigned: UnsignedRoomStateEvent,
    signer: &MLDSAIdentityKeyPair,
) -> Result<SignedRoomStateEvent> {
    let payload = room_state_event_signing_payload(&unsigned)
        .context("failed to encode room-state signing payload")?;
    let signature = signer.sign(&payload);

    Ok(SignedRoomStateEvent {
        unsigned,
        signature,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn unsigned_room_create_event(
    room_id: impl Into<String>,
    event_id: impl Into<String>,
    creator_user_id: impl Into<String>,
    creator_device_id: impl Into<String>,
) -> UnsignedRoomStateEvent {
    UnsignedRoomStateEvent {
        room_id: room_id.into(),
        event_id: event_id.into(),
        prev_event_id: None,
        kind: RoomStateEventKind::RoomCreate,
        sender_user_id: creator_user_id.into(),
        sender_device_id: creator_device_id.into(),
        target_user_id: None,
        target_device_id: None,
        room_epoch: 1,
        member_epoch: 1,
        content: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn unsigned_invite_event(
    room_id: impl Into<String>,
    event_id: impl Into<String>,
    prev_event_id: impl Into<String>,
    sender_user_id: impl Into<String>,
    sender_device_id: impl Into<String>,
    target_user_id: impl Into<String>,
    target_device_id: impl Into<String>,
    room_epoch: u64,
    member_epoch: u64,
) -> UnsignedRoomStateEvent {
    UnsignedRoomStateEvent {
        room_id: room_id.into(),
        event_id: event_id.into(),
        prev_event_id: Some(prev_event_id.into()),
        kind: RoomStateEventKind::Invite,
        sender_user_id: sender_user_id.into(),
        sender_device_id: sender_device_id.into(),
        target_user_id: Some(target_user_id.into()),
        target_device_id: Some(target_device_id.into()),
        room_epoch,
        member_epoch,
        content: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn unsigned_join_event(
    room_id: impl Into<String>,
    event_id: impl Into<String>,
    prev_event_id: impl Into<String>,
    joining_user_id: impl Into<String>,
    joining_device_id: impl Into<String>,
    room_epoch: u64,
    member_epoch: u64,
) -> UnsignedRoomStateEvent {
    let joining_user_id = joining_user_id.into();
    let joining_device_id = joining_device_id.into();

    UnsignedRoomStateEvent {
        room_id: room_id.into(),
        event_id: event_id.into(),
        prev_event_id: Some(prev_event_id.into()),
        kind: RoomStateEventKind::Join,
        sender_user_id: joining_user_id.clone(),
        sender_device_id: joining_device_id.clone(),
        target_user_id: Some(joining_user_id),
        target_device_id: Some(joining_device_id),
        room_epoch,
        member_epoch,
        content: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn unsigned_kick_event(
    room_id: impl Into<String>,
    event_id: impl Into<String>,
    prev_event_id: impl Into<String>,
    sender_user_id: impl Into<String>,
    sender_device_id: impl Into<String>,
    target_user_id: impl Into<String>,
    target_device_id: impl Into<String>,
    room_epoch: u64,
    member_epoch: u64,
) -> UnsignedRoomStateEvent {
    UnsignedRoomStateEvent {
        room_id: room_id.into(),
        event_id: event_id.into(),
        prev_event_id: Some(prev_event_id.into()),
        kind: RoomStateEventKind::Kick,
        sender_user_id: sender_user_id.into(),
        sender_device_id: sender_device_id.into(),
        target_user_id: Some(target_user_id.into()),
        target_device_id: Some(target_device_id.into()),
        room_epoch,
        member_epoch,
        content: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn unsigned_leave_event(
    room_id: impl Into<String>,
    event_id: impl Into<String>,
    prev_event_id: impl Into<String>,
    leaving_user_id: impl Into<String>,
    leaving_device_id: impl Into<String>,
    room_epoch: u64,
    member_epoch: u64,
) -> UnsignedRoomStateEvent {
    let leaving_user_id = leaving_user_id.into();
    let leaving_device_id = leaving_device_id.into();

    UnsignedRoomStateEvent {
        room_id: room_id.into(),
        event_id: event_id.into(),
        prev_event_id: Some(prev_event_id.into()),
        kind: RoomStateEventKind::Leave,
        sender_user_id: leaving_user_id.clone(),
        sender_device_id: leaving_device_id.clone(),
        target_user_id: Some(leaving_user_id),
        target_device_id: Some(leaving_device_id),
        room_epoch,
        member_epoch,
        content: Vec::new(),
    }
}

pub fn room_state_event_signing_payload(event: &UnsignedRoomStateEvent) -> Result<Vec<u8>> {
    fn encode(event: &UnsignedRoomStateEvent) -> ProtocolEncodingResult<Vec<u8>> {
        let mut out = Vec::new();
        append_bytes(&mut out, ROOM_STATE_EVENT_DOMAIN)?;
        append_string(&mut out, &event.room_id)?;
        append_string(&mut out, &event.event_id)?;

        match &event.prev_event_id {
            Some(prev_event_id) => {
                append_u8(&mut out, 1);
                append_string(&mut out, prev_event_id)?;
            }
            None => append_u8(&mut out, 0),
        }

        append_u8(&mut out, event.kind as u8);
        append_string(&mut out, event.kind.as_str())?;
        append_string(&mut out, &event.sender_user_id)?;
        append_string(&mut out, &event.sender_device_id)?;
        append_optional_string(&mut out, event.target_user_id.as_deref())?;
        append_optional_string(&mut out, event.target_device_id.as_deref())?;
        append_u64_le(&mut out, event.room_epoch);
        append_u64_le(&mut out, event.member_epoch);
        append_bytes(&mut out, &event.content)?;
        Ok(out)
    }

    encode(event).map_err(|err| anyhow!("failed to encode room-state signing payload: {:?}", err))
}

fn append_optional_string(out: &mut Vec<u8>, value: Option<&str>) -> ProtocolEncodingResult<()> {
    match value {
        Some(value) => {
            append_u8(out, 1);
            append_string(out, value)?;
        }
        None => append_u8(out, 0),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM_ID: &str = "!verified-room-state-unit:example.org";
    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";
    const MALLORY: &str = "@mallory:example.org";
    const ALICE_DEVICE: &str = "ALICE_PHONE";
    const BOB_DEVICE: &str = "BOB_PHONE";
    const MALLORY_DEVICE: &str = "MALLORY_PHONE";

    fn signed_create(alice_key: &MLDSAIdentityKeyPair) -> Result<SignedRoomStateEvent> {
        sign_room_state_event(
            unsigned_room_create_event(ROOM_ID, "$create", ALICE, ALICE_DEVICE),
            alice_key,
        )
    }

    #[test]
    fn unsigned_payload_changes_when_membership_target_changes() -> Result<()> {
        let invite_bob = unsigned_invite_event(
            ROOM_ID,
            "$invite",
            "$create",
            ALICE,
            ALICE_DEVICE,
            BOB,
            BOB_DEVICE,
            1,
            2,
        );
        let invite_mallory = unsigned_invite_event(
            ROOM_ID,
            "$invite",
            "$create",
            ALICE,
            ALICE_DEVICE,
            MALLORY,
            MALLORY_DEVICE,
            1,
            2,
        );

        assert_ne!(
            room_state_event_signing_payload(&invite_bob)?,
            room_state_event_signing_payload(&invite_mallory)?
        );

        Ok(())
    }

    #[test]
    fn server_cannot_invent_join_without_invite() -> Result<()> {
        let alice_key = MLDSAIdentityKeyPair::new();
        let bob_key = MLDSAIdentityKeyPair::new();

        let mut signers = TrustedRoomSigners::new();
        signers.add_verified_device(
            ExpectedDeviceIdentity::new(ALICE, ALICE_DEVICE),
            alice_key.public_key_bytes(),
        );
        signers.add_verified_device(
            ExpectedDeviceIdentity::new(BOB, BOB_DEVICE),
            bob_key.public_key_bytes(),
        );

        let create = signed_create(&alice_key)?;
        let mut state = VerifiedRoomState::from_create_event(&signers, &create)?;

        let fake_join = sign_room_state_event(
            unsigned_join_event(ROOM_ID, "$join-bob", "$create", BOB, BOB_DEVICE, 1, 2),
            &bob_key,
        )?;

        assert!(state.apply_event(&signers, &fake_join).is_err());
        assert!(!state.is_active_device(BOB, BOB_DEVICE));

        Ok(())
    }
}
