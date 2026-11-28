//! Production E2EE entrypoint and safe API surface for Phases 2/3.
//!
//! Application code should use this module instead of calling lower-level
//! compatibility helpers directly. The wrapper always applies
//! `E2eePolicy::production()`, rejects legacy/non-canonical frames, requires
//! caller-supplied expected identities, requires PQ room-key transport, and
//! exposes replay-aware initial and EC-PQ epoch ratchet receive helpers. Phase 2 keeps
//! production application code on this wrapper instead of legacy/test-support helpers.

use anyhow::Result;

use crate::backup_envelope::{
    open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupExportEnvelope,
    BackupRecoveryKey,
};
use zeroize::Zeroize;

use crate::anti_rollback::MonotonicVersionStore;
use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::e2ee_policy::E2eePolicy;
use crate::e2ee_rollback_store::{
    load_rollback_protected_state as rollback_store_load_state,
    save_initial_rollback_protected_state as rollback_store_save_initial_state,
    save_next_rollback_protected_state as rollback_store_save_next_state,
    LoadedRollbackProtectedState, RollbackProtectedStateId,
};
use crate::e2ee_secret_store::{E2eeSecretStore, SecretBytes};
use crate::e2ee_security_event::{E2eeSecurityEvent, E2eeSecurityEventKind};
use crate::e2ee_state_envelope::{
    decode_versioned_e2ee_state_envelope, encode_versioned_e2ee_state_envelope,
    inspect_versioned_e2ee_state_envelope, E2eeStateEnvelopeContext, VersionedE2eeStateEnvelope,
};
use crate::e2ee_state_transaction::{
    commit_transaction_or_zeroize_plaintext, commit_transaction_or_zeroize_plaintexts,
    stage_production_receive_commit_markers, zeroize_plaintexts, E2eeStateTransaction,
    TransactionalDecryptResult,
};
use crate::ec_pq_epoch_ratchet::{
    DecryptResult, EcPqEpochRatchetState, PreparedEcPqEpochSend, StagedDecryptResult,
};
use crate::hybrid_olm_mlkem::{
    create_outbound_olm_mlkem_setup_for, open_initial_payload_for_with_policy,
    seal_initial_payload_for, HybridOlmMlKemInboundOpen, HybridOlmMlKemOutboundSetup,
};
use crate::identity_verification::{
    evaluate_device_identity_evidence, DeviceIdentityEvidence, DeviceIdentityVerificationDecision,
    IdentityVerificationRequirement,
};
use crate::pq::PQKeyPair;
use crate::replay_protection::ReplayProtectionState;
use crate::room_group_policy::{
    decrypt_room_message_with_policy as group_decrypt_room_message_with_policy,
    encrypt_room_message_with_policy as group_encrypt_room_message_with_policy,
    open_room_key_for_room_epoch as group_open_room_key_for_room_epoch,
    reject_forwarded_room_key_unsupported as group_reject_forwarded_room_key_unsupported,
    reject_room_key_request_unsupported as group_reject_room_key_request_unsupported,
    seal_room_key_for_room_epoch, EpochBoundEncryptedRoomKeyForDevice, RoomKeyReceiveContext,
    RoomKeyShareContext, RoomMessageReceiveContext, RoomOutboundEncryptContext,
};
use crate::room_key_distribution::{
    open_room_key_from_device_with_policy, seal_room_key_for_device_with_policy,
    EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport,
};
use crate::room_session::{
    RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession,
};
use crate::trust_store::{RoomKeySharingPolicy, TrustStore};
use crate::verified_room_state::VerifiedRoomState;

#[derive(Debug, Clone, Copy, Default)]
#[must_use = "ProductionE2eeContext should be used to access production-safe E2EE APIs"]
pub struct ProductionE2eeContext;

impl ProductionE2eeContext {
    pub fn new() -> Self {
        Self
    }

    #[must_use]
    pub fn policy(self) -> E2eePolicy {
        E2eePolicy::production()
    }

    /// Phase 9 client-side backup/export encryption wrapper.
    ///
    /// CLIENT E2EE: encrypts typed secret/state records into an authenticated
    /// backup envelope. SYSTEM/APP: stores/uploads/downloads the returned
    /// envelope bytes and owns recovery UX. The server never receives recovery
    /// keys or plaintext secret records.
    pub fn seal_backup_records(
        self,
        context: BackupExportContext,
        recovery_key: &BackupRecoveryKey,
        records: &[crate::e2ee_secret_store::E2eeSecretRecord],
    ) -> Result<BackupExportEnvelope> {
        seal_e2ee_backup_records(context, recovery_key, records)
    }

    /// Phase 9 client-side backup/export restore wrapper.
    ///
    /// The expected context must match the envelope header exactly. Wrong
    /// user/device/backup id/version, wrong recovery key, tampered ciphertext,
    /// or malformed records are rejected before any records are returned.
    pub fn open_backup_records(
        self,
        expected_context: &BackupExportContext,
        recovery_key: &BackupRecoveryKey,
        envelope_bytes: &[u8],
    ) -> Result<Vec<crate::e2ee_secret_store::E2eeSecretRecord>> {
        open_e2ee_backup_records(expected_context, recovery_key, envelope_bytes)
    }

    /// Phase 8 identity-evidence evaluation wrapper.
    ///
    /// SERVER: may provide public bundles and proof material.
    /// CLIENT E2EE: verifies expected identity, bundle signatures, proof
    /// subject/fingerprint binding, freshness, and downgrade resistance. This
    /// does not implement a KT backend; it evaluates evidence supplied by the
    /// app/system layer.
    pub fn evaluate_device_identity_evidence(
        self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
        requirement: IdentityVerificationRequirement,
        evidence: DeviceIdentityEvidence<'_>,
    ) -> Result<DeviceIdentityVerificationDecision> {
        evaluate_device_identity_evidence(expected, bundle, requirement, evidence)
    }

    pub fn create_outbound_olm_mlkem_setup(
        self,
        classical_olm_session_id: &str,
        initiator_expected: ExpectedDeviceIdentity<'_>,
        initiator_bundle: &DevicePublicBundle,
        responder_expected: ExpectedDeviceIdentity<'_>,
        responder_bundle: &DevicePublicBundle,
    ) -> Result<HybridOlmMlKemOutboundSetup> {
        create_outbound_olm_mlkem_setup_for(
            classical_olm_session_id,
            initiator_expected,
            initiator_bundle,
            responder_expected,
            responder_bundle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_initial_payload(
        self,
        setup: &HybridOlmMlKemOutboundSetup,
        classical_olm_session_id: &str,
        initiator_expected: ExpectedDeviceIdentity<'_>,
        initiator_bundle: &DevicePublicBundle,
        responder_expected: ExpectedDeviceIdentity<'_>,
        responder_bundle: &DevicePublicBundle,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        seal_initial_payload_for(
            setup,
            classical_olm_session_id,
            initiator_expected,
            initiator_bundle,
            responder_expected,
            responder_bundle,
            plaintext,
        )
    }

    /// Production initial-envelope opening with mandatory replay protection.
    ///
    /// The replay identifier is checked before cryptographic opening, staged
    /// only after bundle verification and AEAD authentication succeed, and
    /// committed durably before plaintext is returned. This makes omission of
    /// initial-handshake replay protection impossible through the high-level
    /// production entry point.
    #[allow(clippy::too_many_arguments)]
    pub fn open_initial_payload(
        self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        classical_olm_session_id: &str,
        initiator_expected: ExpectedDeviceIdentity<'_>,
        initiator_bundle: &DevicePublicBundle,
        responder_expected: ExpectedDeviceIdentity<'_>,
        responder_bundle: &DevicePublicBundle,
        responder_pq_private_key: &PQKeyPair,
        envelope_bytes: &[u8],
    ) -> Result<HybridOlmMlKemInboundOpen> {
        replay.reject_if_seen_initial_hybrid_setup(peer_device_id, envelope_bytes)?;

        let mut opened = open_initial_payload_for_with_policy(
            self.policy(),
            classical_olm_session_id,
            initiator_expected,
            initiator_bundle,
            responder_expected,
            responder_bundle,
            responder_pq_private_key,
            envelope_bytes,
        )?;

        let mut replay_tx = replay.begin_transaction();
        if let Err(error) = replay_tx.stage_initial_hybrid_setup(peer_device_id, envelope_bytes) {
            opened.plaintext.zeroize();
            return Err(error);
        }

        if let Err(error) = replay_tx.commit() {
            opened.plaintext.zeroize();
            return Err(error);
        }

        Ok(opened)
    }

    /// Prepare an outbound EC-PQ epoch ciphertext without advancing ratchet state.
    ///
    /// Production integrations should durably stage `prepared.envelope_bytes()`
    /// together with their outbound state/journal record, then call
    /// `commit_ec_pq_epoch_message` and only afterwards expose the ciphertext to
    /// the network. Dropping the prepared value leaves the ratchet unchanged.
    pub fn prepare_ec_pq_epoch_message(
        self,
        state: &EcPqEpochRatchetState,
        olm_session_id: &str,
        plaintext: &[u8],
    ) -> Result<PreparedEcPqEpochSend> {
        state.prepare_encrypt_next(olm_session_id, plaintext)
    }

    /// Commit an outbound EC-PQ epoch transition after the host has durably
    /// staged the ciphertext and associated state metadata.
    pub fn commit_ec_pq_epoch_message(
        self,
        state: &mut EcPqEpochRatchetState,
        prepared: &mut PreparedEcPqEpochSend,
    ) -> Result<()> {
        state.commit_prepared_send(prepared)
    }

    pub fn decrypt_ec_pq_epoch_message_with_replay(
        self,
        state: &mut EcPqEpochRatchetState,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        state.decrypt_or_buffer_with_replay(replay, peer_device_id, olm_session_id, envelope_bytes)
    }

    /// Phase 3 transactional receive wrapper.
    ///
    /// This method keeps the production receive path replay-aware and adds an
    /// explicit application/storage transaction boundary before plaintext is
    /// returned to the caller. If the transaction commit fails, decrypted
    /// plaintext is zeroized and the error is returned instead. Buffered
    /// messages are not marked as committed plaintext and the transaction is
    /// rolled back.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_ec_pq_epoch_message_transactional<T: E2eeStateTransaction>(
        self,
        state: &mut EcPqEpochRatchetState,
        replay: &mut ReplayProtectionState,
        tx: &mut T,
        owner_user_id: &str,
        owner_device_id: &str,
        peer_device_id: &str,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<TransactionalDecryptResult> {
        match state.prepare_decrypt_or_buffer_with_replay_policy(
            replay,
            peer_device_id,
            self.policy(),
            olm_session_id,
            envelope_bytes,
        )? {
            StagedDecryptResult::Ready(mut staged) => {
                state.validate_staged_decrypt_commit(&staged)?;

                let mut replay_tx = replay.begin_transaction();
                if let Err(error) = replay_tx.stage_ec_pq_epoch_envelope(
                    peer_device_id,
                    olm_session_id,
                    staged.envelope(),
                ) {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                if let Err(error) = stage_production_receive_commit_markers(
                    tx,
                    owner_user_id,
                    owner_device_id,
                    peer_device_id,
                    olm_session_id,
                ) {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                commit_transaction_or_zeroize_plaintext(tx, staged.plaintext_mut())?;

                if let Err(error) = replay_tx.commit() {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                if let Err(error) = state.commit_staged_decrypt(&staged) {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                Ok(TransactionalDecryptResult::CommittedPlaintext(
                    staged.into_plaintext(),
                ))
            }
            StagedDecryptResult::Pending => {
                tx.rollback()?;
                Ok(TransactionalDecryptResult::Buffered)
            }
        }
    }

    pub fn try_decrypt_pending_with_replay(
        self,
        state: &mut EcPqEpochRatchetState,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        state.try_decrypt_pending_with_replay(replay, peer_device_id, olm_session_id)
    }

    /// Phase 3 transactional pending-message retry wrapper.
    ///
    /// If one or more pending messages decrypt successfully, their plaintext is
    /// returned only after the supplied E2EE state transaction commits. If no
    /// pending message decrypts, the transaction is rolled back.
    #[allow(clippy::too_many_arguments)]
    pub fn try_decrypt_pending_transactional<T: E2eeStateTransaction>(
        self,
        state: &mut EcPqEpochRatchetState,
        replay: &mut ReplayProtectionState,
        tx: &mut T,
        owner_user_id: &str,
        owner_device_id: &str,
        peer_device_id: &str,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        let mut plaintexts =
            self.try_decrypt_pending_with_replay(state, replay, peer_device_id, olm_session_id)?;

        if plaintexts.is_empty() {
            tx.rollback()?;
            return Ok(plaintexts);
        }

        if let Err(error) = stage_production_receive_commit_markers(
            tx,
            owner_user_id,
            owner_device_id,
            peer_device_id,
            olm_session_id,
        ) {
            zeroize_plaintexts(&mut plaintexts);
            return Err(error);
        }

        commit_transaction_or_zeroize_plaintexts(tx, &mut plaintexts)?;

        Ok(plaintexts)
    }

    pub fn seal_room_key_for_device<T: OneToOneRoomKeyTransport>(
        self,
        transport: &mut T,
        room_key: &RoomKeyPayload,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<EncryptedRoomKeyForDevice> {
        seal_room_key_for_device_with_policy(
            self.policy(),
            transport,
            room_key,
            recipient_user_id,
            recipient_device_id,
        )
    }

    /// Phase 5 trust-gated room-key sender.
    ///
    /// The transport policy still verifies that room-key delivery is
    /// PQ-protected, but Phase 5 adds a separate client-side trust-store gate
    /// before any room key is sealed for a device. This keeps the E2EE
    /// decision local to the client: the server may route ciphertext, but it
    /// cannot cause the client to share room keys with unverified, blocked,
    /// revoked, removed, or otherwise ineligible devices.
    pub fn seal_room_key_for_trusted_device<T: OneToOneRoomKeyTransport>(
        self,
        trust_store: &TrustStore,
        trust_policy: RoomKeySharingPolicy,
        transport: &mut T,
        room_key: &RoomKeyPayload,
        recipient_expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<EncryptedRoomKeyForDevice> {
        trust_store.ensure_expected_device_can_receive_room_key_with_policy(
            recipient_expected,
            trust_policy,
        )?;

        self.seal_room_key_for_device(
            transport,
            room_key,
            recipient_expected.user_id,
            recipient_expected.device_id,
        )
    }

    /// Phase 6 room/group-key sender with caller-supplied context.
    ///
    /// Compatibility/advanced API: this still accepts a manual
    /// `RoomKeyShareContext`. New production integrations should prefer
    /// `seal_room_key_for_verified_room_member(...)`, which derives this
    /// context from `VerifiedRoomState` instead of trusting app/server booleans.
    pub fn seal_room_key_for_room_epoch<T: OneToOneRoomKeyTransport>(
        self,
        trust_store: &TrustStore,
        trust_policy: RoomKeySharingPolicy,
        transport: &mut T,
        room_key: &RoomKeyPayload,
        recipient_expected: ExpectedDeviceIdentity<'_>,
        context: &RoomKeyShareContext,
    ) -> Result<EpochBoundEncryptedRoomKeyForDevice> {
        seal_room_key_for_room_epoch(
            self.policy(),
            trust_store,
            trust_policy,
            transport,
            room_key,
            recipient_expected,
            context,
        )
    }

    /// Production-safe verified room-key sender.
    ///
    /// This is the preferred API for group rooms. The membership decision and
    /// room/member epochs are derived from `VerifiedRoomState`, and the
    /// resulting epoch-bound room-key event is also bound to
    /// `VerifiedRoomState::state_hash()`. A malicious server cannot make this
    /// wrapper share a room key merely by claiming that a recipient is a member.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_room_key_for_verified_room_member<T: OneToOneRoomKeyTransport>(
        self,
        trust_store: &TrustStore,
        trust_policy: RoomKeySharingPolicy,
        verified_room_state: &VerifiedRoomState,
        transport: &mut T,
        room_key: &RoomKeyPayload,
        recipient_expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<EpochBoundEncryptedRoomKeyForDevice> {
        let context =
            verified_room_state.build_room_key_share_context(room_key, recipient_expected)?;

        seal_room_key_for_room_epoch(
            self.policy(),
            trust_store,
            trust_policy,
            transport,
            room_key,
            recipient_expected,
            &context,
        )
    }

    pub fn open_room_key_from_device<T: OneToOneRoomKeyTransport>(
        self,
        transport: &mut T,
        encrypted: &EncryptedRoomKeyForDevice,
        expected_recipient_user_id: &str,
        expected_recipient_device_id: &str,
    ) -> Result<RoomInboundSession> {
        open_room_key_from_device_with_policy(
            self.policy(),
            transport,
            encrypted,
            expected_recipient_user_id,
            expected_recipient_device_id,
        )
    }

    /// Replay-protected production room-key receiver.
    ///
    /// Opening a room-key event can install a `RoomInboundSession`. If the same
    /// encrypted room-key event is accepted twice, an application may
    /// accidentally reset the room session and make old room messages decrypt
    /// again. This wrapper therefore checks the room-key event replay log, opens
    /// and authenticates the event, durably records the event, and only then
    /// returns the installable inbound room session.
    pub fn open_room_key_from_device_replay_protected<T: OneToOneRoomKeyTransport>(
        self,
        transport: &mut T,
        replay: &mut ReplayProtectionState,
        encrypted: &EncryptedRoomKeyForDevice,
        expected_recipient_user_id: &str,
        expected_recipient_device_id: &str,
    ) -> Result<RoomInboundSession> {
        replay.reject_if_seen_room_key_event(encrypted)?;

        let inbound = open_room_key_from_device_with_policy(
            self.policy(),
            transport,
            encrypted,
            expected_recipient_user_id,
            expected_recipient_device_id,
        )?;

        replay.record_room_key_event(encrypted)?;

        Ok(inbound)
    }

    /// Group Core Upgrade G1: inbound room-key receive policy with manual context.
    ///
    /// Compatibility/advanced API: new production integrations should prefer
    /// `open_room_key_for_verified_room_state(...)`, which derives the receive
    /// context and room-state hash from `VerifiedRoomState`. Replay protection
    /// is applied to the encrypted room-key event before and after authentication.
    pub fn open_room_key_for_room_epoch<T: OneToOneRoomKeyTransport>(
        self,
        transport: &mut T,
        replay: &mut ReplayProtectionState,
        encrypted: &EpochBoundEncryptedRoomKeyForDevice,
        context: &RoomKeyReceiveContext,
    ) -> Result<RoomInboundSession> {
        replay.reject_if_seen_room_key_event(&encrypted.encrypted)?;

        let inbound =
            group_open_room_key_for_room_epoch(self.policy(), transport, encrypted, context)?;

        replay.record_room_key_event(&encrypted.encrypted)?;

        Ok(inbound)
    }

    /// Production-safe verified room-key receiver.
    ///
    /// This wrapper derives `RoomKeyReceiveContext` from `VerifiedRoomState`,
    /// verifies sender/recipient membership and `room_state_hash`, applies room
    /// key replay protection, and only then opens the encrypted room key.
    pub fn open_room_key_for_verified_room_state<T: OneToOneRoomKeyTransport>(
        self,
        transport: &mut T,
        replay: &mut ReplayProtectionState,
        verified_room_state: &VerifiedRoomState,
        encrypted: &EpochBoundEncryptedRoomKeyForDevice,
        local_recipient: ExpectedDeviceIdentity<'_>,
    ) -> Result<RoomInboundSession> {
        replay.reject_if_seen_room_key_event(&encrypted.encrypted)?;

        let context =
            verified_room_state.build_room_key_receive_context(encrypted, local_recipient)?;

        let inbound =
            group_open_room_key_for_room_epoch(self.policy(), transport, encrypted, &context)?;

        replay.record_room_key_event(&encrypted.encrypted)?;

        Ok(inbound)
    }

    /// Group Core Upgrade G2: room-message receive policy.
    ///
    /// This does not replace server membership logic. The caller supplies the
    /// trusted current room/member/device facts; the core checks them before
    /// decrypting and applying room-session replay/skip-key state.
    pub fn decrypt_room_message_with_policy(
        self,
        session: &mut RoomInboundSession,
        envelope: &RoomMessageEnvelope,
        context: &RoomMessageReceiveContext,
    ) -> Result<Vec<u8>> {
        group_decrypt_room_message_with_policy(session, envelope, context)
    }

    /// Production-safe verified room-message receiver.
    ///
    /// The sender membership/device checks are derived from `VerifiedRoomState`;
    /// the caller supplies only the local session-retirement decision.
    pub fn decrypt_room_message_for_verified_room_state(
        self,
        session: &mut RoomInboundSession,
        envelope: &RoomMessageEnvelope,
        verified_room_state: &VerifiedRoomState,
        session_is_allowed: bool,
    ) -> Result<Vec<u8>> {
        let context =
            verified_room_state.build_room_message_receive_context(envelope, session_is_allowed)?;
        group_decrypt_room_message_with_policy(session, envelope, &context)
    }

    /// Group Core Upgrade G4: outbound session retirement guard.
    ///
    /// Use this production wrapper when the app has room/member epoch or
    /// session-retirement state. If `context.session_is_active` is false, the
    /// core refuses to encrypt with a retired room session.
    pub fn encrypt_room_message_with_policy(
        self,
        session: &mut RoomOutboundSession,
        plaintext: &[u8],
        context: &RoomOutboundEncryptContext,
    ) -> Result<RoomMessageEnvelope> {
        group_encrypt_room_message_with_policy(session, plaintext, context)
    }

    /// Production-safe verified room-message sender.
    ///
    /// The sender membership/device checks are derived from `VerifiedRoomState`;
    /// the caller supplies only the local session-active/non-retired decision.
    pub fn encrypt_room_message_for_verified_room_state(
        self,
        session: &mut RoomOutboundSession,
        plaintext: &[u8],
        verified_room_state: &VerifiedRoomState,
        session_is_active: bool,
    ) -> Result<RoomMessageEnvelope> {
        let context =
            verified_room_state.build_room_outbound_encrypt_context(session, session_is_active)?;
        group_encrypt_room_message_with_policy(session, plaintext, &context)
    }

    /// P1 rollback-aware state persistence: save the first trusted version of
    /// an E2EE state record.
    ///
    /// The state bytes are stored through `E2eeSecretStore` with AAD bound to
    /// owner, device, record type, record id, and marker generation. The
    /// returned marker is trusted only after the host-provided monotonic store
    /// accepts generation 1.
    pub fn save_initial_rollback_protected_state<S, M>(
        self,
        secret_store: &S,
        monotonic_store: &mut M,
        id: &RollbackProtectedStateId,
        state_plaintext: impl Into<SecretBytes>,
    ) -> Result<crate::anti_rollback::AntiRollbackMarker>
    where
        S: E2eeSecretStore,
        M: MonotonicVersionStore,
    {
        rollback_store_save_initial_state(secret_store, monotonic_store, id, state_plaintext)
    }

    /// P1 rollback-aware state persistence: load the current trusted version of
    /// an E2EE state record.
    ///
    /// This fails closed if the encrypted state store has been rolled back, if
    /// the marker is missing/tampered, or if the marker generation differs from
    /// the monotonic version store.
    pub fn load_rollback_protected_state<S, M>(
        self,
        secret_store: &S,
        monotonic_store: &M,
        id: &RollbackProtectedStateId,
    ) -> Result<LoadedRollbackProtectedState>
    where
        S: E2eeSecretStore,
        M: MonotonicVersionStore,
    {
        rollback_store_load_state(secret_store, monotonic_store, id)
    }

    /// P1 rollback-aware state persistence: save the next trusted version of an
    /// already loaded E2EE state record.
    ///
    /// This rejects stale updates when another writer has already advanced the
    /// monotonic generation. Host apps should still serialize writes per scope
    /// or provide a transactional store for high-concurrency deployments.
    pub fn save_next_rollback_protected_state<S, M>(
        self,
        secret_store: &S,
        monotonic_store: &mut M,
        loaded: &LoadedRollbackProtectedState,
        next_state_plaintext: impl Into<SecretBytes>,
    ) -> Result<crate::anti_rollback::AntiRollbackMarker>
    where
        S: E2eeSecretStore,
        M: MonotonicVersionStore,
    {
        rollback_store_save_next_state(secret_store, monotonic_store, loaded, next_state_plaintext)
    }

    /// P3 versioned E2EE state envelope encoder.
    ///
    /// This wraps secret/state bytes with stable magic, schema version, record
    /// type, record id, logical version, anti-rollback generation, and payload
    /// hash before the bytes are handed to the encrypted secret store.
    pub fn encode_versioned_state_envelope(
        self,
        context: &E2eeStateEnvelopeContext,
        payload: impl Into<SecretBytes>,
    ) -> Result<SecretBytes> {
        encode_versioned_e2ee_state_envelope(context, payload)
    }

    /// P3 versioned E2EE state envelope decoder with expected-context check.
    pub fn decode_versioned_state_envelope(
        self,
        expected_context: &E2eeStateEnvelopeContext,
        envelope: &[u8],
    ) -> Result<VersionedE2eeStateEnvelope> {
        decode_versioned_e2ee_state_envelope(expected_context, envelope)
    }

    /// P3 migration/diagnostics helper: inspect a versioned state envelope
    /// without enforcing an expected context. New production load paths should
    /// prefer `decode_versioned_state_envelope(...)`.
    pub fn inspect_versioned_state_envelope(
        self,
        envelope: &[u8],
    ) -> Result<VersionedE2eeStateEnvelope> {
        inspect_versioned_e2ee_state_envelope(envelope)
    }

    /// P3 redacted security-event constructor.
    ///
    /// The returned event is safe for structured logs/counters because it
    /// redacts room/user/device/session identifiers.
    #[must_use]
    pub fn security_event(
        self,
        kind: E2eeSecurityEventKind,
        reason: &'static str,
    ) -> E2eeSecurityEvent {
        E2eeSecurityEvent::new(kind, reason)
    }

    /// Group Core Upgrade G5: fail closed for room-key request unless a full
    /// policy is implemented by the E2EE core.
    pub fn reject_room_key_request_unsupported(self) -> Result<()> {
        group_reject_room_key_request_unsupported()
    }

    /// Group Core Upgrade G5: fail closed for forwarded room keys unless a full
    /// verified forwarding policy is implemented by the E2EE core.
    pub fn reject_forwarded_room_key_unsupported(self) -> Result<()> {
        group_reject_forwarded_room_key_unsupported()
    }
}

/// Safe production imports for app integration.
///
/// Application code should prefer importing from this prelude instead of
/// directly reaching into test-support, migration, compatibility, or raw
/// parser/envelope modules. This prelude intentionally exports domain types,
/// traits, and `ProductionE2eeContext`, but not low-level free functions that
/// can bypass the production policy wrappers.
pub mod prelude {
    pub use super::ProductionE2eeContext;
    pub use crate::anti_rollback::{
        AntiRollbackDomain, AntiRollbackMarker, AntiRollbackScope, MonotonicVersionStore,
    };
    pub use crate::backup_envelope::{
        BackupEnvelopeHeader, BackupExportContext, BackupExportEnvelope, BackupRecoveryKey,
    };
    pub use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
    pub use crate::e2ee_policy::E2eePolicy;
    pub use crate::e2ee_rollback_store::{LoadedRollbackProtectedState, RollbackProtectedStateId};
    pub use crate::e2ee_secret_store::{
        E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore, SecretBytes,
    };
    pub use crate::e2ee_security_event::{
        E2eeSecurityEvent, E2eeSecurityEventKind, RedactedIdentifier,
    };
    pub use crate::e2ee_state_envelope::{E2eeStateEnvelopeContext, VersionedE2eeStateEnvelope};
    pub use crate::e2ee_state_transaction::{
        E2eeStateRecord, E2eeStateRecordKey, E2eeStateRecordType, E2eeStateTransaction,
        TransactionalDecryptResult,
    };
    pub use crate::ec_pq_epoch_ratchet::{
        DecryptResult, EcPqEpochRatchetState, PreparedEcPqEpochSend,
    };
    pub use crate::hybrid_olm_mlkem::{HybridOlmMlKemInboundOpen, HybridOlmMlKemOutboundSetup};
    pub use crate::identity_verification::{
        CrossSigningVerification, CrossSigningVerifier, DeviceIdentityEvidence,
        DeviceIdentityFingerprint, DeviceIdentityVerificationDecision,
        DeviceIdentityVerificationStatus, IdentityAssuranceLevel, IdentityVerificationRequirement,
        KeyTransparencyFreshness, KeyTransparencyVerification, KeyTransparencyVerifier,
        SafetyNumberEvidence,
    };
    pub use crate::pq::PQKeyPair;
    pub use crate::replay_protection::ReplayProtectionState;
    pub use crate::room_group_policy::{
        EpochBoundEncryptedRoomKeyForDevice, RoomKeyShareDecision, RoomKeyWithheldReason,
    };
    pub use crate::room_key_distribution::{EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport};
    pub use crate::room_session::{
        RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession,
    };
    pub use crate::trust_store::{RoomKeySharingPolicy, TrustStore, VerificationState};
    pub use crate::verified_room_state::{
        SignedRoomStateEvent, TrustedRoomSigners, UnsignedRoomStateEvent,
        VerifiedDeviceMembershipState, VerifiedMemberState, VerifiedRoomState,
    };
}

/// Advanced production imports for low-level integrations, diagnostics, and
/// compatibility tests.
///
/// New application code should prefer `production::prelude` plus
/// `ProductionE2eeContext` verified-state wrappers. This module deliberately
/// contains lower-level helpers that are useful for audits/migrations but are
/// not the default supported app integration surface.
pub mod advanced {
    pub use super::ProductionE2eeContext;
    pub use crate::backup_envelope::{
        backup_envelope_aad, open_e2ee_backup_records, seal_e2ee_backup_records,
    };
    pub use crate::e2ee_rollback_store::{
        decode_anti_rollback_marker, encode_anti_rollback_marker, load_rollback_protected_state,
        save_initial_rollback_protected_state, save_next_rollback_protected_state,
    };
    pub use crate::e2ee_state_envelope::{
        decode_versioned_e2ee_state_envelope, e2ee_state_payload_sha256,
        encode_versioned_e2ee_state_envelope, inspect_versioned_e2ee_state_envelope,
        E2EE_STATE_ENVELOPE_MAGIC, E2EE_STATE_ENVELOPE_VERSION_V1,
    };
    pub use crate::e2ee_state_transaction::{
        stage_production_receive_state_batch, verify_production_receive_state_batch,
        AtomicE2eeStateBatch, AtomicFileE2eeStateStore, AtomicFileE2eeStateTransaction,
    };
    pub use crate::identity_verification::{
        device_identity_fingerprint, evaluate_device_identity_evidence,
    };
    pub use crate::replay_protection::ReplayCompactionReport;
    pub use crate::room_group_policy::{
        EpochBoundEncryptedRoomKeyForDevice, RoomKeyReceiveContext, RoomKeyShareContext,
        RoomKeyShareDecision, RoomKeyWithheldReason, RoomMessageReceiveContext,
        RoomOutboundEncryptContext,
    };
    pub use crate::verified_room_state::{
        sign_room_state_event, unsigned_invite_event, unsigned_join_event, unsigned_kick_event,
        unsigned_leave_event, unsigned_room_create_event,
    };
}
