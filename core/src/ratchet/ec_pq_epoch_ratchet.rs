use std::collections::VecDeque;
use std::fmt;

use anyhow::{bail, Result};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::e2ee_policy::E2eePolicy;
use crate::ec_message_ratchet::{
    ECMessageRatchetState, ECRatchetReceiveStep, PreparedECRatchetSendStep,
};
use crate::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use crate::general_sparse_pq::{
    GeneralSparsePQState, PQEpochUpdate, PreparedSparsePQSendStep, SparsePQReceiveResult,
    SparsePQReceiveStep,
};
use crate::hybrid_aead::{decrypt_payload, encrypt_payload};
use crate::kdf::hkdf_derive_32;
use crate::replay_protection::ReplayProtectionState;

const GENERAL_SPARSE_TRIPLE_HYBRID_EXTRACT_SALT_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-triple-hybrid-extract-salt-hkdf-sha256-v2";

const GENERAL_SPARSE_TRIPLE_HYBRID_EXPAND_INFO_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-triple-hybrid-expand-info-hkdf-sha256-v2";

const GENERAL_SPARSE_TRIPLE_AAD_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-triple-aad-mlkem768-v2";

pub const DEFAULT_MAX_PENDING_MESSAGES: usize = 128;
pub const DEFAULT_MAX_SKIPPED_MESSAGE_KEYS: usize = 1024;
pub const DEFAULT_MAX_FUTURE_EPOCH_GAP: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcPqEpochRatchetLimits {
    pub max_pending_messages: usize,
    pub max_skipped_message_keys: usize,
    pub max_future_epoch_gap: u64,
}

impl Default for EcPqEpochRatchetLimits {
    fn default() -> Self {
        Self {
            max_pending_messages: DEFAULT_MAX_PENDING_MESSAGES,
            max_skipped_message_keys: DEFAULT_MAX_SKIPPED_MESSAGE_KEYS,
            max_future_epoch_gap: DEFAULT_MAX_FUTURE_EPOCH_GAP,
        }
    }
}

#[allow(deprecated)]
fn parse_ec_pq_epoch_envelope_with_policy(
    policy: E2eePolicy,
    envelope_bytes: &[u8],
) -> Result<EcPqEpochEnvelope> {
    policy.ensure_canonical_frame(envelope_bytes, "EcPqEpochEnvelope")?;

    if policy.allow_legacy_frames {
        #[cfg(any(test, not(feature = "production")))]
        {
            EcPqEpochEnvelope::from_canonical_or_legacy_bytes(envelope_bytes)
        }
        #[cfg(all(feature = "production", not(test)))]
        {
            bail!("EcPqEpochEnvelope rejected: legacy parsing is not compiled in production");
        }
    } else {
        EcPqEpochEnvelope::from_canonical_frame_bytes(envelope_bytes)
    }
}

/// Prepared outbound EC-PQ epoch message.
///
/// The ciphertext and both ratchet transitions are produced without mutating
/// long-lived state. Production callers MUST durably persist the outbound
/// ciphertext and any required state metadata before calling
/// [`EcPqEpochRatchetState::commit_prepared_send`]. Dropping this value leaves
/// the ratchet unchanged.
#[must_use = "prepared outbound state must be durably staged and explicitly committed"]
pub struct PreparedEcPqEpochSend {
    envelope_bytes: Vec<u8>,
    ec_step: PreparedECRatchetSendStep,
    pq_step: PreparedSparsePQSendStep,
}

impl PreparedEcPqEpochSend {
    pub fn envelope_bytes(&self) -> &[u8] {
        &self.envelope_bytes
    }

    pub fn message_number(&self) -> u64 {
        self.ec_step.message_number()
    }
}

impl fmt::Debug for PreparedEcPqEpochSend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedEcPqEpochSend")
            .field("message_number", &self.message_number())
            .field(
                "envelope_bytes",
                &format_args!("<{} ciphertext bytes>", self.envelope_bytes.len()),
            )
            .field("ec_step", &"<redacted>")
            .field("pq_step", &"<redacted>")
            .finish()
    }
}

pub enum DecryptResult {
    Decrypted(Vec<u8>),
    Buffered,
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum StagedDecryptResult {
    Ready(StagedEcPqEpochDecrypt),
    Pending,
}

pub(crate) struct StagedEcPqEpochDecrypt {
    envelope: EcPqEpochEnvelope,
    plaintext: Vec<u8>,
    ec_step: ECRatchetReceiveStep,
    pq_receive_step: SparsePQReceiveStep,
}

impl StagedEcPqEpochDecrypt {
    pub(crate) fn envelope(&self) -> &EcPqEpochEnvelope {
        &self.envelope
    }

    pub(crate) fn plaintext_mut(&mut self) -> &mut Vec<u8> {
        &mut self.plaintext
    }

    pub(crate) fn into_plaintext(mut self) -> Vec<u8> {
        std::mem::take(&mut self.plaintext)
    }
}

impl fmt::Debug for StagedEcPqEpochDecrypt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedEcPqEpochDecrypt")
            .field("message_number", &self.envelope.message_number)
            .field("epoch_id", &self.envelope.epoch_id)
            .field("epoch_message_index", &self.envelope.epoch_message_index)
            .field(
                "plaintext",
                &format_args!("<{} redacted plaintext bytes>", self.plaintext.len()),
            )
            .field("ec_step", &"<redacted>")
            .field("pq_receive_step", &"<redacted>")
            .finish()
    }
}

impl Drop for StagedEcPqEpochDecrypt {
    fn drop(&mut self) {
        self.plaintext.zeroize();
    }
}

impl fmt::Debug for DecryptResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decrypted(plaintext) => f
                .debug_tuple("Decrypted")
                .field(&format_args!(
                    "<{} redacted plaintext bytes>",
                    plaintext.len()
                ))
                .finish(),
            Self::Buffered => f.write_str("Buffered"),
        }
    }
}

pub struct EcPqEpochRatchetState {
    ec_state: ECMessageRatchetState,
    pq_state: GeneralSparsePQState,

    pending_messages: VecDeque<Vec<u8>>,

    limits: EcPqEpochRatchetLimits,

    highest_decrypted_message_number: Option<u64>,
    highest_decrypted_epoch_id: Option<u64>,
}

impl fmt::Debug for EcPqEpochRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcPqEpochRatchetState")
            .field("ec_state", &"<redacted>")
            .field("pq_state", &"<redacted>")
            .field(
                "pending_messages",
                &format_args!("<{} buffered ciphertexts>", self.pending_messages.len()),
            )
            .field("limits", &self.limits)
            .field(
                "highest_decrypted_message_number",
                &self.highest_decrypted_message_number,
            )
            .field(
                "highest_decrypted_epoch_id",
                &self.highest_decrypted_epoch_id,
            )
            .finish()
    }
}

impl EcPqEpochRatchetState {
    pub fn new(ec_state: ECMessageRatchetState, pq_state: GeneralSparsePQState) -> Self {
        let mut state = Self {
            ec_state,
            pq_state,
            pending_messages: VecDeque::new(),
            limits: EcPqEpochRatchetLimits::default(),
            highest_decrypted_message_number: None,
            highest_decrypted_epoch_id: None,
        };

        state
            .ec_state
            .set_max_skipped_message_keys(state.limits.max_skipped_message_keys);

        state
    }

    /// Construct with explicit attacker-controlled-state bounds.
    ///
    /// Invalid zero bounds are reported as errors rather than panicking.
    pub fn new_with_limits(
        ec_state: ECMessageRatchetState,
        pq_state: GeneralSparsePQState,
        limits: EcPqEpochRatchetLimits,
    ) -> Result<Self> {
        let mut state = Self::new(ec_state, pq_state);
        state.try_set_limits(limits)?;
        Ok(state)
    }

    pub fn limits(&self) -> EcPqEpochRatchetLimits {
        self.limits
    }

    /// Validate and install attacker-controlled-state bounds without panicking.
    pub fn try_set_limits(&mut self, limits: EcPqEpochRatchetLimits) -> Result<()> {
        validate_limits(limits)?;

        self.limits = limits;

        self.ec_state
            .set_max_skipped_message_keys(limits.max_skipped_message_keys);
        Ok(())
    }

    /// Alias for callers that prefer the conventional setter name.
    pub fn set_limits(&mut self, limits: EcPqEpochRatchetLimits) -> Result<()> {
        self.try_set_limits(limits)
    }

    pub fn pending_message_count(&self) -> usize {
        self.pending_messages.len()
    }

    /// Prepare an outbound message without advancing either ratchet branch.
    ///
    /// This is the production send primitive. The returned ciphertext may be
    /// written into the caller's durable outbound transaction while the
    /// in-memory EC/PQ states remain unchanged. After durability succeeds, call
    /// [`Self::commit_prepared_send`] exactly once and only then expose/publish
    /// the ciphertext.
    pub fn prepare_encrypt_next(
        &self,
        olm_session_id: &str,
        plaintext: &[u8],
    ) -> Result<PreparedEcPqEpochSend> {
        let mut ec_step = self.ec_state.prepare_encrypt_next_header(olm_session_id)?;
        let mut pq_step = self.pq_state.prepare_encrypt_next_header(olm_session_id)?;

        if ec_step.message_number() != pq_step.message_number() {
            bail!("EC and PQ message numbers are out of sync");
        }

        let message_number = ec_step.message_number();
        let pq_send = pq_step.as_send_step();
        let sender_next_ec_public_key = ec_step.sender_next_ec_public_key();

        let mut final_message_key = kdf_hybrid_message_key(
            olm_session_id,
            message_number,
            pq_send.epoch_id,
            pq_send.epoch_message_index,
            ec_step.ec_message_key(),
            &pq_send.pq_message_key,
            sender_next_ec_public_key,
            pq_send.pq_update.as_ref(),
        );

        let aad = build_aad(
            olm_session_id,
            message_number,
            pq_send.epoch_id,
            pq_send.epoch_message_index,
            sender_next_ec_public_key,
            pq_send.pq_update.as_ref(),
        );

        let aead_ciphertext = match encrypt_payload(&final_message_key, &aad, plaintext) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                final_message_key.zeroize();
                return Err(error);
            }
        };

        let envelope = EcPqEpochEnvelope::new(
            message_number,
            sender_next_ec_public_key.to_vec(),
            pq_send.epoch_id,
            pq_send.epoch_message_index,
            pq_send.pq_update.clone(),
            aead_ciphertext,
        );

        final_message_key.zeroize();
        let envelope_bytes = envelope.to_canonical_frame_bytes()?;

        // The branch message keys were needed only to construct the hybrid key.
        // Clear them before the prepared transaction can be retained by host
        // persistence code. Branch commit metadata remains intact.
        ec_step.zeroize_message_key();
        pq_step.zeroize_message_key();

        Ok(PreparedEcPqEpochSend {
            envelope_bytes,
            ec_step,
            pq_step,
        })
    }

    /// Verify that both prepared branch transitions still apply to this state.
    pub fn validate_prepared_send_commit(&self, prepared: &PreparedEcPqEpochSend) -> Result<()> {
        self.ec_state.validate_send_step_commit(&prepared.ec_step)?;
        self.pq_state.validate_send_step_commit(&prepared.pq_step)?;
        Ok(())
    }

    /// Commit a durably staged outbound transition.
    ///
    /// Both branches are validated before either branch is changed. Under the
    /// exclusive `&mut self` borrow there is no intervening ratchet writer, so
    /// the two subsequent branch commits cannot become stale between the
    /// validation and application steps.
    pub fn commit_prepared_send(&mut self, prepared: &mut PreparedEcPqEpochSend) -> Result<()> {
        self.validate_prepared_send_commit(prepared)?;
        self.ec_state.commit_send_step(&mut prepared.ec_step)?;
        self.pq_state.commit_send_step(&prepared.pq_step)?;
        Ok(())
    }

    /// Compatibility one-call send helper.
    ///
    /// This API is deliberately absent from production builds because it
    /// advances ratchet state in the same call that creates the ciphertext and
    /// therefore cannot enforce durable outbound publication ordering.
    #[cfg(any(test, not(feature = "production")))]
    pub fn encrypt_next(&mut self, olm_session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut prepared = self.prepare_encrypt_next(olm_session_id, plaintext)?;
        let envelope_bytes = prepared.envelope_bytes.clone();
        self.commit_prepared_send(&mut prepared)?;
        Ok(envelope_bytes)
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(
        note = "Phase 1: production receive path must use decrypt_or_buffer_with_replay_policy"
    )]
    pub fn decrypt_or_buffer_with_policy(
        &mut self,
        policy: E2eePolicy,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        match self.decrypt_internal_with_policy(policy, olm_session_id, envelope_bytes)? {
            Some(plaintext) => Ok(DecryptResult::Decrypted(plaintext)),
            None => {
                let envelope = parse_ec_pq_epoch_envelope_with_policy(policy, envelope_bytes)?;

                self.reject_if_pending_message_duplicate(&envelope, envelope_bytes)?;

                self.reject_if_pending_limit_exceeded()?;

                self.pending_messages.push_back(envelope_bytes.to_vec());

                Ok(DecryptResult::Buffered)
            }
        }
    }

    /// Replay-aware decrypt/buffer API.
    ///
    /// This is the preferred production inbound API for callers that use
    /// `ReplayProtectionState`. It checks replay before decryption, only stages
    /// the replay key after AEAD authentication succeeds, commits replay state
    /// durably, and only then returns plaintext to the caller.
    ///
    /// Pending messages are not recorded as replayed because they have not been
    /// authenticated yet. They are checked again when retried.
    pub fn decrypt_or_buffer_with_replay_policy(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        policy: E2eePolicy,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        let envelope = parse_ec_pq_epoch_envelope_with_policy(policy, envelope_bytes)?;

        replay.reject_if_seen_ec_pq_epoch_envelope(peer_device_id, olm_session_id, &envelope)?;

        match self.prepare_decrypt_parsed_internal(olm_session_id, &envelope)? {
            StagedDecryptResult::Ready(mut staged) => {
                self.validate_staged_decrypt_commit(&staged)?;

                let mut tx = replay.begin_transaction();
                if let Err(error) =
                    tx.stage_ec_pq_epoch_envelope(peer_device_id, olm_session_id, staged.envelope())
                {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }
                if let Err(error) = tx.commit() {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                if let Err(error) = self.commit_staged_decrypt(&staged) {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                Ok(DecryptResult::Decrypted(staged.into_plaintext()))
            }
            StagedDecryptResult::Pending => {
                self.reject_if_pending_message_duplicate(&envelope, envelope_bytes)?;
                self.reject_if_pending_limit_exceeded()?;
                self.pending_messages.push_back(envelope_bytes.to_vec());

                Ok(DecryptResult::Buffered)
            }
        }
    }

    /// Production-strict replay-aware decrypt/buffer API.
    pub fn decrypt_or_buffer_with_replay(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        self.decrypt_or_buffer_with_replay_policy(
            replay,
            peer_device_id,
            E2eePolicy::production(),
            olm_session_id,
            envelope_bytes,
        )
    }

    /// Explicit test-support/migration replay-aware compatibility wrapper.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn decrypt_or_buffer_with_replay_legacy_migration(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        self.decrypt_or_buffer_with_replay_policy(
            replay,
            peer_device_id,
            E2eePolicy::legacy_migration(),
            olm_session_id,
            envelope_bytes,
        )
    }

    /// Production-strict default decrypt/buffer API.
    ///
    /// This rejects legacy/non-canonical EcPqEpochEnvelope bytes.
    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(note = "Phase 1: production receive path must use decrypt_or_buffer_with_replay")]
    #[allow(deprecated)]
    pub fn decrypt_or_buffer(
        &mut self,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        self.decrypt_or_buffer_with_policy(E2eePolicy::production(), olm_session_id, envelope_bytes)
    }

    /// Explicit test-support/migration compatibility wrapper.
    ///
    /// This accepts both canonical and legacy EcPqEpochEnvelope bytes.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    #[allow(deprecated)]
    pub fn decrypt_or_buffer_legacy_migration(
        &mut self,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<DecryptResult> {
        self.decrypt_or_buffer_with_policy(
            E2eePolicy::legacy_migration(),
            olm_session_id,
            envelope_bytes,
        )
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(
        note = "Phase 1: production pending receive path must use try_decrypt_pending_with_replay_policy"
    )]
    pub fn try_decrypt_pending_with_policy(
        &mut self,
        policy: E2eePolicy,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        let mut decrypted = Vec::new();
        let mut still_pending = VecDeque::new();
        let mut pending_to_retry = std::mem::take(&mut self.pending_messages);

        while let Some(envelope_bytes) = pending_to_retry.pop_front() {
            match self.decrypt_internal_with_policy(policy, olm_session_id, &envelope_bytes) {
                Ok(Some(plaintext)) => decrypted.push(plaintext),
                Ok(None) => still_pending.push_back(envelope_bytes),
                Err(error) => {
                    still_pending.push_back(envelope_bytes);
                    still_pending.extend(pending_to_retry);
                    self.pending_messages = still_pending;

                    if !decrypted.is_empty() {
                        return Ok(decrypted);
                    }

                    zeroize_plaintexts(&mut decrypted);
                    return Err(error);
                }
            }
        }

        self.pending_messages = still_pending;

        Ok(decrypted)
    }

    /// Replay-aware pending decrypt API.
    ///
    /// This retries buffered messages and commits replay state before adding
    /// plaintext to the returned vector. If a pending message still cannot be
    /// decrypted because its PQ epoch is unavailable, it remains pending.
    pub fn try_decrypt_pending_with_replay_policy(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        policy: E2eePolicy,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        let mut decrypted = Vec::new();
        let mut still_pending = VecDeque::new();
        let mut pending_to_retry = std::mem::take(&mut self.pending_messages);

        while let Some(envelope_bytes) = pending_to_retry.pop_front() {
            let retry_result = (|| -> Result<Option<Vec<u8>>> {
                let envelope = parse_ec_pq_epoch_envelope_with_policy(policy, &envelope_bytes)?;

                replay.reject_if_seen_ec_pq_epoch_envelope(
                    peer_device_id,
                    olm_session_id,
                    &envelope,
                )?;

                match self.prepare_decrypt_parsed_internal(olm_session_id, &envelope)? {
                    StagedDecryptResult::Ready(mut staged) => {
                        self.validate_staged_decrypt_commit(&staged)?;

                        let mut tx = replay.begin_transaction();
                        if let Err(error) = tx.stage_ec_pq_epoch_envelope(
                            peer_device_id,
                            olm_session_id,
                            staged.envelope(),
                        ) {
                            staged.plaintext_mut().zeroize();
                            return Err(error);
                        }
                        if let Err(error) = tx.commit() {
                            staged.plaintext_mut().zeroize();
                            return Err(error);
                        }

                        if let Err(error) = self.commit_staged_decrypt(&staged) {
                            staged.plaintext_mut().zeroize();
                            return Err(error);
                        }

                        Ok(Some(staged.into_plaintext()))
                    }
                    StagedDecryptResult::Pending => Ok(None),
                }
            })();

            match retry_result {
                Ok(Some(plaintext)) => decrypted.push(plaintext),
                Ok(None) => still_pending.push_back(envelope_bytes),
                Err(error) => {
                    still_pending.push_back(envelope_bytes);
                    still_pending.extend(pending_to_retry);
                    self.pending_messages = still_pending;

                    if !decrypted.is_empty() {
                        return Ok(decrypted);
                    }

                    zeroize_plaintexts(&mut decrypted);
                    return Err(error);
                }
            }
        }

        self.pending_messages = still_pending;

        Ok(decrypted)
    }

    /// Production-strict replay-aware pending decrypt API.
    pub fn try_decrypt_pending_with_replay(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        self.try_decrypt_pending_with_replay_policy(
            replay,
            peer_device_id,
            E2eePolicy::production(),
            olm_session_id,
        )
    }

    /// Explicit test-support/migration replay-aware compatibility wrapper for pending messages.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn try_decrypt_pending_with_replay_legacy_migration(
        &mut self,
        replay: &mut ReplayProtectionState,
        peer_device_id: &str,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        self.try_decrypt_pending_with_replay_policy(
            replay,
            peer_device_id,
            E2eePolicy::legacy_migration(),
            olm_session_id,
        )
    }

    /// Production-strict default pending decrypt API.
    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(
        note = "Phase 1: production pending receive path must use try_decrypt_pending_with_replay"
    )]
    #[allow(deprecated)]
    pub fn try_decrypt_pending(&mut self, olm_session_id: &str) -> Result<Vec<Vec<u8>>> {
        self.try_decrypt_pending_with_policy(E2eePolicy::production(), olm_session_id)
    }

    /// Explicit test-support/migration compatibility wrapper for pending messages.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    #[allow(deprecated)]
    pub fn try_decrypt_pending_legacy_migration(
        &mut self,
        olm_session_id: &str,
    ) -> Result<Vec<Vec<u8>>> {
        self.try_decrypt_pending_with_policy(E2eePolicy::legacy_migration(), olm_session_id)
    }

    #[allow(dead_code)]
    fn decrypt_internal_with_policy(
        &mut self,
        policy: E2eePolicy,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let envelope = parse_ec_pq_epoch_envelope_with_policy(policy, envelope_bytes)?;

        self.decrypt_parsed_internal(olm_session_id, &envelope)
    }

    pub(crate) fn prepare_decrypt_or_buffer_with_replay_policy(
        &mut self,
        replay: &ReplayProtectionState,
        peer_device_id: &str,
        policy: E2eePolicy,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<StagedDecryptResult> {
        let envelope = parse_ec_pq_epoch_envelope_with_policy(policy, envelope_bytes)?;

        replay.reject_if_seen_ec_pq_epoch_envelope(peer_device_id, olm_session_id, &envelope)?;

        match self.prepare_decrypt_parsed_internal(olm_session_id, &envelope)? {
            StagedDecryptResult::Ready(staged) => Ok(StagedDecryptResult::Ready(staged)),
            StagedDecryptResult::Pending => {
                self.reject_if_pending_message_duplicate(&envelope, envelope_bytes)?;
                self.reject_if_pending_limit_exceeded()?;
                self.pending_messages.push_back(envelope_bytes.to_vec());

                Ok(StagedDecryptResult::Pending)
            }
        }
    }

    pub(crate) fn validate_staged_decrypt_commit(
        &self,
        staged: &StagedEcPqEpochDecrypt,
    ) -> Result<()> {
        self.ec_state
            .validate_receive_step_commit(&staged.ec_step)?;
        self.pq_state
            .validate_receive_step_commit(&staged.pq_receive_step)?;

        Ok(())
    }

    pub(crate) fn commit_staged_decrypt(&mut self, staged: &StagedEcPqEpochDecrypt) -> Result<()> {
        self.validate_staged_decrypt_commit(staged)?;

        self.ec_state.commit_receive_step(&staged.ec_step)?;
        self.pq_state.commit_receive_step(&staged.pq_receive_step)?;

        self.record_successful_decrypt(staged.envelope.message_number, staged.envelope.epoch_id);

        Ok(())
    }

    fn decrypt_parsed_internal(
        &mut self,
        olm_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<Option<Vec<u8>>> {
        match self.prepare_decrypt_parsed_internal(olm_session_id, envelope)? {
            StagedDecryptResult::Ready(mut staged) => {
                if let Err(error) = self.commit_staged_decrypt(&staged) {
                    staged.plaintext_mut().zeroize();
                    return Err(error);
                }

                Ok(Some(staged.into_plaintext()))
            }
            StagedDecryptResult::Pending => Ok(None),
        }
    }

    fn prepare_decrypt_parsed_internal(
        &self,
        olm_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<StagedDecryptResult> {
        self.reject_if_message_number_too_far_ahead(envelope)?;
        self.reject_if_future_epoch_gap_too_large(envelope)?;

        let pq_result = self.pq_state.decrypt_next_header(
            olm_session_id,
            envelope.message_number,
            envelope.epoch_id,
            envelope.epoch_message_index,
            envelope.pq_update.as_ref(),
        )?;

        let (mut pq_message_key, mut pq_receive_step) = match pq_result {
            SparsePQReceiveResult::Ready {
                message_number,
                epoch_id,
                epoch_message_index,
                pq_message_key,
                receive_step,
            } => {
                if message_number != envelope.message_number
                    || epoch_id != envelope.epoch_id
                    || epoch_message_index != envelope.epoch_message_index
                {
                    bail!("PQ receive metadata mismatch");
                }

                (pq_message_key, receive_step)
            }
            SparsePQReceiveResult::PendingEpoch { .. } => {
                return Ok(StagedDecryptResult::Pending);
            }
        };

        let ec_steps = self.ec_state.decrypt_next_header_candidates(
            olm_session_id,
            envelope.message_number,
            &envelope.sender_next_ec_public_key,
        )?;

        if ec_steps
            .iter()
            .any(|step| step.message_number != envelope.message_number)
        {
            pq_message_key.zeroize();
            pq_receive_step.pq_message_key.zeroize();
            bail!("EC receive metadata mismatch");
        }

        let aad = build_aad(
            olm_session_id,
            envelope.message_number,
            envelope.epoch_id,
            envelope.epoch_message_index,
            &envelope.sender_next_ec_public_key,
            envelope.pq_update.as_ref(),
        );

        // Sprint 1 crossed-send hardening: the peer may have encrypted to a
        // recently superseded local EC receiving key. Try the bounded retained
        // key history newest-first and stage only the candidate whose hybrid
        // key authenticates the ciphertext. No EC/PQ state is committed here.
        let mut selected_ec_step = None;
        let mut selected_plaintext = None;
        let mut last_aead_error = None;

        for mut candidate in ec_steps {
            let mut final_message_key = kdf_hybrid_message_key(
                olm_session_id,
                envelope.message_number,
                envelope.epoch_id,
                envelope.epoch_message_index,
                &candidate.ec_message_key,
                &pq_message_key,
                &envelope.sender_next_ec_public_key,
                envelope.pq_update.as_ref(),
            );

            match decrypt_payload(&final_message_key, &aad, &envelope.aead_ciphertext) {
                Ok(plaintext) => {
                    final_message_key.zeroize();
                    candidate.ec_message_key.zeroize();
                    selected_ec_step = Some(candidate);
                    selected_plaintext = Some(plaintext);
                    break;
                }
                Err(error) => {
                    final_message_key.zeroize();
                    candidate.ec_message_key.zeroize();
                    last_aead_error = Some(error);
                }
            }
        }

        let (mut ec_step, plaintext) = match (selected_ec_step, selected_plaintext) {
            (Some(ec_step), Some(plaintext)) => (ec_step, plaintext),
            _ => {
                pq_message_key.zeroize();
                pq_receive_step.pq_message_key.zeroize();
                return Err(last_aead_error.unwrap_or_else(|| {
                    anyhow::anyhow!("AEAD authentication failed for all retained EC receiving keys")
                }));
            }
        };

        // The EC/PQ message keys are no longer needed after AEAD succeeds.
        // Keep only commit metadata in the staged receive step; the actual ratchet
        // state is mutated later by `commit_staged_decrypt()`.
        ec_step.ec_message_key.zeroize();
        pq_message_key.zeroize();
        pq_receive_step.pq_message_key.zeroize();

        Ok(StagedDecryptResult::Ready(StagedEcPqEpochDecrypt {
            envelope: envelope.clone(),
            plaintext,
            ec_step,
            pq_receive_step,
        }))
    }

    /// Production-strict internal decrypt wrapper.
    #[allow(dead_code)]
    fn decrypt_internal(
        &mut self,
        olm_session_id: &str,
        envelope_bytes: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.decrypt_internal_with_policy(E2eePolicy::production(), olm_session_id, envelope_bytes)
    }

    fn reject_if_pending_limit_exceeded(&self) -> Result<()> {
        let pending_count = self.pending_messages.len();

        if pending_count >= self.limits.max_pending_messages {
            bail!(
                "pending message limit exceeded: pending_count={}, max_pending_messages={}",
                pending_count,
                self.limits.max_pending_messages
            );
        }

        Ok(())
    }

    fn reject_if_pending_message_duplicate(
        &self,
        envelope: &EcPqEpochEnvelope,
        envelope_bytes: &[u8],
    ) -> Result<()> {
        let duplicate_exists = self
            .pending_messages
            .iter()
            .any(|pending| pending.as_slice() == envelope_bytes);

        if duplicate_exists {
            bail!(
                "duplicate pending message rejected: message_number={}, epoch_id={}, epoch_message_index={}",
                envelope.message_number,
                envelope.epoch_id,
                envelope.epoch_message_index
            );
        }

        Ok(())
    }

    fn reject_if_message_number_too_far_ahead(&self, envelope: &EcPqEpochEnvelope) -> Result<()> {
        let max_skipped = self.limits.max_skipped_message_keys as u64;

        match self.highest_decrypted_message_number {
            Some(highest_decrypted) => {
                if envelope.message_number > highest_decrypted.saturating_add(1) {
                    let skipped_gap = envelope.message_number - highest_decrypted - 1;

                    if skipped_gap > max_skipped {
                        bail!(
                            "skipped message key window exceeded: highest_decrypted_message_number={}, incoming_message_number={}, skipped_gap={}, max_skipped_message_keys={}",
                            highest_decrypted,
                            envelope.message_number,
                            skipped_gap,
                            self.limits.max_skipped_message_keys
                        );
                    }
                }
            }
            None => {
                if envelope.message_number > max_skipped {
                    bail!(
                        "initial skipped message key window exceeded: incoming_message_number={}, max_skipped_message_keys={}",
                        envelope.message_number,
                        self.limits.max_skipped_message_keys
                    );
                }
            }
        }

        Ok(())
    }

    fn reject_if_future_epoch_gap_too_large(&self, envelope: &EcPqEpochEnvelope) -> Result<()> {
        match self.highest_decrypted_epoch_id {
            Some(current_epoch_id) => {
                if envelope.epoch_id > current_epoch_id {
                    let gap = envelope.epoch_id - current_epoch_id;

                    if gap > self.limits.max_future_epoch_gap {
                        bail!(
                            "future epoch gap too large: current_epoch_id={}, incoming_epoch_id={}, gap={}, max_future_epoch_gap={}",
                            current_epoch_id,
                            envelope.epoch_id,
                            gap,
                            self.limits.max_future_epoch_gap
                        );
                    }
                }
            }
            None => {
                if envelope.epoch_id > self.limits.max_future_epoch_gap {
                    bail!(
                        "initial future epoch gap too large: incoming_epoch_id={}, max_future_epoch_gap={}",
                        envelope.epoch_id,
                        self.limits.max_future_epoch_gap
                    );
                }
            }
        }

        Ok(())
    }

    fn record_successful_decrypt(&mut self, message_number: u64, epoch_id: u64) {
        match self.highest_decrypted_message_number {
            Some(current) => {
                if message_number > current {
                    self.highest_decrypted_message_number = Some(message_number);
                }
            }
            None => {
                self.highest_decrypted_message_number = Some(message_number);
            }
        }

        match self.highest_decrypted_epoch_id {
            Some(current) => {
                if epoch_id > current {
                    self.highest_decrypted_epoch_id = Some(epoch_id);
                }
            }
            None => {
                self.highest_decrypted_epoch_id = Some(epoch_id);
            }
        }
    }
}

fn zeroize_plaintexts(plaintexts: &mut [Vec<u8>]) {
    for plaintext in plaintexts {
        plaintext.zeroize();
    }
}

fn validate_limits(limits: EcPqEpochRatchetLimits) -> Result<()> {
    if limits.max_pending_messages == 0 {
        bail!("max_pending_messages must be greater than zero");
    }
    if limits.max_skipped_message_keys == 0 {
        bail!("max_skipped_message_keys must be greater than zero");
    }
    if limits.max_future_epoch_gap == 0 {
        bail!("max_future_epoch_gap must be greater than zero");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn kdf_hybrid_message_key(
    olm_session_id: &str,
    message_number: u64,
    epoch_id: u64,
    epoch_message_index: u64,
    ec_message_key: &[u8; 32],
    pq_message_key: &[u8; 32],
    sender_next_ec_public_key: &[u8],
    pq_update: Option<&PQEpochUpdate>,
) -> [u8; 32] {
    let context = build_hybrid_message_kdf_context(
        olm_session_id,
        message_number,
        epoch_id,
        epoch_message_index,
        sender_next_ec_public_key,
        pq_update,
    );

    // The extract salt is a transcript hash over public message context. The
    // fixed domain and length prefix keep this use separate from every other
    // SHA-256 and HKDF invocation in the crate.
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(GENERAL_SPARSE_TRIPLE_HYBRID_EXTRACT_SALT_DOMAIN);
    append_hash_bytes(&mut salt_hasher, &context);
    let salt: [u8; 32] = salt_hasher.finalize().into();

    // Both independently derived secret branches are fed into HKDF-Extract.
    // Length prefixes make the composition unambiguous even if branch sizes
    // change in a future protocol version.
    let mut ikm = Vec::with_capacity(72);
    append_context_bytes(&mut ikm, ec_message_key);
    append_context_bytes(&mut ikm, pq_message_key);

    // HKDF-Expand binds the output again to the complete message context and
    // to a distinct v2 domain. This is intentionally redundant with the salt:
    // the transcript is explicit at both HKDF stages and easy to audit.
    let mut info = Vec::with_capacity(
        GENERAL_SPARSE_TRIPLE_HYBRID_EXPAND_INFO_DOMAIN.len() + context.len() + 4,
    );
    info.extend_from_slice(GENERAL_SPARSE_TRIPLE_HYBRID_EXPAND_INFO_DOMAIN);
    append_context_bytes(&mut info, &context);

    let output = hkdf_derive_32(&salt, &ikm, &info);
    ikm.zeroize();

    output
}

#[allow(clippy::too_many_arguments)]
fn build_hybrid_message_kdf_context(
    olm_session_id: &str,
    message_number: u64,
    epoch_id: u64,
    epoch_message_index: u64,
    sender_next_ec_public_key: &[u8],
    pq_update: Option<&PQEpochUpdate>,
) -> Vec<u8> {
    let mut context = Vec::new();

    append_context_bytes(&mut context, olm_session_id.as_bytes());
    context.extend_from_slice(&message_number.to_le_bytes());
    context.extend_from_slice(&epoch_id.to_le_bytes());
    context.extend_from_slice(&epoch_message_index.to_le_bytes());
    append_context_bytes(&mut context, sender_next_ec_public_key);

    match pq_update {
        Some(update) => {
            context.push(1);
            context.extend_from_slice(&update.epoch_id.to_le_bytes());
            context.extend_from_slice(&update.receiver_prekey_id.to_le_bytes());
            append_context_bytes(&mut context, &update.pq_ciphertext);
        }
        None => context.push(0),
    }

    context
}

fn build_aad(
    olm_session_id: &str,
    message_number: u64,
    epoch_id: u64,
    epoch_message_index: u64,
    sender_next_ec_public_key: &[u8],
    pq_update: Option<&PQEpochUpdate>,
) -> Vec<u8> {
    let mut aad = Vec::new();

    aad.extend_from_slice(GENERAL_SPARSE_TRIPLE_AAD_DOMAIN);

    append_aad_bytes(&mut aad, olm_session_id.as_bytes());

    aad.extend_from_slice(&message_number.to_le_bytes());
    aad.extend_from_slice(&epoch_id.to_le_bytes());
    aad.extend_from_slice(&epoch_message_index.to_le_bytes());

    append_aad_bytes(&mut aad, sender_next_ec_public_key);

    match pq_update {
        Some(update) => {
            aad.push(1);
            aad.extend_from_slice(&update.epoch_id.to_le_bytes());
            aad.extend_from_slice(&update.receiver_prekey_id.to_le_bytes());
            append_aad_bytes(&mut aad, &update.pq_ciphertext);
        }
        None => {
            aad.push(0);
        }
    }

    aad
}

fn append_hash_bytes(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u32).to_le_bytes());
    hasher.update(value);
}

fn append_context_bytes(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

fn append_aad_bytes(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn production_policy_rejects_legacy_ec_pq_epoch_envelope() {
        let envelope = EcPqEpochEnvelope::new(0, vec![1u8; 32], 0, 0, None, vec![9, 9, 9]);

        let legacy = envelope.to_bytes().unwrap();

        let result = parse_ec_pq_epoch_envelope_with_policy(E2eePolicy::production(), &legacy);

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_canonical_ec_pq_epoch_envelope() {
        let envelope = EcPqEpochEnvelope::new(0, vec![1u8; 32], 0, 0, None, vec![9, 9, 9]);

        let canonical = envelope.to_canonical_frame_bytes().unwrap();

        let decoded =
            parse_ec_pq_epoch_envelope_with_policy(E2eePolicy::production(), &canonical).unwrap();

        assert_eq!(decoded.message_number, 0);
        assert_eq!(decoded.epoch_id, 0);
        assert_eq!(decoded.epoch_message_index, 0);
    }

    #[test]
    fn test_support_policy_accepts_legacy_ec_pq_epoch_envelope() {
        let envelope = EcPqEpochEnvelope::new(0, vec![1u8; 32], 0, 0, None, vec![9, 9, 9]);

        let legacy = envelope.to_bytes().unwrap();

        let decoded =
            parse_ec_pq_epoch_envelope_with_policy(E2eePolicy::legacy_migration(), &legacy)
                .unwrap();

        assert_eq!(decoded.message_number, 0);
    }

    #[test]
    fn decrypt_result_debug_redacts_plaintext() {
        let result = DecryptResult::Decrypted(b"very-secret-plaintext".to_vec());
        let debug = format!("{result:?}");

        assert!(debug.contains("redacted plaintext"));
        assert!(!debug.contains("very-secret-plaintext"));
    }

    #[test]
    fn state_debug_redacts_inner_ratchets() {
        use crate::ec_message_ratchet::{ECKeyPair, ECMessageRatchetState};
        use crate::general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState};

        let alice_ec = ECKeyPair::new();
        let bob_ec = ECKeyPair::new();
        let ec_state = ECMessageRatchetState::new(alice_ec, bob_ec.public_key_bytes());

        let (peer_prekeys, local_prekeys) = generate_pq_epoch_prekeys(0, 1);
        let pq_state = GeneralSparsePQState::try_new(8, peer_prekeys, local_prekeys)
            .expect("test epoch size must be non-zero");

        let state = EcPqEpochRatchetState::new(ec_state, pq_state);
        let debug = format!("{state:?}");

        assert!(debug.contains("ec_state"));
        assert!(debug.contains("<redacted>"));
    }
    #[test]
    fn hybrid_message_key_v2_matches_known_answer_vector() {
        let ec_message_key: [u8; 32] = core::array::from_fn(|index| index as u8);
        let pq_message_key: [u8; 32] = core::array::from_fn(|index| 0x20 + index as u8);
        let sender_next_ec_public_key: [u8; 32] = core::array::from_fn(|index| 0x40 + index as u8);
        let update = PQEpochUpdate {
            epoch_id: 2,
            receiver_prekey_id: 2000,
            pq_ciphertext: vec![0xaa, 0xbb, 0xcc, 0xdd],
        };

        let context = build_hybrid_message_kdf_context(
            "olm-session-current-v2",
            1,
            2,
            3,
            &sender_next_ec_public_key,
            Some(&update),
        );
        assert_eq!(
            hex(&context),
            "160000006f6c6d2d73657373696f6e2d63757272656e742d763201000000000000000200000000000000030000000000000020000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f010200000000000000d00700000000000004000000aabbccdd"
        );

        let mut salt_hasher = Sha256::new();
        salt_hasher.update(GENERAL_SPARSE_TRIPLE_HYBRID_EXTRACT_SALT_DOMAIN);
        append_hash_bytes(&mut salt_hasher, &context);
        let salt: [u8; 32] = salt_hasher.finalize().into();
        assert_eq!(
            hex(&salt),
            "60b12b4ad48dd6b653f272055a55ffcaa6d78410ac70f8052ad77a5836a3cdaa"
        );

        let mut ikm = Vec::new();
        append_context_bytes(&mut ikm, &ec_message_key);
        append_context_bytes(&mut ikm, &pq_message_key);
        assert_eq!(
            hex(&ikm),
            "20000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20000000202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        );

        let mut info = Vec::new();
        info.extend_from_slice(GENERAL_SPARSE_TRIPLE_HYBRID_EXPAND_INFO_DOMAIN);
        append_context_bytes(&mut info, &context);
        assert_eq!(
            hex(&info),
            "6d61747269782d766f646f7a656d61632d67656e6572616c2d7370617273652d747269706c652d6879627269642d657870616e642d696e666f2d686b64662d7368613235362d76326f000000160000006f6c6d2d73657373696f6e2d63757272656e742d763201000000000000000200000000000000030000000000000020000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f010200000000000000d00700000000000004000000aabbccdd"
        );

        let key = kdf_hybrid_message_key(
            "olm-session-current-v2",
            1,
            2,
            3,
            &ec_message_key,
            &pq_message_key,
            &sender_next_ec_public_key,
            Some(&update),
        );
        assert_eq!(
            hex(&key),
            "6875c28b83a36deac157135355fe0122c256717706d2b5c93c0d1e0449705ded"
        );

        let aad = build_aad(
            "olm-session-current-v2",
            1,
            2,
            3,
            &sender_next_ec_public_key,
            Some(&update),
        );
        assert_eq!(
            hex(&aad),
            "6d61747269782d766f646f7a656d61632d67656e6572616c2d7370617273652d747269706c652d6161642d6d6c6b656d3736382d7632160000006f6c6d2d73657373696f6e2d63757272656e742d763201000000000000000200000000000000030000000000000020000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f010200000000000000d00700000000000004000000aabbccdd"
        );
    }

    #[test]
    fn hybrid_message_key_v2_binds_both_secret_branches_and_context() {
        let ec_message_key = [0x11; 32];
        let pq_message_key = [0x22; 32];
        let sender_key = [0x33; 32];
        let update = PQEpochUpdate {
            epoch_id: 7,
            receiver_prekey_id: 99,
            pq_ciphertext: vec![1, 2, 3, 4],
        };

        let baseline = kdf_hybrid_message_key(
            "session-a",
            4,
            7,
            1,
            &ec_message_key,
            &pq_message_key,
            &sender_key,
            Some(&update),
        );

        let mut changed_ec = ec_message_key;
        changed_ec[0] ^= 1;
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                1,
                &changed_ec,
                &pq_message_key,
                &sender_key,
                Some(&update),
            )
        );

        let mut changed_pq = pq_message_key;
        changed_pq[0] ^= 1;
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                1,
                &ec_message_key,
                &changed_pq,
                &sender_key,
                Some(&update),
            )
        );

        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-b",
                4,
                7,
                1,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                Some(&update),
            )
        );
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                5,
                7,
                1,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                Some(&update),
            )
        );
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                8,
                1,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                Some(&update),
            )
        );
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                2,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                Some(&update),
            )
        );

        let mut changed_sender = sender_key;
        changed_sender[0] ^= 1;
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                1,
                &ec_message_key,
                &pq_message_key,
                &changed_sender,
                Some(&update),
            )
        );

        let mut changed_update = update.clone();
        changed_update.pq_ciphertext[0] ^= 1;
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                1,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                Some(&changed_update),
            )
        );
        assert_ne!(
            baseline,
            kdf_hybrid_message_key(
                "session-a",
                4,
                7,
                1,
                &ec_message_key,
                &pq_message_key,
                &sender_key,
                None,
            )
        );
    }

    #[test]
    fn prepared_top_level_send_does_not_advance_until_commit() -> Result<()> {
        use crate::ec_message_ratchet::{ECKeyPair, ECMessageRatchetState};
        use crate::general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState};

        let alice_ec = ECKeyPair::new();
        let bob_ec = ECKeyPair::new();
        let ec_state = ECMessageRatchetState::new(alice_ec, bob_ec.public_key_bytes());
        let (peer_prekeys, local_prekeys) = generate_pq_epoch_prekeys(100, 8);
        let pq_state = GeneralSparsePQState::try_new(4, peer_prekeys, local_prekeys)?;
        let mut state = EcPqEpochRatchetState::new(ec_state, pq_state);

        let mut first = state.prepare_encrypt_next("staged-send", b"one")?;
        let mut competing = state.prepare_encrypt_next("staged-send", b"two")?;
        assert_eq!(first.message_number(), 0);
        assert_eq!(competing.message_number(), 0);

        let parsed = EcPqEpochEnvelope::from_canonical_frame_bytes(first.envelope_bytes())?;
        assert_eq!(parsed.message_number, 0);

        state.commit_prepared_send(&mut first)?;
        assert!(state.commit_prepared_send(&mut competing).is_err());

        let next = state.prepare_encrypt_next("staged-send", b"three")?;
        assert_eq!(next.message_number(), 1);
        Ok(())
    }

    #[test]
    fn invalid_limits_return_error_on_panic_free_api() {
        use crate::ec_message_ratchet::{ECKeyPair, ECMessageRatchetState};
        use crate::general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState};

        let alice_ec = ECKeyPair::new();
        let bob_ec = ECKeyPair::new();
        let ec_state = ECMessageRatchetState::new(alice_ec, bob_ec.public_key_bytes());
        let (peer_prekeys, local_prekeys) = generate_pq_epoch_prekeys(100, 8);
        let pq_state = GeneralSparsePQState::try_new(4, peer_prekeys, local_prekeys)
            .expect("test epoch size must be non-zero");
        let mut state = EcPqEpochRatchetState::new(ec_state, pq_state);

        let result = state.try_set_limits(EcPqEpochRatchetLimits {
            max_pending_messages: 0,
            max_skipped_message_keys: 1,
            max_future_epoch_gap: 1,
        });
        assert!(result.is_err());
    }
}
