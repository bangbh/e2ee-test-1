use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::num::NonZeroU64;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};

use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as PQPublicKeyTrait;
use vodozemac::Ed25519PublicKey;

use crate::kdf::{encode_info, hkdf_derive_32, session_salt};
use crate::pq::PQKeyPair;
use crate::pq_epoch_transport::{
    ExpectedPQEpochBatchIdentity, PQEpochPrivateKeyStore, SignedPQEpochKeyBatch,
};

use zeroize::Zeroize;

const GENERAL_SPARSE_PQ_EPOCH_CHAIN_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-pq-epoch-chain-key-v1";
const GENERAL_SPARSE_PQ_MESSAGE_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-pq-message-key-v1";
const GENERAL_SPARSE_PQ_NEXT_CHAIN_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-general-sparse-pq-next-chain-key-v1";

const MAX_SKIP: u64 = 64;
const MAX_PEER_PQ_EPOCH_PREKEYS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PQEpochUpdateDeliveryPolicy {
    /// Compatibility behavior: carry the ML-KEM epoch update only on the first
    /// message of an epoch.
    FirstMessageOnly,
    /// Production fail-closed behavior: repeat the same authenticated epoch
    /// update on every message in the epoch. Selectively dropping the update
    /// therefore requires dropping the whole protected message, preventing
    /// classical traffic from silently progressing without the PQ epoch.
    EveryMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PQEpochPreKeyPublic {
    pub key_id: u64,
    pub public_key_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PQEpochUpdate {
    pub epoch_id: u64,
    pub receiver_prekey_id: u64,
    pub pq_ciphertext: Vec<u8>,
}

#[cfg(any(test, not(feature = "production")))]
pub fn generate_pq_epoch_prekeys(
    start_key_id: u64,
    count: u64,
) -> (Vec<PQEpochPreKeyPublic>, HashMap<u64, PQKeyPair>) {
    let mut public_keys = Vec::new();
    let mut private_keys = HashMap::new();

    for i in 0..count {
        let key_id = start_key_id + i;
        let keypair = PQKeyPair::new();

        public_keys.push(PQEpochPreKeyPublic {
            key_id,
            public_key_bytes: keypair.pk.as_bytes().to_vec(),
        });

        private_keys.insert(key_id, keypair);
    }

    (public_keys, private_keys)
}

#[derive(Clone)]
pub struct SparsePQSendStep {
    pub message_number: u64,
    pub epoch_id: u64,
    pub epoch_message_index: u64,
    pub pq_update: Option<PQEpochUpdate>,
    pub pq_message_key: [u8; 32],
}

/// Prepared outbound PQ step.
///
/// `prepare_encrypt_next_header()` derives the PQ header/message key on a
/// staged copy of the send state. The real send state is updated only by
/// `commit_send_step()` after the caller has successfully built and persisted
/// the outbound encrypted message/state transaction.
#[derive(Clone)]
pub struct PreparedSparsePQSendStep {
    pub send_step: SparsePQSendStep,

    base_send_state: SendState,
    committed_send_state: SendState,
}

impl PreparedSparsePQSendStep {
    pub fn message_number(&self) -> u64 {
        self.send_step.message_number
    }

    pub fn pq_message_key(&self) -> [u8; 32] {
        self.send_step.pq_message_key
    }

    pub fn as_send_step(&self) -> &SparsePQSendStep {
        &self.send_step
    }

    pub fn into_send_step(self) -> SparsePQSendStep {
        self.send_step
    }

    pub(crate) fn zeroize_message_key(&mut self) {
        self.send_step.pq_message_key.zeroize();
    }
}

/// Tentative receive step for the PQ ratchet.
///
/// `decrypt_next_header()` derives keys only on a copy of the state. The real
/// state is updated by `commit_receive_step()` only after AEAD verification.
#[derive(Clone)]
pub struct SparsePQReceiveStep {
    pub message_number: u64,
    pub epoch_id: u64,
    pub epoch_message_index: u64,
    pub pq_message_key: [u8; 32],

    base_epoch_state: Option<ReceiveEpochState>,
    committed_epoch_state: ReceiveEpochState,
    receiver_prekey_id_to_consume: Option<u64>,
}

#[allow(clippy::large_enum_variant)]
pub enum SparsePQReceiveResult {
    Ready {
        message_number: u64,
        epoch_id: u64,
        epoch_message_index: u64,
        pq_message_key: [u8; 32],
        receive_step: SparsePQReceiveStep,
    },
    PendingEpoch {
        epoch_id: u64,
    },
}

impl fmt::Debug for SparsePQSendStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparsePQSendStep")
            .field("message_number", &self.message_number)
            .field("epoch_id", &self.epoch_id)
            .field("epoch_message_index", &self.epoch_message_index)
            .field("pq_update", &self.pq_update)
            .field("pq_message_key", &"<redacted>")
            .finish()
    }
}

impl Drop for SparsePQSendStep {
    fn drop(&mut self) {
        self.pq_message_key.zeroize();
    }
}

impl fmt::Debug for PreparedSparsePQSendStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedSparsePQSendStep")
            .field("send_step", &self.send_step)
            .field("base_send_state", &"<redacted>")
            .field("committed_send_state", &"<redacted>")
            .finish()
    }
}

impl fmt::Debug for SparsePQReceiveStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparsePQReceiveStep")
            .field("message_number", &self.message_number)
            .field("epoch_id", &self.epoch_id)
            .field("epoch_message_index", &self.epoch_message_index)
            .field("pq_message_key", &"<redacted>")
            .field("base_epoch_state", &"<redacted>")
            .field("committed_epoch_state", &"<redacted>")
            .field(
                "receiver_prekey_id_to_consume",
                &self.receiver_prekey_id_to_consume,
            )
            .finish()
    }
}

impl Drop for SparsePQReceiveStep {
    fn drop(&mut self) {
        self.pq_message_key.zeroize();
    }
}

impl fmt::Debug for SparsePQReceiveResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready {
                message_number,
                epoch_id,
                epoch_message_index,
                ..
            } => f
                .debug_struct("SparsePQReceiveResult::Ready")
                .field("message_number", message_number)
                .field("epoch_id", epoch_id)
                .field("epoch_message_index", epoch_message_index)
                .field("pq_message_key", &"<redacted>")
                .field("receive_step", &"<redacted>")
                .finish(),
            Self::PendingEpoch { epoch_id } => f
                .debug_struct("SparsePQReceiveResult::PendingEpoch")
                .field("epoch_id", epoch_id)
                .finish(),
        }
    }
}

impl fmt::Debug for ReceiveEpochState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveEpochState")
            .field("next_expected_index", &self.next_expected_index)
            .field(
                "epoch_start_message_number",
                &self.epoch_start_message_number,
            )
            .field("epoch_update", &self.epoch_update)
            .field("chain_key", &"<redacted>")
            .field(
                "skipped_keys",
                &format_args!("<{} redacted keys>", self.skipped_keys.len()),
            )
            .finish()
    }
}

impl Drop for ReceiveEpochState {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        for key in self.skipped_keys.values_mut() {
            key.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl fmt::Debug for SendState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendState")
            .field("next_send_message_number", &self.next_send_message_number)
            .field("send_epoch_id", &self.send_epoch_id)
            .field("send_epoch_message_index", &self.send_epoch_message_index)
            .field("send_chain_key", &"<redacted>")
            .field("current_epoch_update", &self.current_epoch_update)
            .field("peer_prekeys", &self.peer_prekeys.len())
            .finish()
    }
}

impl Drop for SendState {
    fn drop(&mut self) {
        if let Some(chain_key) = self.send_chain_key.as_mut() {
            chain_key.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct ReceiveEpochState {
    next_expected_index: u64,
    epoch_start_message_number: u64,
    epoch_update: PQEpochUpdate,
    chain_key: [u8; 32],
    skipped_keys: HashMap<u64, [u8; 32]>,
}

#[derive(Clone, PartialEq, Eq)]
struct SendState {
    next_send_message_number: u64,
    send_epoch_id: u64,
    send_epoch_message_index: u64,
    send_chain_key: Option<[u8; 32]>,
    current_epoch_update: Option<PQEpochUpdate>,
    peer_prekeys: VecDeque<PQEpochPreKeyPublic>,
}

pub struct GeneralSparsePQState {
    epoch_size: u64,

    next_send_message_number: u64,

    send_epoch_id: u64,
    send_epoch_message_index: u64,
    send_chain_key: Option<[u8; 32]>,
    current_epoch_update: Option<PQEpochUpdate>,
    epoch_update_delivery_policy: PQEpochUpdateDeliveryPolicy,

    peer_prekeys: VecDeque<PQEpochPreKeyPublic>,
    peer_prekey_generation: u64,
    highest_peer_prekey_id: Option<u64>,

    local_prekey_store: PQEpochPrivateKeyStore,

    receive_epochs: HashMap<u64, ReceiveEpochState>,
}

impl fmt::Debug for GeneralSparsePQState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneralSparsePQState")
            .field("epoch_size", &self.epoch_size)
            .field("next_send_message_number", &self.next_send_message_number)
            .field("send_epoch_id", &self.send_epoch_id)
            .field("send_epoch_message_index", &self.send_epoch_message_index)
            .field("send_chain_key", &"<redacted>")
            .field("current_epoch_update", &self.current_epoch_update)
            .field(
                "epoch_update_delivery_policy",
                &self.epoch_update_delivery_policy,
            )
            .field("peer_prekeys", &self.peer_prekeys.len())
            .field("peer_prekey_generation", &self.peer_prekey_generation)
            .field("highest_peer_prekey_id", &self.highest_peer_prekey_id)
            .field("local_prekey_store", &self.local_prekey_store)
            .field(
                "receive_epochs",
                &format_args!("<{} redacted epochs>", self.receive_epochs.len()),
            )
            .finish()
    }
}

impl Drop for GeneralSparsePQState {
    fn drop(&mut self) {
        if let Some(chain_key) = self.send_chain_key.as_mut() {
            chain_key.zeroize();
        }
        self.receive_epochs.clear();
    }
}

impl GeneralSparsePQState {
    /// Compatibility constructor retained for tests and migration builds.
    ///
    /// Production builds intentionally do not expose this constructor because
    /// a zero epoch size must not panic and the first-message-only epoch update
    /// policy is not acceptable for active-adversary recovery.
    #[cfg(any(test, not(feature = "production")))]
    pub fn try_new(
        epoch_size: u64,
        peer_prekeys: Vec<PQEpochPreKeyPublic>,
        local_prekey_private_keys: HashMap<u64, PQKeyPair>,
    ) -> Result<Self> {
        let epoch_size =
            NonZeroU64::new(epoch_size).ok_or_else(|| anyhow!("epoch_size must be non-zero"))?;
        Ok(Self::new_internal(
            epoch_size,
            peer_prekeys,
            PQEpochPrivateKeyStore::from_legacy(local_prekey_private_keys),
            PQEpochUpdateDeliveryPolicy::FirstMessageOnly,
        ))
    }

    /// Panic-free production constructor.
    ///
    /// The non-zero type makes the epoch-size invariant structural, and
    /// `EveryMessage` ensures that an attacker cannot selectively suppress only
    /// the epoch update while allowing later messages in that epoch through.
    pub fn new_production(
        epoch_size: NonZeroU64,
        peer_prekeys: Vec<PQEpochPreKeyPublic>,
        local_prekey_store: PQEpochPrivateKeyStore,
    ) -> Self {
        Self::new_internal(
            epoch_size,
            peer_prekeys,
            local_prekey_store,
            PQEpochUpdateDeliveryPolicy::EveryMessage,
        )
    }

    #[cfg(any(test, not(feature = "production")))]
    pub fn try_new_with_local_prekey_store(
        epoch_size: u64,
        peer_prekeys: Vec<PQEpochPreKeyPublic>,
        local_prekey_store: PQEpochPrivateKeyStore,
    ) -> Result<Self> {
        let epoch_size =
            NonZeroU64::new(epoch_size).ok_or_else(|| anyhow!("epoch_size must be non-zero"))?;
        Ok(Self::new_internal(
            epoch_size,
            peer_prekeys,
            local_prekey_store,
            PQEpochUpdateDeliveryPolicy::FirstMessageOnly,
        ))
    }

    #[cfg(any(test, not(feature = "production")))]
    pub fn new_with_policy(
        epoch_size: NonZeroU64,
        peer_prekeys: Vec<PQEpochPreKeyPublic>,
        local_prekey_store: PQEpochPrivateKeyStore,
        epoch_update_delivery_policy: PQEpochUpdateDeliveryPolicy,
    ) -> Self {
        Self::new_internal(
            epoch_size,
            peer_prekeys,
            local_prekey_store,
            epoch_update_delivery_policy,
        )
    }

    fn new_internal(
        epoch_size: NonZeroU64,
        peer_prekeys: Vec<PQEpochPreKeyPublic>,
        local_prekey_store: PQEpochPrivateKeyStore,
        epoch_update_delivery_policy: PQEpochUpdateDeliveryPolicy,
    ) -> Self {
        let highest_peer_prekey_id = peer_prekeys.iter().map(|prekey| prekey.key_id).max();

        Self {
            epoch_size: epoch_size.get(),
            next_send_message_number: 0,
            send_epoch_id: 0,
            send_epoch_message_index: 0,
            send_chain_key: None,
            current_epoch_update: None,
            epoch_update_delivery_policy,
            peer_prekeys: VecDeque::from(peer_prekeys),
            peer_prekey_generation: 0,
            highest_peer_prekey_id,
            local_prekey_store,
            receive_epochs: HashMap::new(),
        }
    }

    pub fn epoch_size(&self) -> u64 {
        self.epoch_size
    }

    pub fn epoch_update_delivery_policy(&self) -> PQEpochUpdateDeliveryPolicy {
        self.epoch_update_delivery_policy
    }

    /// Installs a verified, monotonically newer peer PQ epoch-key batch.
    ///
    /// The batch is identity-bound and dual-signed. Generations may advance by
    /// more than one, but rollback and any key-id reuse are rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn install_verified_peer_prekey_batch(
        &mut self,
        batch: &SignedPQEpochKeyBatch,
        expected_user_id: &str,
        expected_device_id: &str,
        trusted_ed25519_key: Ed25519PublicKey,
        trusted_mldsa_public_key_bytes: &[u8],
        now_unix_secs: u64,
    ) -> Result<usize> {
        let minimum_generation = self
            .peer_prekey_generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("peer PQ prekey generation overflow"))?;

        let prekeys = batch.verified_prekeys(
            ExpectedPQEpochBatchIdentity::new(expected_user_id, expected_device_id),
            trusted_ed25519_key,
            trusted_mldsa_public_key_bytes,
            now_unix_secs,
            minimum_generation,
        )?;

        if self
            .peer_prekeys
            .len()
            .checked_add(prekeys.len())
            .ok_or_else(|| anyhow!("peer PQ epoch prekey inventory overflow"))?
            > MAX_PEER_PQ_EPOCH_PREKEYS
        {
            bail!(
                "peer PQ epoch prekey inventory exceeds bound: current={}, incoming={}, maximum={}",
                self.peer_prekeys.len(),
                prekeys.len(),
                MAX_PEER_PQ_EPOCH_PREKEYS
            );
        }

        if let (Some(highest), Some(first)) = (self.highest_peer_prekey_id, prekeys.first()) {
            if first.key_id <= highest {
                bail!(
                    "peer PQ epoch key id must advance monotonically: highest={}, incoming_first={}",
                    highest,
                    first.key_id
                );
            }
        }

        if let Some(last) = prekeys.last() {
            self.highest_peer_prekey_id = Some(last.key_id);
        }
        self.peer_prekeys.extend(prekeys.iter().cloned());
        self.peer_prekey_generation = batch.generation;

        Ok(prekeys.len())
    }

    pub fn peer_prekey_generation(&self) -> u64 {
        self.peer_prekey_generation
    }

    pub fn peer_prekey_inventory(&self) -> usize {
        self.peer_prekeys.len()
    }

    pub fn local_prekey_store(&self) -> &PQEpochPrivateKeyStore {
        &self.local_prekey_store
    }

    pub fn local_prekey_store_mut(&mut self) -> &mut PQEpochPrivateKeyStore {
        &mut self.local_prekey_store
    }

    /// Compatibility helper that prepares and immediately commits the send step.
    ///
    /// Production callers that need full crash safety should prefer
    /// `prepare_encrypt_next_header()`, build/persist the complete outbound
    /// message transaction, then call `commit_send_step()` before exposing the
    /// ciphertext to the network layer.
    #[cfg(any(test, not(feature = "production")))]
    pub fn encrypt_next_header(&mut self, olm_session_id: &str) -> Result<SparsePQSendStep> {
        let prepared = self.prepare_encrypt_next_header(olm_session_id)?;
        self.commit_send_step(&prepared)?;
        Ok(prepared.into_send_step())
    }

    /// Derive outbound PQ header/message key on a staged send state.
    ///
    /// This function does not consume a peer prekey and does not advance the
    /// real send chain. If the caller fails to encrypt/persist the outbound
    /// message, simply drop the prepared step.
    pub fn prepare_encrypt_next_header(
        &self,
        olm_session_id: &str,
    ) -> Result<PreparedSparsePQSendStep> {
        let base_send_state = self.send_state_snapshot();
        let mut staged_send_state = base_send_state.clone();

        let message_number = staged_send_state.next_send_message_number;

        let need_new_epoch = staged_send_state.send_chain_key.is_none()
            || staged_send_state.send_epoch_message_index >= self.epoch_size;

        let newly_created_update = if need_new_epoch {
            let update =
                Self::start_new_send_epoch_on_staged(&mut staged_send_state, olm_session_id)?;
            staged_send_state.current_epoch_update = Some(update.clone());
            Some(update)
        } else {
            None
        };

        let pq_update = match self.epoch_update_delivery_policy {
            PQEpochUpdateDeliveryPolicy::FirstMessageOnly => newly_created_update,
            PQEpochUpdateDeliveryPolicy::EveryMessage => {
                staged_send_state.current_epoch_update.clone()
            }
        };

        let epoch_id = staged_send_state.send_epoch_id;
        let epoch_message_index = staged_send_state.send_epoch_message_index;

        let chain_key = staged_send_state
            .send_chain_key
            .ok_or_else(|| anyhow!("Missing staged send chain key"))?;

        let (pq_message_key, mut next_chain_key) = derive_message_key_and_next_chain_key(
            &chain_key,
            olm_session_id,
            epoch_id,
            epoch_message_index,
            message_number,
        );

        staged_send_state.send_chain_key = Some(next_chain_key);
        next_chain_key.zeroize();
        staged_send_state.send_epoch_message_index = staged_send_state
            .send_epoch_message_index
            .checked_add(1)
            .ok_or_else(|| anyhow!("PQ send epoch message index overflow"))?;
        staged_send_state.next_send_message_number = staged_send_state
            .next_send_message_number
            .checked_add(1)
            .ok_or_else(|| anyhow!("PQ send message number overflow"))?;

        Ok(PreparedSparsePQSendStep {
            send_step: SparsePQSendStep {
                message_number,
                epoch_id,
                epoch_message_index,
                pq_update,
                pq_message_key,
            },
            base_send_state,
            committed_send_state: staged_send_state,
        })
    }

    pub fn validate_send_step_commit(&self, prepared: &PreparedSparsePQSendStep) -> Result<()> {
        let current_send_state = self.send_state_snapshot();

        if current_send_state != prepared.base_send_state {
            bail!("stale PQ send step cannot be committed");
        }

        Ok(())
    }

    /// Commit a prepared outbound PQ step after the caller has successfully
    /// encrypted and durably staged the corresponding outbound message/state.
    pub fn commit_send_step(&mut self, prepared: &PreparedSparsePQSendStep) -> Result<()> {
        self.validate_send_step_commit(prepared)?;
        self.apply_send_state(prepared.committed_send_state.clone());
        Ok(())
    }

    /// Derive the PQ message key from a header without mutating live receive state.
    ///
    /// This preparation step does not consume the local private prekey, install
    /// the epoch, remove live skipped keys, or advance the live chain. The caller
    /// must authenticate the AEAD body before invoking `commit_receive_step()`.
    pub fn decrypt_next_header(
        &self,
        olm_session_id: &str,
        message_number: u64,
        epoch_id: u64,
        epoch_message_index: u64,
        pq_update: Option<&PQEpochUpdate>,
    ) -> Result<SparsePQReceiveResult> {
        self.decrypt_next_header_at(
            olm_session_id,
            message_number,
            epoch_id,
            epoch_message_index,
            pq_update,
            current_unix_time_secs()?,
        )
    }

    /// Time-explicit receive preparation used by deterministic tests and hosts
    /// that bind key validity to a trusted clock.
    pub fn decrypt_next_header_at(
        &self,
        olm_session_id: &str,
        message_number: u64,
        epoch_id: u64,
        epoch_message_index: u64,
        pq_update: Option<&PQEpochUpdate>,
        now_unix_secs: u64,
    ) -> Result<SparsePQReceiveResult> {
        if let Some(update) = pq_update {
            if update.epoch_id != epoch_id {
                bail!(
                    "PQ update epoch_id mismatch: header={}, update={}",
                    epoch_id,
                    update.epoch_id
                );
            }
        }

        let (mut epoch_state, base_epoch_state, receiver_prekey_id_to_consume) =
            match self.receive_epochs.get(&epoch_id) {
                Some(existing_epoch_state) => {
                    if let Some(update) = pq_update {
                        if update != &existing_epoch_state.epoch_update {
                            bail!("conflicting PQ update for an already-installed epoch");
                        }
                    }

                    (
                        existing_epoch_state.clone(),
                        Some(existing_epoch_state.clone()),
                        None,
                    )
                }
                None => {
                    let Some(update) = pq_update else {
                        return Ok(SparsePQReceiveResult::PendingEpoch { epoch_id });
                    };

                    let epoch_state = self.prepare_receive_epoch(
                        olm_session_id,
                        update,
                        message_number,
                        epoch_message_index,
                        now_unix_secs,
                    )?;

                    // The one-time private prekey is only consumed after AEAD succeeds.
                    (epoch_state, None, Some(update.receiver_prekey_id))
                }
            };

        let pq_message_key = derive_receive_message_key_on_staged_epoch(
            &mut epoch_state,
            olm_session_id,
            epoch_id,
            epoch_message_index,
            message_number,
        )?;

        let receive_step = SparsePQReceiveStep {
            message_number,
            epoch_id,
            epoch_message_index,
            pq_message_key,
            base_epoch_state,
            committed_epoch_state: epoch_state,
            receiver_prekey_id_to_consume,
        };

        Ok(SparsePQReceiveResult::Ready {
            message_number,
            epoch_id,
            epoch_message_index,
            pq_message_key,
            receive_step,
        })
    }

    /// Validate that a staged PQ receive step can still be committed.
    ///
    /// This performs the stale-step and prekey-consumption checks without
    /// mutating the real receive epoch map or local private prekey set.
    pub fn validate_receive_step_commit(&self, receive_step: &SparsePQReceiveStep) -> Result<()> {
        if let Some(receiver_prekey_id) = receive_step.receiver_prekey_id_to_consume {
            if self.receive_epochs.contains_key(&receive_step.epoch_id) {
                bail!(
                    "PQ receive epoch {} was already committed before this step",
                    receive_step.epoch_id
                );
            }

            self.local_prekey_store
                .validate_consume(receiver_prekey_id)
                .map_err(|_| anyhow!("Missing prekey at PQ receive commit"))?;
        } else {
            let base_epoch_state = receive_step
                .base_epoch_state
                .as_ref()
                .ok_or_else(|| anyhow!("Missing base PQ receive epoch state"))?;

            let current_epoch_state = self
                .receive_epochs
                .get(&receive_step.epoch_id)
                .ok_or_else(|| anyhow!("Missing current PQ receive epoch at commit"))?;

            if current_epoch_state != base_epoch_state {
                bail!("stale PQ receive step cannot be committed");
            }
        }

        Ok(())
    }

    /// Commit PQ receive state after successful AEAD body authentication.
    ///
    /// If AEAD fails, the caller must not invoke this method.
    pub fn commit_receive_step(&mut self, receive_step: &SparsePQReceiveStep) -> Result<()> {
        self.validate_receive_step_commit(receive_step)?;

        if let Some(receiver_prekey_id) = receive_step.receiver_prekey_id_to_consume {
            self.local_prekey_store
                .commit_consume(receiver_prekey_id)
                .map_err(|_| anyhow!("Missing prekey at PQ receive commit"))?;
        }

        self.receive_epochs.insert(
            receive_step.epoch_id,
            receive_step.committed_epoch_state.clone(),
        );

        Ok(())
    }

    fn start_new_send_epoch_on_staged(
        staged_send_state: &mut SendState,
        session_id: &str,
    ) -> Result<PQEpochUpdate> {
        let peer_prekey = staged_send_state
            .peer_prekeys
            .pop_front()
            .ok_or_else(|| anyhow!("No peer PQ epoch prekey"))?;

        let peer_pk =
            <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(&peer_prekey.public_key_bytes)
                .map_err(|_| anyhow!("Invalid ML-KEM public key"))?;

        let (pq_ciphertext, pq_shared_secret) = PQKeyPair::encapsulate_to(&peer_pk);

        let epoch_id = if staged_send_state.send_chain_key.is_none() {
            0
        } else {
            staged_send_state
                .send_epoch_id
                .checked_add(1)
                .ok_or_else(|| anyhow!("PQ send epoch id overflow"))?
        };

        let mut epoch_chain_key = derive_epoch_chain_key(
            session_id,
            epoch_id,
            peer_prekey.key_id,
            pq_shared_secret.as_slice(),
            &pq_ciphertext,
        );

        staged_send_state.send_epoch_id = epoch_id;
        staged_send_state.send_epoch_message_index = 0;
        staged_send_state.send_chain_key = Some(epoch_chain_key);
        epoch_chain_key.zeroize();

        Ok(PQEpochUpdate {
            epoch_id,
            receiver_prekey_id: peer_prekey.key_id,
            pq_ciphertext,
        })
    }

    fn send_state_snapshot(&self) -> SendState {
        SendState {
            next_send_message_number: self.next_send_message_number,
            send_epoch_id: self.send_epoch_id,
            send_epoch_message_index: self.send_epoch_message_index,
            send_chain_key: self.send_chain_key,
            current_epoch_update: self.current_epoch_update.clone(),
            peer_prekeys: self.peer_prekeys.clone(),
        }
    }

    fn apply_send_state(&mut self, mut send_state: SendState) {
        self.next_send_message_number = send_state.next_send_message_number;
        self.send_epoch_id = send_state.send_epoch_id;
        self.send_epoch_message_index = send_state.send_epoch_message_index;
        self.send_chain_key = send_state.send_chain_key.take();
        self.current_epoch_update = send_state.current_epoch_update.take();
        self.peer_prekeys = std::mem::take(&mut send_state.peer_prekeys);
    }

    fn prepare_receive_epoch(
        &self,
        session_id: &str,
        update: &PQEpochUpdate,
        message_number: u64,
        epoch_message_index: u64,
        now_unix_secs: u64,
    ) -> Result<ReceiveEpochState> {
        let pq_shared_secret = self.local_prekey_store.decapsulate_at(
            update.receiver_prekey_id,
            &update.pq_ciphertext,
            now_unix_secs,
        )?;

        let epoch_start_message_number = message_number
            .checked_sub(epoch_message_index)
            .ok_or_else(|| anyhow!("PQ epoch message index exceeds global message number"))?;

        let mut epoch_chain_key = derive_epoch_chain_key(
            session_id,
            update.epoch_id,
            update.receiver_prekey_id,
            pq_shared_secret.as_slice(),
            &update.pq_ciphertext,
        );

        let state = ReceiveEpochState {
            next_expected_index: 0,
            epoch_start_message_number,
            epoch_update: update.clone(),
            chain_key: epoch_chain_key,
            skipped_keys: HashMap::new(),
        };
        epoch_chain_key.zeroize();

        Ok(state)
    }
}

fn current_unix_time_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| anyhow!("system clock is before UNIX epoch"))
}

fn derive_receive_message_key_on_staged_epoch(
    epoch_state: &mut ReceiveEpochState,
    olm_session_id: &str,
    epoch_id: u64,
    epoch_message_index: u64,
    message_number: u64,
) -> Result<[u8; 32]> {
    let expected_message_number = epoch_state
        .epoch_start_message_number
        .checked_add(epoch_message_index)
        .ok_or_else(|| anyhow!("PQ message number overflow"))?;
    if expected_message_number != message_number {
        bail!(
            "PQ epoch/global message-number invariant violated: expected={}, got={}",
            expected_message_number,
            message_number
        );
    }

    if let Some(skipped_key) = epoch_state.skipped_keys.remove(&epoch_message_index) {
        return Ok(skipped_key);
    }

    if epoch_message_index < epoch_state.next_expected_index {
        bail!("Message key already used");
    }

    if epoch_message_index > epoch_state.next_expected_index {
        let skipped_count = epoch_message_index - epoch_state.next_expected_index;

        if skipped_count > MAX_SKIP {
            bail!("Too many skipped PQ message keys");
        }

        while epoch_state.next_expected_index < epoch_message_index {
            let skipped_index = epoch_state.next_expected_index;

            let skipped_message_number = epoch_state
                .epoch_start_message_number
                .checked_add(skipped_index)
                .ok_or_else(|| anyhow!("PQ skipped message number overflow"))?;

            let (mut skipped_key, mut next_chain_key) = derive_message_key_and_next_chain_key(
                &epoch_state.chain_key,
                olm_session_id,
                epoch_id,
                skipped_index,
                skipped_message_number,
            );

            epoch_state.chain_key = next_chain_key;
            next_chain_key.zeroize();
            epoch_state.skipped_keys.insert(skipped_index, skipped_key);
            skipped_key.zeroize();
            epoch_state.next_expected_index = epoch_state
                .next_expected_index
                .checked_add(1)
                .ok_or_else(|| anyhow!("PQ receive epoch index overflow"))?;
        }
    }

    let (pq_message_key, mut next_chain_key) = derive_message_key_and_next_chain_key(
        &epoch_state.chain_key,
        olm_session_id,
        epoch_id,
        epoch_message_index,
        message_number,
    );

    epoch_state.chain_key = next_chain_key;
    next_chain_key.zeroize();
    epoch_state.next_expected_index = epoch_message_index
        .checked_add(1)
        .ok_or_else(|| anyhow!("PQ receive epoch index overflow"))?;

    Ok(pq_message_key)
}

fn derive_epoch_chain_key(
    session_id: &str,
    epoch_id: u64,
    receiver_prekey_id: u64,
    pq_shared_secret: &[u8],
    pq_ciphertext: &[u8],
) -> [u8; 32] {
    let salt = session_salt(session_id);

    let info = encode_info(&[
        GENERAL_SPARSE_PQ_EPOCH_CHAIN_KEY_KDF_DOMAIN,
        &epoch_id.to_le_bytes(),
        &receiver_prekey_id.to_le_bytes(),
        pq_ciphertext,
    ]);

    hkdf_derive_32(&salt, pq_shared_secret, &info)
}

fn derive_message_key_and_next_chain_key(
    chain_key: &[u8; 32],
    session_id: &str,
    epoch_id: u64,
    epoch_message_index: u64,
    message_number: u64,
) -> ([u8; 32], [u8; 32]) {
    let salt = session_salt(session_id);

    let msg_info = encode_info(&[
        GENERAL_SPARSE_PQ_MESSAGE_KEY_KDF_DOMAIN,
        &epoch_id.to_le_bytes(),
        &epoch_message_index.to_le_bytes(),
        &message_number.to_le_bytes(),
    ]);

    let message_key = hkdf_derive_32(&salt, chain_key, &msg_info);

    // Intentionally use a constant-only HKDF info value for the one-way chain
    // advance. Positional context is bound into the message-key derivation
    // above; the next-chain transition only needs deterministic domain
    // separation from message-key derivation. Changing this encoding would
    // change the protocol KDF output and therefore requires a protocol-version
    // change rather than a cosmetic refactor.
    let next_chain_key = hkdf_derive_32(
        &salt,
        chain_key,
        GENERAL_SPARSE_PQ_NEXT_CHAIN_KEY_KDF_DOMAIN,
    );

    (message_key, next_chain_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pair(epoch_size: u64) -> (GeneralSparsePQState, GeneralSparsePQState) {
        let (alice_public_prekeys, alice_private_prekeys) = generate_pq_epoch_prekeys(1, 8);
        let (bob_public_prekeys, bob_private_prekeys) = generate_pq_epoch_prekeys(100, 8);

        let alice =
            GeneralSparsePQState::try_new(epoch_size, bob_public_prekeys, alice_private_prekeys)
                .expect("test epoch_size must be non-zero");
        let bob =
            GeneralSparsePQState::try_new(epoch_size, alice_public_prekeys, bob_private_prekeys)
                .expect("test epoch_size must be non-zero");

        (alice, bob)
    }

    fn receive_step_from_result(result: SparsePQReceiveResult) -> SparsePQReceiveStep {
        match result {
            SparsePQReceiveResult::Ready { receive_step, .. } => receive_step,
            SparsePQReceiveResult::PendingEpoch { epoch_id } => {
                panic!("unexpected pending PQ epoch {epoch_id}")
            }
        }
    }

    #[test]
    fn debug_output_redacts_message_and_chain_keys() -> Result<()> {
        let session_id = "p0-6-pq-redacted-debug";
        let (alice, _) = make_pair(8);

        let prepared = alice.prepare_encrypt_next_header(session_id)?;
        let debug = format!("{prepared:?}");

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&format!("{:?}", prepared.send_step.pq_message_key)));

        Ok(())
    }

    #[test]
    fn prepared_send_does_not_mutate_state_until_commit() -> Result<()> {
        let session_id = "p0-5-pq-send-stage";
        let (mut alice, _) = make_pair(8);

        let prepared = alice.prepare_encrypt_next_header(session_id)?;

        assert_eq!(prepared.send_step.message_number, 0);
        assert_eq!(alice.next_send_message_number, 0);
        assert_eq!(alice.send_chain_key, None);

        alice.commit_send_step(&prepared)?;

        assert_eq!(alice.next_send_message_number, 1);
        assert!(alice.send_chain_key.is_some());

        Ok(())
    }

    #[test]
    fn stale_prepared_send_step_is_rejected() -> Result<()> {
        let session_id = "p0-5-pq-stale-send";
        let (mut alice, _) = make_pair(8);

        let first = alice.prepare_encrypt_next_header(session_id)?;
        let stale = alice.prepare_encrypt_next_header(session_id)?;

        alice.commit_send_step(&first)?;

        let result = alice.commit_send_step(&stale);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn prepared_receive_does_not_mutate_state_until_commit() -> Result<()> {
        let session_id = "p0-5-pq-receive-stage";
        let (mut alice, mut bob) = make_pair(8);

        let prepared_send = alice.prepare_encrypt_next_header(session_id)?;
        alice.commit_send_step(&prepared_send)?;

        let send_step = prepared_send.as_send_step();
        let receive_step = receive_step_from_result(bob.decrypt_next_header(
            session_id,
            send_step.message_number,
            send_step.epoch_id,
            send_step.epoch_message_index,
            send_step.pq_update.as_ref(),
        )?);

        assert!(bob.receive_epochs.is_empty());

        bob.commit_receive_step(&receive_step)?;

        assert!(bob.receive_epochs.contains_key(&send_step.epoch_id));

        Ok(())
    }

    #[test]
    fn stale_receive_step_is_rejected() -> Result<()> {
        let session_id = "p0-5-pq-stale-receive";
        let (mut alice, mut bob) = make_pair(8);

        let first_send = alice.prepare_encrypt_next_header(session_id)?;
        alice.commit_send_step(&first_send)?;

        let first_step = first_send.as_send_step();
        let first_receive = receive_step_from_result(bob.decrypt_next_header(
            session_id,
            first_step.message_number,
            first_step.epoch_id,
            first_step.epoch_message_index,
            first_step.pq_update.as_ref(),
        )?);
        bob.commit_receive_step(&first_receive)?;

        let second_send = alice.prepare_encrypt_next_header(session_id)?;
        alice.commit_send_step(&second_send)?;

        let second_step = second_send.as_send_step();
        let second_receive = receive_step_from_result(bob.decrypt_next_header(
            session_id,
            second_step.message_number,
            second_step.epoch_id,
            second_step.epoch_message_index,
            second_step.pq_update.as_ref(),
        )?);

        bob.commit_receive_step(&second_receive)?;

        let result = bob.commit_receive_step(&second_receive);
        assert!(result.is_err());

        Ok(())
    }
    #[test]
    fn repeated_epoch_update_recovers_after_first_message_is_dropped() -> Result<()> {
        let session_id = "pq-every-message-recovery";
        let (alice_public, alice_private) = generate_pq_epoch_prekeys(1, 8);
        let (bob_public, bob_private) = generate_pq_epoch_prekeys(100, 8);
        let epoch_size = NonZeroU64::new(4).ok_or_else(|| anyhow!("non-zero test epoch"))?;

        let mut alice = GeneralSparsePQState::new_with_policy(
            epoch_size,
            bob_public,
            PQEpochPrivateKeyStore::from_legacy(alice_private),
            PQEpochUpdateDeliveryPolicy::EveryMessage,
        );
        let mut bob = GeneralSparsePQState::new_with_policy(
            epoch_size,
            alice_public,
            PQEpochPrivateKeyStore::from_legacy(bob_private),
            PQEpochUpdateDeliveryPolicy::EveryMessage,
        );

        let first = alice.prepare_encrypt_next_header(session_id)?;
        let first_step = first.as_send_step().clone();
        alice.commit_send_step(&first)?;
        assert!(first_step.pq_update.is_some());

        // Simulate selective loss of the first epoch message. The second message
        // repeats the same authenticated epoch update under the production
        // EveryMessage delivery policy.
        let second = alice.prepare_encrypt_next_header(session_id)?;
        let second_step = second.as_send_step().clone();
        alice.commit_send_step(&second)?;
        assert_eq!(first_step.pq_update, second_step.pq_update);

        let second_receive = bob.decrypt_next_header(
            session_id,
            second_step.message_number,
            second_step.epoch_id,
            second_step.epoch_message_index,
            second_step.pq_update.as_ref(),
        )?;
        let SparsePQReceiveResult::Ready {
            pq_message_key: second_key,
            receive_step: second_receive_step,
            ..
        } = second_receive
        else {
            bail!("repeated epoch update must recover the missing epoch");
        };
        assert_eq!(second_key, second_step.pq_message_key);
        bob.commit_receive_step(&second_receive_step)?;

        // The skipped first message derives against the recorded epoch start
        // message number rather than epoch_id * epoch_size.
        let first_receive = bob.decrypt_next_header(
            session_id,
            first_step.message_number,
            first_step.epoch_id,
            first_step.epoch_message_index,
            first_step.pq_update.as_ref(),
        )?;
        let SparsePQReceiveResult::Ready {
            pq_message_key: first_key,
            receive_step: first_receive_step,
            ..
        } = first_receive
        else {
            bail!("skipped first message must be recoverable");
        };
        assert_eq!(first_key, first_step.pq_message_key);
        bob.commit_receive_step(&first_receive_step)?;

        Ok(())
    }

    #[test]
    fn conflicting_retransmitted_epoch_update_is_rejected() -> Result<()> {
        let session_id = "pq-conflicting-retransmit";
        let (alice_public, alice_private) = generate_pq_epoch_prekeys(1, 8);
        let (bob_public, bob_private) = generate_pq_epoch_prekeys(100, 8);
        let epoch_size = NonZeroU64::new(4).ok_or_else(|| anyhow!("non-zero test epoch"))?;

        let mut alice = GeneralSparsePQState::new_with_policy(
            epoch_size,
            bob_public,
            PQEpochPrivateKeyStore::from_legacy(alice_private),
            PQEpochUpdateDeliveryPolicy::EveryMessage,
        );
        let mut bob = GeneralSparsePQState::new_with_policy(
            epoch_size,
            alice_public,
            PQEpochPrivateKeyStore::from_legacy(bob_private),
            PQEpochUpdateDeliveryPolicy::EveryMessage,
        );

        let first = alice.prepare_encrypt_next_header(session_id)?;
        let first_step = first.as_send_step().clone();
        alice.commit_send_step(&first)?;

        let first_receive = bob.decrypt_next_header(
            session_id,
            first_step.message_number,
            first_step.epoch_id,
            first_step.epoch_message_index,
            first_step.pq_update.as_ref(),
        )?;
        let SparsePQReceiveResult::Ready {
            receive_step: first_receive_step,
            ..
        } = first_receive
        else {
            bail!("first epoch message must be ready");
        };
        bob.commit_receive_step(&first_receive_step)?;

        let second = alice.prepare_encrypt_next_header(session_id)?;
        let second_step = second.as_send_step().clone();
        alice.commit_send_step(&second)?;
        let mut conflicting = second_step
            .pq_update
            .clone()
            .ok_or_else(|| anyhow!("EveryMessage must carry an update"))?;
        conflicting.pq_ciphertext[0] ^= 1;

        let result = bob.decrypt_next_header(
            session_id,
            second_step.message_number,
            second_step.epoch_id,
            second_step.epoch_message_index,
            Some(&conflicting),
        );
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn skipped_key_derivation_uses_recorded_epoch_start_not_epoch_times_size() -> Result<()> {
        let session_id = "ar01-f03-decoupling";
        let epoch_id = 77;
        let epoch_start_message_number = 10;
        let initial_chain_key = [0x42u8; 32];
        let update = PQEpochUpdate {
            epoch_id,
            receiver_prekey_id: 999,
            pq_ciphertext: vec![1, 2, 3, 4],
        };
        let mut state = ReceiveEpochState {
            next_expected_index: 0,
            epoch_start_message_number,
            epoch_update: update,
            chain_key: initial_chain_key,
            skipped_keys: HashMap::new(),
        };

        // Ask for index 2 first. This deliberately violates the old implicit
        // epoch_id * epoch_size mapping while remaining internally consistent
        // with the recorded epoch start message number.
        let current_key = derive_receive_message_key_on_staged_epoch(
            &mut state,
            session_id,
            epoch_id,
            2,
            epoch_start_message_number + 2,
        )?;
        let (expected_index0, next0) = derive_message_key_and_next_chain_key(
            &initial_chain_key,
            session_id,
            epoch_id,
            0,
            epoch_start_message_number,
        );
        let (_expected_index1, next1) = derive_message_key_and_next_chain_key(
            &next0,
            session_id,
            epoch_id,
            1,
            epoch_start_message_number + 1,
        );
        let (expected_index2, _) = derive_message_key_and_next_chain_key(
            &next1,
            session_id,
            epoch_id,
            2,
            epoch_start_message_number + 2,
        );
        assert_eq!(current_key, expected_index2);

        let skipped0 = derive_receive_message_key_on_staged_epoch(
            &mut state,
            session_id,
            epoch_id,
            0,
            epoch_start_message_number,
        )?;
        assert_eq!(skipped0, expected_index0);

        let wrong_global =
            derive_receive_message_key_on_staged_epoch(&mut state, session_id, epoch_id, 1, 9999);
        assert!(wrong_global.is_err());
        Ok(())
    }

    #[test]
    fn production_constructor_forces_every_message_epoch_updates() -> Result<()> {
        let epoch_size = NonZeroU64::new(4).ok_or_else(|| anyhow!("non-zero test epoch"))?;
        let mut alice_store = PQEpochPrivateKeyStore::new(1);
        let alice_public = alice_store.generate_batch(1, 8, 100, 200)?;
        let mut bob_store = PQEpochPrivateKeyStore::new(100);
        let bob_public = bob_store.generate_batch(1, 8, 100, 200)?;

        let mut alice = GeneralSparsePQState::new_production(epoch_size, bob_public, alice_store);
        let _bob = GeneralSparsePQState::new_production(epoch_size, alice_public, bob_store);
        assert_eq!(
            alice.epoch_update_delivery_policy(),
            PQEpochUpdateDeliveryPolicy::EveryMessage
        );

        let first = alice.prepare_encrypt_next_header("production-policy")?;
        let first_update = first
            .as_send_step()
            .pq_update
            .clone()
            .ok_or_else(|| anyhow!("first production message must carry PQ update"))?;
        alice.commit_send_step(&first)?;

        let second = alice.prepare_encrypt_next_header("production-policy")?;
        assert_eq!(
            second.as_send_step().pq_update.as_ref(),
            Some(&first_update)
        );
        Ok(())
    }
}
