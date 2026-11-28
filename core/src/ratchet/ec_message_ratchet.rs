use std::collections::VecDeque;

use anyhow::{bail, Result};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::kdf::{encode_info, hkdf_derive_32};

const EC_MESSAGE_KEY_KDF_DOMAIN: &[u8] = b"matrix-vodozemac-general-ec-ratchet-key-v1";

pub const DEFAULT_MAX_SKIPPED_MESSAGE_KEYS: usize = 1024;

pub struct ECKeyPair {
    pub(crate) secret: StaticSecret,
    pub(crate) public: PublicKey,
}

// `ECKeyPair::new()` generates fresh private key material.
// We intentionally keep key generation explicit instead of implementing
// `Default`, because `ECKeyPair::default()` would hide a security-sensitive
// random-key generation side effect behind a generic trait call.
#[allow(clippy::new_without_default)]
impl ECKeyPair {
    pub fn new() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);

        Self { secret, public }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }
}

pub struct ECRatchetSendStep {
    pub message_number: u64,
    pub sender_next_ec_public_key: Vec<u8>,
    pub ec_message_key: [u8; 32],
}

impl Drop for ECRatchetSendStep {
    fn drop(&mut self) {
        self.ec_message_key.zeroize();
    }
}

/// Prepared outbound EC ratchet transition.
///
/// Preparation derives the outbound key and generates the next advertised EC
/// keypair without mutating long-lived state. Commit is explicit so a caller
/// can durably stage the complete outbound message before advancing the ratchet.
#[must_use = "PreparedECRatchetSendStep must be committed or dropped"]
pub struct PreparedECRatchetSendStep {
    send_step: ECRatchetSendStep,
    base_next_send_message_number: u64,
    base_peer_receiving_public_key: [u8; 32],
    next_keypair: Option<ECKeyPair>,
}

impl PreparedECRatchetSendStep {
    pub fn message_number(&self) -> u64 {
        self.send_step.message_number
    }

    pub fn ec_message_key(&self) -> &[u8; 32] {
        &self.send_step.ec_message_key
    }

    pub fn sender_next_ec_public_key(&self) -> &[u8] {
        &self.send_step.sender_next_ec_public_key
    }

    pub fn as_send_step(&self) -> &ECRatchetSendStep {
        &self.send_step
    }

    pub fn into_send_step(self) -> ECRatchetSendStep {
        self.send_step
    }

    pub(crate) fn zeroize_message_key(&mut self) {
        self.send_step.ec_message_key.zeroize();
    }
}

/// Tentative receive step.
///
/// The step contains the EC key derived with one retained local receiving
/// keypair. The outer EC-PQ epoch ratchet layer may try more than one step because a
/// crossed/simultaneous send can legitimately target the receiver key that was
/// current immediately before the local endpoint sent its own message.
///
/// State is committed only after AEAD authentication succeeds.
pub struct ECRatchetReceiveStep {
    pub message_number: u64,
    pub ec_message_key: [u8; 32],
    sender_next_ec_public_key: [u8; 32],
    own_receiving_public_key: [u8; 32],
}

impl Drop for ECRatchetReceiveStep {
    fn drop(&mut self) {
        self.ec_message_key.zeroize();
    }
}

pub struct ECMessageRatchetState {
    /// Retained local receiving keypairs, oldest first and current key last.
    ///
    /// Before Sprint 1 the state kept only the newest keypair. That breaks a
    /// valid crossed-send trace: both endpoints can send while the peer still
    /// targets the previous receiving public key. Keeping a bounded history
    /// makes those messages decryptable without changing the wire format.
    own_receiving_keypairs: VecDeque<ECKeyPair>,
    peer_receiving_public_key: PublicKey,

    latest_peer_message_number: Option<u64>,
    next_send_message_number: u64,

    max_skipped_message_keys: usize,
}

impl ECMessageRatchetState {
    pub fn new(
        own_initial_receiving_keypair: ECKeyPair,
        peer_initial_receiving_public_key_bytes: [u8; 32],
    ) -> Self {
        let mut own_receiving_keypairs = VecDeque::new();
        own_receiving_keypairs.push_back(own_initial_receiving_keypair);

        Self {
            own_receiving_keypairs,
            peer_receiving_public_key: PublicKey::from(peer_initial_receiving_public_key_bytes),
            latest_peer_message_number: None,
            next_send_message_number: 0,
            max_skipped_message_keys: DEFAULT_MAX_SKIPPED_MESSAGE_KEYS,
        }
    }

    pub fn set_max_skipped_message_keys(&mut self, max_skipped_message_keys: usize) {
        self.max_skipped_message_keys = max_skipped_message_keys;
        self.prune_retained_receiving_keypairs();
    }

    pub fn max_skipped_message_keys(&self) -> usize {
        self.max_skipped_message_keys
    }

    pub fn latest_peer_message_number(&self) -> Option<u64> {
        self.latest_peer_message_number
    }

    /// Number of local receiving keypairs retained for crossed-send and delayed
    /// message recovery. Exposed for diagnostics and regression tests.
    pub fn retained_receiving_keypair_count(&self) -> usize {
        self.own_receiving_keypairs.len()
    }

    #[cfg(any(test, not(feature = "production")))]
    pub fn encrypt_next_header(&mut self, olm_session_id: &str) -> Result<ECRatchetSendStep> {
        let mut prepared = self.prepare_encrypt_next_header(olm_session_id)?;
        self.commit_send_step(&mut prepared)?;
        Ok(prepared.into_send_step())
    }

    /// Prepare an outbound EC transition without mutating long-lived state.
    pub fn prepare_encrypt_next_header(
        &self,
        olm_session_id: &str,
    ) -> Result<PreparedECRatchetSendStep> {
        let message_number = self.next_send_message_number;
        let next_keypair = ECKeyPair::new();
        let sender_pub = next_keypair.public_key_bytes();

        let shared_secret = next_keypair
            .secret
            .diffie_hellman(&self.peer_receiving_public_key);

        let ec_message_key = derive_ec_message_key(
            olm_session_id,
            message_number,
            shared_secret.as_bytes(),
            &sender_pub,
        );

        Ok(PreparedECRatchetSendStep {
            send_step: ECRatchetSendStep {
                message_number,
                sender_next_ec_public_key: sender_pub.to_vec(),
                ec_message_key,
            },
            base_next_send_message_number: self.next_send_message_number,
            base_peer_receiving_public_key: self.peer_receiving_public_key.to_bytes(),
            next_keypair: Some(next_keypair),
        })
    }

    pub fn validate_send_step_commit(&self, prepared: &PreparedECRatchetSendStep) -> Result<()> {
        if self.next_send_message_number != prepared.base_next_send_message_number {
            bail!("stale EC send step: message number advanced before commit");
        }

        if self.peer_receiving_public_key.to_bytes() != prepared.base_peer_receiving_public_key {
            bail!("stale EC send step: peer receiving key changed before commit");
        }

        if prepared.next_keypair.is_none() {
            bail!("EC send step was already committed");
        }
        if self.next_send_message_number.checked_add(1).is_none() {
            bail!("EC send message number overflow");
        }

        Ok(())
    }

    /// Commit a prepared EC transition after durable outbound staging succeeds.
    pub fn commit_send_step(&mut self, prepared: &mut PreparedECRatchetSendStep) -> Result<()> {
        self.validate_send_step_commit(prepared)?;

        // Compute every fallible value before mutating live state so a failed
        // commit cannot leave a partially advanced EC branch.
        let next_message_number = self
            .next_send_message_number
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("EC send message number overflow"))?;
        let next_keypair = prepared
            .next_keypair
            .take()
            .ok_or_else(|| anyhow::anyhow!("EC send step was already committed"))?;

        self.own_receiving_keypairs.push_back(next_keypair);
        self.prune_retained_receiving_keypairs();
        self.next_send_message_number = next_message_number;

        Ok(())
    }

    /// Derive candidate EC message keys without mutating ratchet state.
    ///
    /// The newest local receiving key is tried first. Older retained keys cover
    /// crossed sends and delayed messages that were encrypted before the peer
    /// learned the newest local public key. The candidate count is bounded by
    /// `max_skipped_message_keys + 1`.
    pub fn decrypt_next_header_candidates(
        &self,
        olm_session_id: &str,
        message_number: u64,
        sender_next_ec_public_key_bytes: &[u8],
    ) -> Result<Vec<ECRatchetReceiveStep>> {
        if sender_next_ec_public_key_bytes.len() != 32 {
            bail!("Invalid sender EC public key length");
        }

        self.reject_if_skip_window_exceeded(message_number)?;

        let mut sender_next_ec_public_key = [0u8; 32];
        sender_next_ec_public_key.copy_from_slice(sender_next_ec_public_key_bytes);
        let sender_pub = PublicKey::from(sender_next_ec_public_key);

        let candidates = self
            .own_receiving_keypairs
            .iter()
            .rev()
            .map(|own_keypair| {
                let shared_secret = own_keypair.secret.diffie_hellman(&sender_pub);
                let ec_message_key = derive_ec_message_key(
                    olm_session_id,
                    message_number,
                    shared_secret.as_bytes(),
                    &sender_next_ec_public_key,
                );

                ECRatchetReceiveStep {
                    message_number,
                    ec_message_key,
                    sender_next_ec_public_key,
                    own_receiving_public_key: own_keypair.public_key_bytes(),
                }
            })
            .collect::<Vec<_>>();

        if candidates.is_empty() {
            bail!("No retained EC receiving key is available");
        }

        Ok(candidates)
    }

    /// Compatibility helper returning the newest-key candidate only.
    ///
    /// Production EC-PQ epoch ratchet receive code uses
    /// `decrypt_next_header_candidates()` so crossed sends are handled.
    pub fn decrypt_next_header(
        &self,
        olm_session_id: &str,
        message_number: u64,
        sender_next_ec_public_key_bytes: &[u8],
    ) -> Result<ECRatchetReceiveStep> {
        self.decrypt_next_header_candidates(
            olm_session_id,
            message_number,
            sender_next_ec_public_key_bytes,
        )?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("No EC receive candidate was derived"))
    }

    /// Validate that a staged EC receive step can still be committed.
    ///
    /// The local key used by the successful AEAD attempt must still be retained;
    /// otherwise another concurrent transition changed the bounded key history
    /// after the step was prepared.
    pub fn validate_receive_step_commit(&self, receive_step: &ECRatchetReceiveStep) -> Result<()> {
        self.reject_if_skip_window_exceeded(receive_step.message_number)?;

        let key_still_retained = self
            .own_receiving_keypairs
            .iter()
            .any(|keypair| keypair.public_key_bytes() == receive_step.own_receiving_public_key);

        if !key_still_retained {
            bail!("EC receiving key used by staged decrypt is no longer retained");
        }

        Ok(())
    }

    /// Commit receiving EC ratchet state after AEAD authentication succeeds.
    pub fn commit_receive_step(&mut self, receive_step: &ECRatchetReceiveStep) -> Result<()> {
        self.validate_receive_step_commit(receive_step)?;

        let should_update = match self.latest_peer_message_number {
            Some(latest) => receive_step.message_number > latest,
            None => true,
        };

        if should_update {
            self.peer_receiving_public_key =
                PublicKey::from(receive_step.sender_next_ec_public_key);
            self.latest_peer_message_number = Some(receive_step.message_number);
        }

        Ok(())
    }

    fn prune_retained_receiving_keypairs(&mut self) {
        // Retain the current key plus at most `max_skipped_message_keys` older
        // keys. The state remains bounded even if the local endpoint sends many
        // messages while peer delivery is delayed.
        let max_retained = self.max_skipped_message_keys.saturating_add(1).max(1);

        while self.own_receiving_keypairs.len() > max_retained {
            self.own_receiving_keypairs.pop_front();
        }
    }

    fn reject_if_skip_window_exceeded(&self, incoming_message_number: u64) -> Result<()> {
        let max = self.max_skipped_message_keys as u64;

        match self.latest_peer_message_number {
            Some(latest) => {
                if incoming_message_number > latest {
                    let gap = incoming_message_number - latest - 1;

                    if gap > max {
                        bail!("EC skipped message window exceeded");
                    }
                }
            }
            None => {
                if incoming_message_number > max {
                    bail!("EC initial skip window exceeded");
                }
            }
        }

        Ok(())
    }
}

fn derive_ec_message_key(
    olm_session_id: &str,
    message_number: u64,
    ec_shared_secret: &[u8],
    sender_next_ec_public_key: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(olm_session_id.as_bytes());
    hasher.update(message_number.to_le_bytes());
    hasher.update(sender_next_ec_public_key);

    let salt: [u8; 32] = hasher.finalize().into();

    let info = encode_info(&[EC_MESSAGE_KEY_KDF_DOMAIN, sender_next_ec_public_key]);

    hkdf_derive_32(&salt, ec_shared_secret, &info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_send_does_not_mutate_until_commit() -> Result<()> {
        let alice_initial = ECKeyPair::new();
        let bob_initial = ECKeyPair::new();
        let bob_public = bob_initial.public_key_bytes();
        let mut alice = ECMessageRatchetState::new(alice_initial, bob_public);

        let before_count = alice.retained_receiving_keypair_count();
        let mut prepared = alice.prepare_encrypt_next_header("ec-staged-send")?;

        assert_eq!(prepared.message_number(), 0);
        assert_eq!(alice.retained_receiving_keypair_count(), before_count);

        alice.commit_send_step(&mut prepared)?;
        assert_eq!(alice.retained_receiving_keypair_count(), before_count + 1);

        Ok(())
    }

    #[test]
    fn crossed_send_retains_the_previous_receiving_key() {
        let alice_initial = ECKeyPair::new();
        let bob_initial = ECKeyPair::new();
        let alice_public = alice_initial.public_key_bytes();
        let bob_public = bob_initial.public_key_bytes();

        let mut alice = ECMessageRatchetState::new(alice_initial, bob_public);
        let mut bob = ECMessageRatchetState::new(bob_initial, alice_public);

        // Both endpoints send before receiving the peer message.
        let alice_send = alice.encrypt_next_header("crossed-send-session").unwrap();
        let bob_send = bob.encrypt_next_header("crossed-send-session").unwrap();

        let alice_candidates = alice
            .decrypt_next_header_candidates(
                "crossed-send-session",
                bob_send.message_number,
                &bob_send.sender_next_ec_public_key,
            )
            .unwrap();
        let bob_candidates = bob
            .decrypt_next_header_candidates(
                "crossed-send-session",
                alice_send.message_number,
                &alice_send.sender_next_ec_public_key,
            )
            .unwrap();

        assert!(alice_candidates
            .iter()
            .any(|candidate| candidate.ec_message_key == bob_send.ec_message_key));
        assert!(bob_candidates
            .iter()
            .any(|candidate| candidate.ec_message_key == alice_send.ec_message_key));
    }

    #[test]
    fn retained_receiving_key_history_is_bounded() {
        let alice_initial = ECKeyPair::new();
        let bob_initial = ECKeyPair::new();
        let bob_public = bob_initial.public_key_bytes();

        let mut alice = ECMessageRatchetState::new(alice_initial, bob_public);
        alice.set_max_skipped_message_keys(2);

        for _ in 0..8 {
            alice
                .encrypt_next_header("bounded-history-session")
                .unwrap();
        }

        // Current receiving key plus at most two historical keys.
        assert_eq!(alice.retained_receiving_keypair_count(), 3);
    }
}
