#![cfg(feature = "mlkem-pqcrypto")]

use std::fmt;

use anyhow::{anyhow, bail, Result};

use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as PQPublicKeyTrait;

use crate::kdf::{encode_info, hkdf_derive_32, session_salt};
use crate::pq::PQKeyPair;
use zeroize::Zeroize;

/// Production PQ sparse-epoch ratchet suite for this module.
///
/// This file intentionally uses ML-KEM-768 only. Legacy pre-standard PQ code
/// should live outside the production module tree behind a migration feature.
pub const SPARSE_PQ_EPOCH_RATCHET_SUITE: &str = "ML-KEM-768";

const SPARSE_PQ_EPOCH_CHAIN_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-sparse-pq-epoch-chain-key-mlkem768-v1";
const SPARSE_PQ_MESSAGE_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-sparse-pq-message-key-mlkem768-v1";
const SPARSE_PQ_NEXT_CHAIN_KEY_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-sparse-pq-next-chain-key-mlkem768-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparsePQEpochUpdate {
    pub pq_ciphertext: Vec<u8>,
    pub sender_next_pq_public_key: Vec<u8>,
}

pub struct SparsePQSendStep {
    pub message_number: u64,
    pub epoch_id: u64,
    pub epoch_message_index: u64,
    pub pq_update: Option<SparsePQEpochUpdate>,
    pub pq_message_key: [u8; 32],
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

pub struct SparsePQReceiveStep {
    pub message_number: u64,
    pub epoch_id: u64,
    pub epoch_message_index: u64,
    pub pq_message_key: [u8; 32],
}

impl fmt::Debug for SparsePQReceiveStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparsePQReceiveStep")
            .field("message_number", &self.message_number)
            .field("epoch_id", &self.epoch_id)
            .field("epoch_message_index", &self.epoch_message_index)
            .field("pq_message_key", &"<redacted>")
            .finish()
    }
}

impl Drop for SparsePQReceiveStep {
    fn drop(&mut self) {
        self.pq_message_key.zeroize();
    }
}

pub struct SparsePQEpochRatchetState {
    own_receiving_keypair: PQKeyPair,
    peer_receiving_public_key: mlkem768::PublicKey,

    own_receiving_key_consumed: bool,

    epoch_size: u64,

    next_send_message_number: u64,

    send_epoch_started: bool,
    send_current_epoch_id: u64,
    send_epoch_message_index: u64,
    send_chain_key: Option<[u8; 32]>,

    recv_current_epoch_id: Option<u64>,
    recv_expected_epoch_message_index: u64,
    recv_chain_key: Option<[u8; 32]>,
}

impl fmt::Debug for SparsePQEpochRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparsePQEpochRatchetState")
            .field("own_receiving_keypair", &"<redacted>")
            .field("peer_receiving_public_key", &"<public key>")
            .field("own_receiving_key_consumed", &self.own_receiving_key_consumed)
            .field("epoch_size", &self.epoch_size)
            .field("next_send_message_number", &self.next_send_message_number)
            .field("send_epoch_started", &self.send_epoch_started)
            .field("send_current_epoch_id", &self.send_current_epoch_id)
            .field("send_epoch_message_index", &self.send_epoch_message_index)
            .field("send_chain_key", &redacted_option(self.send_chain_key.as_ref()))
            .field("recv_current_epoch_id", &self.recv_current_epoch_id)
            .field(
                "recv_expected_epoch_message_index",
                &self.recv_expected_epoch_message_index,
            )
            .field("recv_chain_key", &redacted_option(self.recv_chain_key.as_ref()))
            .finish()
    }
}

impl Drop for SparsePQEpochRatchetState {
    fn drop(&mut self) {
        if let Some(chain_key) = self.send_chain_key.as_mut() {
            chain_key.zeroize();
        }

        if let Some(chain_key) = self.recv_chain_key.as_mut() {
            chain_key.zeroize();
        }
    }
}

fn redacted_option<T>(value: Option<&T>) -> &'static str {
    if value.is_some() {
        "<redacted>"
    } else {
        "None"
    }
}

impl SparsePQEpochRatchetState {
    pub fn new_mlkem768(
        own_initial_receiving_keypair: PQKeyPair,
        peer_initial_receiving_public_key: mlkem768::PublicKey,
        epoch_size: u64,
    ) -> Self {
        assert!(epoch_size > 0);

        Self {
            own_receiving_keypair: own_initial_receiving_keypair,
            peer_receiving_public_key: peer_initial_receiving_public_key,
            own_receiving_key_consumed: false,
            epoch_size,
            next_send_message_number: 0,
            send_epoch_started: false,
            send_current_epoch_id: 0,
            send_epoch_message_index: 0,
            send_chain_key: None,
            recv_current_epoch_id: None,
            recv_expected_epoch_message_index: 0,
            recv_chain_key: None,
        }
    }

    pub fn new(
        own_initial_receiving_keypair: PQKeyPair,
        peer_initial_receiving_public_key: mlkem768::PublicKey,
        epoch_size: u64,
    ) -> Self {
        Self::new_mlkem768(
            own_initial_receiving_keypair,
            peer_initial_receiving_public_key,
            epoch_size,
        )
    }

    pub fn encrypt_next_header(
        &mut self,
        olm_session_id: &str,
    ) -> Result<SparsePQSendStep> {
        let message_number = self.next_send_message_number;

        let need_new_epoch =
            self.send_chain_key.is_none() || self.send_epoch_message_index >= self.epoch_size;

        let pq_update = if need_new_epoch {
            Some(self.start_new_send_epoch(olm_session_id)?)
        } else {
            None
        };

        let epoch_id = self.send_current_epoch_id;
        let epoch_message_index = self.send_epoch_message_index;

        let mut chain_key = self
            .send_chain_key
            .ok_or_else(|| anyhow!("missing send chain key"))?;

        let (mut pq_message_key, mut next_chain_key) = derive_message_key_and_next_chain_key(
            &chain_key,
            olm_session_id,
            epoch_id,
            epoch_message_index,
            message_number,
        );

        self.send_chain_key = Some(next_chain_key);
        self.send_epoch_message_index += 1;
        self.next_send_message_number += 1;

        let step = SparsePQSendStep {
            message_number,
            epoch_id,
            epoch_message_index,
            pq_update,
            pq_message_key,
        };

        chain_key.zeroize();
        pq_message_key.zeroize();
        next_chain_key.zeroize();

        Ok(step)
    }

    pub fn decrypt_next_header(
        &mut self,
        olm_session_id: &str,
        message_number: u64,
        epoch_id: u64,
        epoch_message_index: u64,
        pq_update: Option<&SparsePQEpochUpdate>,
    ) -> Result<SparsePQReceiveStep> {
        if let Some(update) = pq_update {
            self.start_new_receive_epoch(olm_session_id, epoch_id, update)?;
        }

        let current_epoch_id = self
            .recv_current_epoch_id
            .ok_or_else(|| anyhow!("no receive epoch available"))?;

        if current_epoch_id != epoch_id {
            bail!("epoch mismatch");
        }

        if self.recv_expected_epoch_message_index != epoch_message_index {
            bail!("message index mismatch");
        }

        let mut chain_key = self
            .recv_chain_key
            .ok_or_else(|| anyhow!("missing receive chain key"))?;

        let (mut pq_message_key, mut next_chain_key) = derive_message_key_and_next_chain_key(
            &chain_key,
            olm_session_id,
            epoch_id,
            epoch_message_index,
            message_number,
        );

        self.recv_chain_key = Some(next_chain_key);
        self.recv_expected_epoch_message_index += 1;

        let step = SparsePQReceiveStep {
            message_number,
            epoch_id,
            epoch_message_index,
            pq_message_key,
        };

        chain_key.zeroize();
        pq_message_key.zeroize();
        next_chain_key.zeroize();

        Ok(step)
    }

    pub fn next_send_message_number(&self) -> u64 {
        self.next_send_message_number
    }

    pub fn send_current_epoch_id(&self) -> u64 {
        self.send_current_epoch_id
    }

    pub fn recv_current_epoch_id(&self) -> Option<u64> {
        self.recv_current_epoch_id
    }

    fn start_new_send_epoch(&mut self, olm_session_id: &str) -> Result<SparsePQEpochUpdate> {
        let epoch_id = if self.send_epoch_started {
            self.send_current_epoch_id + 1
        } else {
            0
        };

        let next_keypair = PQKeyPair::new();
        let sender_next_pq_public_key = next_keypair.pk.as_bytes().to_vec();

        let (pq_ciphertext, pq_shared_secret) = self
            .own_receiving_keypair
            .encapsulate(&self.peer_receiving_public_key);

        let mut epoch_chain_key = derive_epoch_chain_key(
            olm_session_id,
            epoch_id,
            pq_shared_secret.as_slice(),
            &pq_ciphertext,
            &sender_next_pq_public_key,
        );

        self.own_receiving_keypair = next_keypair;
        self.own_receiving_key_consumed = false;

        self.send_epoch_started = true;
        self.send_current_epoch_id = epoch_id;
        self.send_epoch_message_index = 0;
        self.send_chain_key = Some(epoch_chain_key);
        epoch_chain_key.zeroize();

        Ok(SparsePQEpochUpdate {
            pq_ciphertext,
            sender_next_pq_public_key,
        })
    }

    fn start_new_receive_epoch(
        &mut self,
        olm_session_id: &str,
        epoch_id: u64,
        update: &SparsePQEpochUpdate,
    ) -> Result<()> {
        if self.own_receiving_key_consumed {
            bail!("receiving key already used");
        }

        let pq_shared_secret = self
            .own_receiving_keypair
            .decapsulate(&update.pq_ciphertext)?;

        let mut epoch_chain_key = derive_epoch_chain_key(
            olm_session_id,
            epoch_id,
            pq_shared_secret.as_slice(),
            &update.pq_ciphertext,
            &update.sender_next_pq_public_key,
        );

        let sender_next_public_key =
            <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(
                &update.sender_next_pq_public_key,
            )
            .map_err(|_| anyhow!("invalid ML-KEM-768 public key"))?;

        self.peer_receiving_public_key = sender_next_public_key;

        self.recv_current_epoch_id = Some(epoch_id);
        self.recv_expected_epoch_message_index = 0;
        self.recv_chain_key = Some(epoch_chain_key);
        epoch_chain_key.zeroize();
        self.own_receiving_key_consumed = true;

        Ok(())
    }
}

fn derive_epoch_chain_key(
    session_id: &str,
    epoch_id: u64,
    pq_shared_secret: &[u8],
    pq_ciphertext: &[u8],
    next_pk: &[u8],
) -> [u8; 32] {
    let salt = session_salt(session_id);

    let info = encode_info(&[
        SPARSE_PQ_EPOCH_CHAIN_KEY_KDF_DOMAIN,
        &epoch_id.to_le_bytes(),
        pq_ciphertext,
        next_pk,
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
        SPARSE_PQ_MESSAGE_KEY_KDF_DOMAIN,
        &epoch_id.to_le_bytes(),
        &epoch_message_index.to_le_bytes(),
        &message_number.to_le_bytes(),
    ]);

    let next_chain_info = encode_info(&[
        SPARSE_PQ_NEXT_CHAIN_KEY_KDF_DOMAIN,
        &epoch_id.to_le_bytes(),
        &epoch_message_index.to_le_bytes(),
        &message_number.to_le_bytes(),
    ]);

    let message_key = hkdf_derive_32(&salt, chain_key, &msg_info);
    let next_chain_key = hkdf_derive_32(&salt, chain_key, &next_chain_info);

    (message_key, next_chain_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_secret_material() -> Result<()> {
        let alice_initial = PQKeyPair::new();
        let bob_initial = PQKeyPair::new();

        let mut alice = SparsePQEpochRatchetState::new_mlkem768(
            alice_initial,
            bob_initial.pk.clone(),
            8,
        );

        let send_step = alice.encrypt_next_header("debug-redaction-test")?;
        let send_debug = format!("{:?}", send_step);
        let state_debug = format!("{:?}", alice);

        assert!(send_debug.contains("<redacted>"));
        assert!(state_debug.contains("<redacted>"));
        assert!(!send_debug.contains(&hex_32(&send_step.pq_message_key)));

        Ok(())
    }

    fn hex_32(bytes: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);

        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }

        out
    }
}
