#![cfg(feature = "mlkem-pqcrypto")]

use std::fmt;

use anyhow::{anyhow, Result};

use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as PQPublicKeyTrait;

use crate::kdf::{encode_info, hkdf_derive_32, session_salt};
use crate::pq::PQKeyPair;
use zeroize::Zeroize;

/// Production PQ message-ratchet suite for this module.
///
/// This file intentionally uses ML-KEM-768 only. Legacy pre-standard PQ code
/// should live outside the production module tree behind a migration feature.
pub const PQ_MESSAGE_RATCHET_SUITE: &str = "ML-KEM-768";

const PQ_MESSAGE_RATCHET_KDF_DOMAIN: &[u8] =
    b"matrix-vodozemac-pq-message-ratchet-mlkem768-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PQMessageUpdate {
    pub pq_ciphertext: Vec<u8>,
    pub sender_next_pq_public_key: Vec<u8>,
}

pub struct PQMessageSendStep {
    pub message_number: u64,
    pub pq_update: PQMessageUpdate,
    pub pq_message_key: [u8; 32],
}

impl fmt::Debug for PQMessageSendStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PQMessageSendStep")
            .field("message_number", &self.message_number)
            .field("pq_update", &self.pq_update)
            .field("pq_message_key", &"<redacted>")
            .finish()
    }
}

impl Drop for PQMessageSendStep {
    fn drop(&mut self) {
        self.pq_message_key.zeroize();
    }
}

pub struct PQMessageReceiveStep {
    pub message_number: u64,
    pub pq_message_key: [u8; 32],
}

impl fmt::Debug for PQMessageReceiveStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PQMessageReceiveStep")
            .field("message_number", &self.message_number)
            .field("pq_message_key", &"<redacted>")
            .finish()
    }
}

impl Drop for PQMessageReceiveStep {
    fn drop(&mut self) {
        self.pq_message_key.zeroize();
    }
}

pub struct PQMessageRatchetState {
    own_keypair: PQKeyPair,
    peer_public_key: mlkem768::PublicKey,
    message_number: u64,
}

impl fmt::Debug for PQMessageRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PQMessageRatchetState")
            .field("own_keypair", &"<redacted>")
            .field("peer_public_key", &"<public key>")
            .field("message_number", &self.message_number)
            .finish()
    }
}

impl PQMessageRatchetState {
    /// Create a production message ratchet using ML-KEM-768.
    pub fn new_mlkem768(
        own_keypair: PQKeyPair,
        peer_public_key: mlkem768::PublicKey,
    ) -> Self {
        Self {
            own_keypair,
            peer_public_key,
            message_number: 0,
        }
    }

    /// Backwards-compatible constructor name for callers that already use
    /// `PQMessageRatchetState::new(...)`. It is still ML-KEM-768 only.
    pub fn new(
        own_keypair: PQKeyPair,
        peer_public_key: mlkem768::PublicKey,
    ) -> Self {
        Self::new_mlkem768(own_keypair, peer_public_key)
    }

    pub fn encrypt_next(
        &mut self,
        session_id: &str,
    ) -> Result<PQMessageSendStep> {
        let message_number = self.message_number;

        let next_keypair = PQKeyPair::new();
        let sender_next_pk = next_keypair.pk.as_bytes().to_vec();

        let (pq_ciphertext, pq_shared_secret) =
            self.own_keypair.encapsulate(&self.peer_public_key);

        let pq_message_key = derive_pq_message_key(
            session_id,
            message_number,
            pq_shared_secret.as_slice(),
            &pq_ciphertext,
            &sender_next_pk,
        );

        self.own_keypair = next_keypair;
        self.message_number += 1;

        Ok(PQMessageSendStep {
            message_number,
            pq_update: PQMessageUpdate {
                pq_ciphertext,
                sender_next_pq_public_key: sender_next_pk,
            },
            pq_message_key,
        })
    }

    pub fn decrypt_next(
        &mut self,
        session_id: &str,
        message_number: u64,
        update: &PQMessageUpdate,
    ) -> Result<PQMessageReceiveStep> {
        let next_pk = <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(
            &update.sender_next_pq_public_key,
        )
        .map_err(|_| anyhow!("invalid ML-KEM-768 public key"))?;

        let pq_shared_secret = self.own_keypair.decapsulate(&update.pq_ciphertext)?;

        let pq_message_key = derive_pq_message_key(
            session_id,
            message_number,
            pq_shared_secret.as_slice(),
            &update.pq_ciphertext,
            &update.sender_next_pq_public_key,
        );

        self.peer_public_key = next_pk;
        self.message_number = message_number + 1;

        Ok(PQMessageReceiveStep {
            message_number,
            pq_message_key,
        })
    }

    pub fn message_number(&self) -> u64 {
        self.message_number
    }
}

fn derive_pq_message_key(
    session_id: &str,
    message_number: u64,
    pq_shared_secret: &[u8],
    pq_ciphertext: &[u8],
    sender_next_pk: &[u8],
) -> [u8; 32] {
    let salt = session_salt(session_id);

    let info = encode_info(&[
        PQ_MESSAGE_RATCHET_KDF_DOMAIN,
        &message_number.to_le_bytes(),
        pq_ciphertext,
        sender_next_pk,
    ]);

    hkdf_derive_32(&salt, pq_shared_secret, &info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_send_and_receive_derive_same_message_key() -> Result<()> {
        let session_id = "test-session-mlkem768";

        let alice_initial = PQKeyPair::new();
        let bob_initial = PQKeyPair::new();

        let mut alice = PQMessageRatchetState::new_mlkem768(
            alice_initial,
            bob_initial.pk.clone(),
        );
        let mut bob = PQMessageRatchetState::new_mlkem768(
            bob_initial,
            alice.own_keypair.pk.clone(),
        );

        let send_step = alice.encrypt_next(session_id)?;
        let receive_step = bob.decrypt_next(
            session_id,
            send_step.message_number,
            &send_step.pq_update,
        )?;

        assert_eq!(send_step.message_number, receive_step.message_number);
        assert_eq!(send_step.pq_message_key, receive_step.pq_message_key);
        assert_eq!(alice.message_number(), 1);
        assert_eq!(bob.message_number(), 1);

        Ok(())
    }

    #[test]
    fn debug_output_redacts_message_key_and_secret_state() -> Result<()> {
        let session_id = "test-session-debug-redaction";

        let alice_initial = PQKeyPair::new();
        let bob_initial = PQKeyPair::new();

        let mut alice = PQMessageRatchetState::new_mlkem768(
            alice_initial,
            bob_initial.pk.clone(),
        );

        let send_step = alice.encrypt_next(session_id)?;
        let debug_step = format!("{:?}", send_step);
        let debug_state = format!("{:?}", alice);

        assert!(debug_step.contains("<redacted>"));
        assert!(debug_state.contains("<redacted>"));

        Ok(())
    }

    #[test]
    fn invalid_next_public_key_is_rejected() -> Result<()> {
        let session_id = "test-session-invalid-next-pk";

        let alice_initial = PQKeyPair::new();
        let bob_initial = PQKeyPair::new();

        let mut alice = PQMessageRatchetState::new_mlkem768(
            alice_initial,
            bob_initial.pk.clone(),
        );
        let mut bob = PQMessageRatchetState::new_mlkem768(
            bob_initial,
            alice.own_keypair.pk.clone(),
        );

        let mut send_step = alice.encrypt_next(session_id)?;
        send_step.pq_update.sender_next_pq_public_key.clear();

        let result = bob.decrypt_next(
            session_id,
            send_step.message_number,
            &send_step.pq_update,
        );

        assert!(result.is_err());
        Ok(())
    }
}