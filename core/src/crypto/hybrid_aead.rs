use anyhow::{anyhow, bail, Result};

use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};

use crate::protocol_encoding::{append_u8, Decoder, ProtocolEncodingError};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const HYBRID_AEAD_AAD_DOMAIN: &[u8] = b"matrix-vodozemac-pq-hybrid-aead-v1";

pub fn build_aad(session_id: &str) -> Vec<u8> {
    let mut aad = Vec::new();

    // Current behavior:
    // raw domain bytes || raw UTF-8 session_id bytes.
    // Do not change this to length-prefix in the compatibility refactor.
    aad.extend_from_slice(HYBRID_AEAD_AAD_DOMAIN);
    aad.extend_from_slice(session_id.as_bytes());

    aad
}

pub fn encrypt_payload(hybrid_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(hybrid_key)
        .map_err(|_| anyhow!("Invalid hybrid key length"))?;

    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("AEAD encryption failed"))?;

    let mut envelope = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());

    append_u8(&mut envelope, VERSION);
    envelope.extend_from_slice(nonce.as_ref());
    envelope.extend_from_slice(&ciphertext);

    Ok(envelope)
}

pub fn decrypt_payload(hybrid_key: &[u8; 32], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decoder::new(envelope);

    let version = decoder
        .read_u8()
        .map_err(|err| encoding_err("AEAD envelope too short", err))?;

    if version != VERSION {
        bail!("Unsupported AEAD envelope version: {}", version);
    }

    let nonce_bytes = decoder
        .read_fixed::<NONCE_LEN>()
        .map_err(|err| encoding_err("AEAD envelope missing nonce", err))?;

    // Current format intentionally treats the remaining bytes as
    // ciphertext || tag. There is no length-prefix here.
    let ciphertext = decoder.remaining_bytes();

    let cipher = XChaCha20Poly1305::new_from_slice(hybrid_key)
        .map_err(|_| anyhow!("Invalid hybrid key length"))?;

    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("AEAD decryption failed"))?;

    Ok(plaintext)
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow!("{}: {:?}", context, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_aead_roundtrip_succeeds() {
        let key = [7u8; 32];
        let aad = b"session-id-and-authenticated-metadata";
        let plaintext = b"hello encrypted world";

        let ciphertext = encrypt_payload(&key, aad, plaintext).unwrap();
        let opened = decrypt_payload(&key, aad, &ciphertext).unwrap();

        assert_eq!(opened, plaintext);
    }

    #[test]
    fn hybrid_aead_rejects_tampered_ciphertext() {
        let key = [7u8; 32];
        let aad = b"session-id-and-authenticated-metadata";
        let plaintext = b"hello encrypted world";

        let mut ciphertext = encrypt_payload(&key, aad, plaintext).unwrap();

        let last = ciphertext
            .last_mut()
            .expect("AEAD envelope must contain ciphertext/tag bytes");

        *last ^= 0x01;

        let result = decrypt_payload(&key, aad, &ciphertext);

        assert!(result.is_err());
    }

    #[test]
    fn hybrid_aead_rejects_wrong_aad() {
        let key = [7u8; 32];
        let aad = b"correct authenticated metadata";
        let wrong_aad = b"wrong authenticated metadata";
        let plaintext = b"hello encrypted world";

        let ciphertext = encrypt_payload(&key, aad, plaintext).unwrap();

        let result = decrypt_payload(&key, wrong_aad, &ciphertext);

        assert!(result.is_err());
    }

    #[test]
    fn hybrid_aead_rejects_wrong_key() {
        let key = [7u8; 32];
        let wrong_key = [8u8; 32];
        let aad = b"session-id-and-authenticated-metadata";
        let plaintext = b"hello encrypted world";

        let ciphertext = encrypt_payload(&key, aad, plaintext).unwrap();

        let result = decrypt_payload(&wrong_key, aad, &ciphertext);

        assert!(result.is_err());
    }
}
