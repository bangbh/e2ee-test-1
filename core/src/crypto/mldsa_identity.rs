use std::fmt;

use anyhow::{anyhow, Result};

use pqcrypto_mldsa::mldsa44;
use pqcrypto_traits::sign::{
    DetachedSignature as MLDSADetachedSignatureTrait, PublicKey as MLDSAPublicKeyTrait,
    SecretKey as MLDSASecretKeyTrait,
};
use zeroize::Zeroizing;

/// ML-DSA-44 identity keypair.
///
/// Production notes:
/// - The secret key must be persisted only through the host-provided
///   `E2eeSecretStore` boundary.
/// - Do not log or serialize this struct with a derived `Debug`.
/// - `pqcrypto_mldsa::mldsa44::SecretKey` is an opaque upstream type; this
///   wrapper zeroizes temporary byte copies that it creates, but zeroization of
///   the upstream secret key's internal allocation depends on the upstream crate.
pub struct MLDSAIdentityKeyPair {
    pub pk: mldsa44::PublicKey,
    pub sk: mldsa44::SecretKey,
}

impl MLDSAIdentityKeyPair {
    pub fn new() -> Self {
        let (pk, sk) = mldsa44::keypair();

        Self { pk, sk }
    }

    pub fn from_bytes(public_key_bytes: &[u8], secret_key_bytes: &[u8]) -> Result<Self> {
        let pk = <mldsa44::PublicKey as MLDSAPublicKeyTrait>::from_bytes(public_key_bytes)
            .map_err(|_| anyhow!("invalid ML-DSA-44 public key bytes"))?;

        let sk = <mldsa44::SecretKey as MLDSASecretKeyTrait>::from_bytes(secret_key_bytes)
            .map_err(|_| anyhow!("invalid ML-DSA-44 secret key bytes"))?;

        Ok(Self { pk, sk })
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pk.as_bytes().to_vec()
    }

    /// Return a temporary copy of the secret key bytes.
    ///
    /// The returned buffer is wrapped in `Zeroizing` so this copy is wiped when
    /// dropped. Callers should pass it directly to secure host storage and avoid
    /// cloning or logging it.
    pub fn secret_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.sk.as_bytes().to_vec())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = mldsa44::detached_sign(message, &self.sk);

        signature.as_bytes().to_vec()
    }

    pub fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<()> {
        verify_detached(self.pk.as_bytes(), message, signature_bytes)
    }
}

impl Default for MLDSAIdentityKeyPair {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MLDSAIdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MLDSAIdentityKeyPair")
            .field("public_key_len", &self.pk.as_bytes().len())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

pub fn verify_detached(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    let public_key = <mldsa44::PublicKey as MLDSAPublicKeyTrait>::from_bytes(public_key_bytes)
        .map_err(|_| anyhow!("invalid ML-DSA-44 public key bytes"))?;

    let signature =
        <mldsa44::DetachedSignature as MLDSADetachedSignatureTrait>::from_bytes(signature_bytes)
            .map_err(|_| anyhow!("invalid ML-DSA-44 detached signature bytes"))?;

    mldsa44::verify_detached_signature(&signature, message, &public_key)
        .map_err(|_| anyhow!("ML-DSA-44 signature verification failed"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa_identity_sign_and_verify_passes() -> Result<()> {
        let identity = MLDSAIdentityKeyPair::new();
        let message = b"message to sign";

        let signature = identity.sign(message);

        identity.verify(message, &signature)?;
        verify_detached(&identity.public_key_bytes(), message, &signature)?;

        Ok(())
    }

    #[test]
    fn mldsa_identity_verify_rejects_modified_message() {
        let identity = MLDSAIdentityKeyPair::new();
        let signature = identity.sign(b"message to sign");

        let result = identity.verify(b"tampered message", &signature);

        assert!(result.is_err());
    }

    #[test]
    fn mldsa_identity_from_bytes_roundtrip_passes() -> Result<()> {
        let identity = MLDSAIdentityKeyPair::new();

        let public_key_bytes = identity.public_key_bytes();
        let secret_key_bytes = identity.secret_key_bytes();

        let restored =
            MLDSAIdentityKeyPair::from_bytes(&public_key_bytes, secret_key_bytes.as_slice())?;

        let message = b"roundtrip message";
        let signature = restored.sign(message);

        verify_detached(&public_key_bytes, message, &signature)?;

        Ok(())
    }

    #[test]
    fn debug_does_not_leak_secret_key_bytes() {
        let identity = MLDSAIdentityKeyPair::new();

        let secret_key_bytes = identity.secret_key_bytes();
        let secret_hex_prefix = secret_key_bytes
            .iter()
            .take(16)
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        let debug = format!("{identity:?}");

        assert!(debug.contains("<redacted>"));
        assert!(!secret_hex_prefix.is_empty());
        assert!(!debug.contains(&secret_hex_prefix));
    }

    #[test]
    fn invalid_public_key_is_rejected() {
        let result = verify_detached(&[], b"message", &[]);

        assert!(result.is_err());
    }
}
