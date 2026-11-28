#![cfg(feature = "mlkem-pqcrypto")]

use std::fmt;

use anyhow::{anyhow, Result};

use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::{
    Ciphertext as PQCiphertext, PublicKey as PQPublicKey, SecretKey as PQSecretKey,
    SharedSecret as PQSharedSecret,
};

use zeroize::Zeroizing;

/// ML-KEM-768 keypair wrapper used by the E2EE protocol.
///
/// Secret-handling notes:
/// - This type intentionally does not derive `Debug` or `Clone`.
/// - The custom `Debug` implementation redacts the secret key.
/// - Shared secrets returned by encapsulation/decapsulation are wrapped in
///   `Zeroizing<Vec<u8>>` so copied secret bytes are wiped on drop.
/// - The underlying `pqcrypto_mlkem::mlkem768::SecretKey` is an opaque upstream
///   type. Secure zeroization of that internal allocation depends on the
///   upstream implementation. Do not persist `sk` directly in production;
///   use `secret_key_bytes()` together with the host-provided `E2eeSecretStore`.
pub struct PQKeyPair {
    pub pk: mlkem768::PublicKey,
    pub sk: mlkem768::SecretKey,
}

impl fmt::Debug for PQKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PQKeyPair")
            .field("suite", &"ML-KEM-768")
            .field("public_key_len", &self.pk.as_bytes().len())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

impl Default for PQKeyPair {
    fn default() -> Self {
        Self::new()
    }
}

impl PQKeyPair {
    pub fn new() -> Self {
        let (pk, sk) = mlkem768::keypair();
        Self { pk, sk }
    }

    pub fn from_bytes(public_key_bytes: &[u8], secret_key_bytes: &[u8]) -> Result<Self> {
        let pk = <mlkem768::PublicKey as PQPublicKey>::from_bytes(public_key_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 public key bytes"))?;

        let sk = <mlkem768::SecretKey as PQSecretKey>::from_bytes(secret_key_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 secret key bytes"))?;

        Ok(Self { pk, sk })
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pk.as_bytes().to_vec()
    }

    /// Return a zeroizing copy of the ML-KEM secret key bytes.
    ///
    /// This is intended for passing the secret key to `E2eeSecretStore`.
    /// Callers must not log, format, or persist these bytes outside secure
    /// storage. The returned buffer zeroizes itself on drop.
    pub fn secret_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.sk.as_bytes().to_vec())
    }

    /// Encapsulate to a peer ML-KEM-768 public key without generating or
    /// requiring any local ML-KEM keypair.
    ///
    /// KEM encapsulation only needs the recipient public key. Keeping this as an
    /// associated function avoids creating throw-away secret key material at PQ
    /// epoch boundaries.
    pub fn encapsulate_to(bob_pk: &mlkem768::PublicKey) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (shared_secret, ciphertext) = mlkem768::encapsulate(bob_pk);

        let ct_bytes = ciphertext.as_bytes().to_vec();
        let secret_bytes = Zeroizing::new(shared_secret.as_bytes().to_vec());

        (ct_bytes, secret_bytes)
    }

    /// Compatibility method for callers that already hold a keypair.
    ///
    /// The local secret key is deliberately not used by ML-KEM encapsulation.
    #[cfg(any(test, not(feature = "production")))]
    pub fn encapsulate(&self, bob_pk: &mlkem768::PublicKey) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        Self::encapsulate_to(bob_pk)
    }

    // Bob decapsulates ciphertext from Alice.
    pub fn decapsulate(&self, ciphertext_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ct = mlkem768::Ciphertext::from_bytes(ciphertext_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext"))?;

        let secret = mlkem768::decapsulate(&ct, &self.sk);

        Ok(Zeroizing::new(secret.as_bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret_key() {
        let keypair = PQKeyPair::new();
        let debug = format!("{:?}", keypair);

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("sk:"));
    }

    #[test]
    fn keypair_from_bytes_roundtrip_passes() -> Result<()> {
        let keypair = PQKeyPair::new();

        let public_key_bytes = keypair.public_key_bytes();
        let secret_key_bytes = keypair.secret_key_bytes();

        let decoded = PQKeyPair::from_bytes(&public_key_bytes, secret_key_bytes.as_slice())?;

        assert_eq!(decoded.pk.as_bytes(), public_key_bytes.as_slice());
        assert_eq!(decoded.sk.as_bytes(), secret_key_bytes.as_slice());

        Ok(())
    }

    #[test]
    fn encapsulate_and_decapsulate_derive_same_shared_secret() -> Result<()> {
        let bob = PQKeyPair::new();

        let (ciphertext, alice_secret) = PQKeyPair::encapsulate_to(&bob.pk);
        let bob_secret = bob.decapsulate(&ciphertext)?;

        assert_eq!(alice_secret.as_slice(), bob_secret.as_slice());

        Ok(())
    }

    #[test]
    fn invalid_ciphertext_is_rejected() {
        let bob = PQKeyPair::new();

        let result = bob.decapsulate(b"not a valid ML-KEM ciphertext");

        assert!(result.is_err());
    }
}
