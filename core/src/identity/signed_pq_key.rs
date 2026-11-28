use anyhow::{anyhow, bail, Result};

use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as PQPublicKeyTrait;

use vodozemac::{olm::Account, Ed25519PublicKey, Ed25519Signature};

use crate::mldsa_identity::{verify_detached as verify_mldsa_detached, MLDSAIdentityKeyPair};
use crate::protocol_encoding::{
    append_bytes as enc_append_bytes, append_string, append_u8, Decoder, ProtocolEncodingError,
};
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

const SIGNED_PQ_KEY_SIGNING_DOMAIN: &[u8] =
    b"matrix-vodozemac-dual-signed-pq-public-key-mlkem768-v2";

const SIGNED_PQ_KEY_BUNDLE_VERSION: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedPQAlgorithm {
    MlKem768 = 1,
}

impl SignedPQAlgorithm {
    fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MlKem768),
            _ => bail!("Unsupported signed PQ algorithm id: {}", value),
        }
    }

    fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone)]
pub struct SignedPQPublicKey {
    pub algorithm: SignedPQAlgorithm,
    pub device_id: String,

    pub signer_ed25519_key: Ed25519PublicKey,
    pub signer_mldsa_public_key_bytes: Vec<u8>,

    pub public_key_bytes: Vec<u8>,

    pub ed25519_signature: Ed25519Signature,
    pub mldsa_signature_bytes: Vec<u8>,
}

impl SignedPQPublicKey {
    pub fn sign_mlkem768(
        account: &Account,
        mldsa_identity: &MLDSAIdentityKeyPair,
        device_id: &str,
        pq_public_key: &mlkem768::PublicKey,
    ) -> Self {
        let public_key_bytes = pq_public_key.as_bytes().to_vec();

        let signer_ed25519_key = account.ed25519_key();
        let signer_mldsa_public_key_bytes = mldsa_identity.public_key_bytes();

        let signing_payload = build_pq_key_signing_payload(
            SignedPQAlgorithm::MlKem768,
            device_id,
            signer_ed25519_key,
            &signer_mldsa_public_key_bytes,
            &public_key_bytes,
        );

        let ed25519_signature = account.sign(&signing_payload);
        let mldsa_signature_bytes = mldsa_identity.sign(&signing_payload);

        Self {
            algorithm: SignedPQAlgorithm::MlKem768,
            device_id: device_id.to_owned(),

            signer_ed25519_key,
            signer_mldsa_public_key_bytes,

            public_key_bytes,

            ed25519_signature,
            mldsa_signature_bytes,
        }
    }

    pub fn verify(
        &self,
        expected_device_id: &str,
        expected_signer_ed25519_key: Ed25519PublicKey,
        expected_signer_mldsa_public_key_bytes: &[u8],
    ) -> Result<()> {
        if self.device_id != expected_device_id {
            bail!(
                "Device id mismatch. expected={}, got={}",
                expected_device_id,
                self.device_id
            );
        }

        if self.signer_ed25519_key != expected_signer_ed25519_key {
            bail!("Signer Ed25519 key mismatch");
        }

        if self.signer_mldsa_public_key_bytes != expected_signer_mldsa_public_key_bytes {
            bail!("Signer ML-DSA public key mismatch");
        }

        let signing_payload = build_pq_key_signing_payload(
            self.algorithm,
            &self.device_id,
            self.signer_ed25519_key,
            &self.signer_mldsa_public_key_bytes,
            &self.public_key_bytes,
        );

        self.signer_ed25519_key
            .verify(&signing_payload, &self.ed25519_signature)
            .map_err(|e| anyhow!("PQ public key Ed25519 signature verification failed: {e}"))?;

        verify_mldsa_detached(
            &self.signer_mldsa_public_key_bytes,
            &signing_payload,
            &self.mldsa_signature_bytes,
        )?;

        Ok(())
    }

    pub fn to_mlkem768_public_key(&self) -> Result<mlkem768::PublicKey> {
        match self.algorithm {
            SignedPQAlgorithm::MlKem768 => {
                <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(&self.public_key_bytes)
                    .map_err(|_| anyhow!("Invalid ML-KEM-768 public key bytes"))
            }
        }
    }

    /// Legacy/current v2 payload format.
    ///
    /// ```text
    /// u8      version = 2
    /// u8      algorithm
    /// String  device_id = u32le len || utf8 bytes
    /// Bytes32 signer_ed25519_key
    /// LP      signer_mldsa_public_key_bytes = u32le len || bytes
    /// LP      public_key_bytes = u32le len || bytes
    /// Bytes64 ed25519_signature
    /// LP      mldsa_signature_bytes = u32le len || bytes
    /// ```
    ///
    /// This function still encodes the legacy/current payload used inside the canonical Frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut output = Vec::new();

        append_u8(&mut output, SIGNED_PQ_KEY_BUNDLE_VERSION);
        append_u8(&mut output, self.algorithm.as_u8());

        append_string(&mut output, &self.device_id)
            .map_err(|err| encoding_err("Failed to encode device_id", err))?;

        output.extend_from_slice(self.signer_ed25519_key.as_bytes());

        enc_append_bytes(&mut output, &self.signer_mldsa_public_key_bytes)
            .map_err(|err| encoding_err("Failed to encode signer ML-DSA public key", err))?;

        enc_append_bytes(&mut output, &self.public_key_bytes)
            .map_err(|err| encoding_err("Failed to encode PQ public key", err))?;

        output.extend_from_slice(&self.ed25519_signature.to_bytes());

        enc_append_bytes(&mut output, &self.mldsa_signature_bytes)
            .map_err(|err| encoding_err("Failed to encode ML-DSA signature", err))?;

        Ok(output)
    }

    /// Production-strict public parser.
    ///
    /// The default parser accepts canonical MPQFRAME bytes only. Legacy payload
    /// parsing is available only through the explicit migration parser.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy/current parser.
    ///
    /// Use this function only when the input is known to be a legacy payload without the global Frame.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let version = decoder
            .read_u8()
            .map_err(|err| encoding_err("Signed PQ key bundle missing version", err))?;

        if version != SIGNED_PQ_KEY_BUNDLE_VERSION {
            bail!("Unsupported signed PQ key bundle version: {}", version);
        }

        let algorithm_id = decoder
            .read_u8()
            .map_err(|err| encoding_err("Signed PQ key bundle missing algorithm id", err))?;

        let algorithm = SignedPQAlgorithm::from_u8(algorithm_id)?;

        let device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read device_id", err))?;

        let signer_key_bytes = decoder.read_fixed::<32>().map_err(|err| {
            encoding_err(
                "Signed PQ key bundle truncated while reading Ed25519 key",
                err,
            )
        })?;

        let signer_ed25519_key = Ed25519PublicKey::from_slice(&signer_key_bytes)
            .map_err(|e| anyhow!("Invalid signer Ed25519 public key: {e}"))?;

        let signer_mldsa_public_key_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read signer ML-DSA public key", err))?;

        let public_key_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read PQ public key", err))?;

        let ed25519_signature_bytes = decoder.read_fixed::<64>().map_err(|err| {
            encoding_err(
                "Signed PQ key bundle truncated while reading Ed25519 signature",
                err,
            )
        })?;

        let ed25519_signature = Ed25519Signature::from_slice(&ed25519_signature_bytes)
            .map_err(|e| anyhow!("Invalid Ed25519 signature: {e}"))?;

        let mldsa_signature_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read ML-DSA signature", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("Signed PQ key bundle length mismatch", err))?;

        Ok(Self {
            algorithm,
            device_id,

            signer_ed25519_key,
            signer_mldsa_public_key_bytes,

            public_key_bytes,

            ed25519_signature,
            mldsa_signature_bytes,
        })
    }

    /// Create the canonical global Frame for SignedPQPublicKey v2.
    ///
    /// ```text
    /// magic            = "MPQFRAME"
    /// protocol_version = V2
    /// cipher_suite     = canonical suite
    /// frame_type       = SignedPQPublicKey
    /// reserved         = 0
    /// payload          = legacy/current SignedPQPublicKey v2 payload
    /// ```
    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V2,
            FrameType::SignedPQPublicKey,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V2,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::SignedPQPublicKey,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    /// Compatibility helper for tests/migration only.
    ///
    /// Production builds must use `from_canonical_frame_bytes()`/`from_bytes()` so
    /// legacy payload parsing is not exposed on the production API surface.
    #[cfg(any(test, not(feature = "production")))]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&crate::protocol_frame::FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }
}

fn build_pq_key_signing_payload(
    algorithm: SignedPQAlgorithm,
    device_id: &str,
    signer_ed25519_key: Ed25519PublicKey,
    signer_mldsa_public_key_bytes: &[u8],
    pq_public_key_bytes: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::new();

    // Current behavior:
    // domain is raw-concatenated, not length-prefixed.
    // Do not change this in the compatibility refactor.

    payload.extend_from_slice(SIGNED_PQ_KEY_SIGNING_DOMAIN);

    append_u8(&mut payload, algorithm.as_u8());

    append_string(&mut payload, device_id).expect("device_id length fits u32");

    payload.extend_from_slice(signer_ed25519_key.as_bytes());

    enc_append_bytes(&mut payload, signer_mldsa_public_key_bytes)
        .expect("ML-DSA public key length fits u32");

    enc_append_bytes(&mut payload, pq_public_key_bytes).expect("PQ public key length fits u32");

    payload
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow!("{}: {:?}", context, err)
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    fn sample_signed_pq_key() -> SignedPQPublicKey {
        let account = Account::new();
        let mldsa_identity = MLDSAIdentityKeyPair::new();
        let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

        SignedPQPublicKey::sign_mlkem768(&account, &mldsa_identity, "DEVICEID", &pq_public_key)
    }

    fn assert_same_signed_pq_key(left: &SignedPQPublicKey, right: &SignedPQPublicKey) {
        assert_eq!(left.algorithm, right.algorithm);
        assert_eq!(left.device_id, right.device_id);
        assert_eq!(left.signer_ed25519_key, right.signer_ed25519_key);
        assert_eq!(
            left.signer_mldsa_public_key_bytes,
            right.signer_mldsa_public_key_bytes
        );
        assert_eq!(left.public_key_bytes, right.public_key_bytes);
        assert_eq!(
            left.ed25519_signature.to_bytes(),
            right.ed25519_signature.to_bytes()
        );
        assert_eq!(left.mldsa_signature_bytes, right.mldsa_signature_bytes);
    }

    #[test]
    fn signed_pq_public_key_roundtrip_legacy_payload() {
        let signed_key = sample_signed_pq_key();

        let encoded = signed_key.to_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_legacy_bytes(&encoded).unwrap();

        assert_same_signed_pq_key(&decoded, &signed_key);
    }

    #[test]
    fn signed_pq_public_key_canonical_frame_roundtrip() {
        let signed_key = sample_signed_pq_key();

        let encoded = signed_key.to_canonical_frame_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_canonical_frame_bytes(&encoded).unwrap();

        assert_same_signed_pq_key(&decoded, &signed_key);
    }

    #[test]
    fn signed_pq_public_key_from_bytes_accepts_canonical_frame() {
        let signed_key = sample_signed_pq_key();

        let canonical = signed_key.to_canonical_frame_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_bytes(&canonical).unwrap();

        assert_same_signed_pq_key(&decoded, &signed_key);
    }

    #[test]
    fn signed_pq_public_key_from_bytes_rejects_legacy_payload() {
        let signed_key = sample_signed_pq_key();

        let legacy = signed_key.to_bytes().unwrap();

        assert!(SignedPQPublicKey::from_bytes(&legacy).is_err());
    }

    #[test]
    fn signed_pq_public_key_canonical_frame_has_expected_header() {
        let signed_key = sample_signed_pq_key();

        let encoded = signed_key.to_canonical_frame_bytes().unwrap();
        let frame = Frame::from_bytes(&encoded).unwrap();

        assert_eq!(frame.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            frame.cipher_suite,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
        );
        assert_eq!(frame.frame_type, FrameType::SignedPQPublicKey);

        let payload = signed_key.to_bytes().unwrap();

        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn signed_pq_public_key_from_canonical_or_legacy_accepts_legacy() {
        let signed_key = sample_signed_pq_key();

        let legacy = signed_key.to_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_canonical_or_legacy_bytes(&legacy).unwrap();

        assert_same_signed_pq_key(&decoded, &signed_key);
    }

    #[test]
    fn signed_pq_public_key_from_canonical_or_legacy_accepts_canonical() {
        let signed_key = sample_signed_pq_key();

        let canonical = signed_key.to_canonical_frame_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_canonical_or_legacy_bytes(&canonical).unwrap();

        assert_same_signed_pq_key(&decoded, &signed_key);
    }

    #[test]
    fn signed_pq_public_key_verifies_after_canonical_roundtrip() {
        let account = Account::new();
        let mldsa_identity = MLDSAIdentityKeyPair::new();
        let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

        let signed_key =
            SignedPQPublicKey::sign_mlkem768(&account, &mldsa_identity, "DEVICEID", &pq_public_key);

        let canonical = signed_key.to_canonical_frame_bytes().unwrap();
        let decoded = SignedPQPublicKey::from_canonical_frame_bytes(&canonical).unwrap();

        decoded
            .verify(
                "DEVICEID",
                account.ed25519_key(),
                &mldsa_identity.public_key_bytes(),
            )
            .unwrap();
    }

    #[test]
    fn canonical_parser_rejects_legacy_payload() {
        let signed_key = sample_signed_pq_key();

        let legacy = signed_key.to_bytes().unwrap();

        assert!(SignedPQPublicKey::from_canonical_frame_bytes(&legacy).is_err());
    }

    #[test]
    fn explicit_legacy_parser_rejects_canonical_frame() {
        let signed_key = sample_signed_pq_key();

        let canonical = signed_key.to_canonical_frame_bytes().unwrap();

        assert!(SignedPQPublicKey::from_legacy_bytes(&canonical).is_err());
    }

    #[test]
    fn reject_bad_version() {
        let signed_key = sample_signed_pq_key();
        let mut encoded = signed_key.to_bytes().unwrap();

        encoded[0] = 99;

        assert!(SignedPQPublicKey::from_legacy_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_bad_algorithm() {
        let signed_key = sample_signed_pq_key();
        let mut encoded = signed_key.to_bytes().unwrap();

        encoded[1] = 99;

        assert!(SignedPQPublicKey::from_legacy_bytes(&encoded).is_err());
    }
}
