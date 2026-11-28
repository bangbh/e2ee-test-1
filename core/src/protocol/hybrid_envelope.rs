use anyhow::{bail, Result};

use crate::protocol_encoding::{append_bytes, append_u8, Decoder};
#[cfg(any(test, not(feature = "production")))]
use crate::protocol_frame::FRAME_MAGIC;
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

const ENVELOPE_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PQAlgorithm {
    MlKem768 = 1,
}

impl PQAlgorithm {
    fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MlKem768),
            _ => bail!("Unsupported PQ algorithm id: {}", value),
        }
    }

    fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEnvelope {
    pub version: u8,
    pub pq_algorithm: PQAlgorithm,
    pub pq_ciphertext: Vec<u8>,
    pub aead_ciphertext: Vec<u8>,
}

impl HybridEnvelope {
    pub fn new_mlkem768(pq_ciphertext: Vec<u8>, aead_ciphertext: Vec<u8>) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            pq_algorithm: PQAlgorithm::MlKem768,
            pq_ciphertext,
            aead_ciphertext,
        }
    }

    /// Legacy payload format.
    ///
    /// Legacy format without the global Frame:
    ///
    /// ```text
    /// u8   version
    /// u8   pq_algorithm
    /// LP   pq_ciphertext = u32le len || bytes
    /// LP   aead_ciphertext = u32le len || bytes
    /// ```
    ///
    /// This function still encodes the legacy payload used inside the canonical Frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.version != ENVELOPE_VERSION {
            bail!("Unsupported envelope version: {}", self.version);
        }

        let mut output = Vec::with_capacity(
            1 + 1 + 4 + self.pq_ciphertext.len() + 4 + self.aead_ciphertext.len(),
        );

        append_u8(&mut output, self.version);
        append_u8(&mut output, self.pq_algorithm.as_u8());

        append_bytes(&mut output, &self.pq_ciphertext)
            .map_err(|err| anyhow::anyhow!("Failed to encode PQ ciphertext: {:?}", err))?;

        append_bytes(&mut output, &self.aead_ciphertext)
            .map_err(|err| anyhow::anyhow!("Failed to encode AEAD ciphertext: {:?}", err))?;

        Ok(output)
    }

    /// Compatibility parser.
    ///
    /// This function accepts both:
    ///
    /// - the new canonical Frame beginning with `"MPQFRAME"`
    /// - the legacy payload beginning with version `1`
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy parser.
    ///
    /// Use this function only when the input is known to be a legacy payload without the global Frame.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let version = decoder
            .read_u8()
            .map_err(|_| anyhow::anyhow!("Envelope too short"))?;

        if version != ENVELOPE_VERSION {
            bail!("Unsupported envelope version: {}", version);
        }

        let algorithm_id = decoder
            .read_u8()
            .map_err(|_| anyhow::anyhow!("Envelope too short"))?;

        let pq_algorithm = PQAlgorithm::from_u8(algorithm_id)?;

        let pq_ciphertext = decoder.read_bytes().map_err(|err| {
            anyhow::anyhow!("Envelope truncated while reading PQ ciphertext: {:?}", err)
        })?;

        let aead_ciphertext = decoder.read_bytes().map_err(|err| {
            anyhow::anyhow!(
                "Envelope length mismatch while reading AEAD ciphertext: {:?}",
                err
            )
        })?;

        decoder
            .ensure_finished()
            .map_err(|err| anyhow::anyhow!("Envelope has trailing bytes: {:?}", err))?;

        Ok(Self {
            version,
            pq_algorithm,
            pq_ciphertext,
            aead_ciphertext,
        })
    }

    /// Create the canonical global frame for the SafeMeet Olm-ML-KEM Session Binding profile. The structural payload remains version 1; the outer profile is V2.
    ///
    /// Outer header:
    ///
    /// ```text
    /// magic            = "MPQFRAME"
    /// protocol_version = V2
    /// cipher_suite     = canonical suite
    /// frame_type       = HybridEnvelope
    /// reserved         = 0
    /// payload          = legacy HybridEnvelope payload
    /// ```
    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V2,
            FrameType::HybridEnvelope,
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
            FrameType::HybridEnvelope,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    /// Compatibility helper:
    ///
    /// - If the input is a new canonical Frame, parse it as a Frame.
    /// - If the input is a legacy payload, parse it with `from_legacy_bytes`.
    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(note = "Phase 1: production must use from_canonical_frame_bytes")]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn envelope_roundtrip_mlkem768_legacy_payload() {
        let pq_ciphertext = vec![1, 2, 3, 4, 5];
        let aead_ciphertext = vec![10, 20, 30, 40, 50, 60];

        let envelope = HybridEnvelope::new_mlkem768(pq_ciphertext.clone(), aead_ciphertext.clone());

        let encoded = envelope.to_bytes().unwrap();
        let decoded = HybridEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.pq_algorithm, PQAlgorithm::MlKem768);
        assert_eq!(decoded.pq_ciphertext, pq_ciphertext);
        assert_eq!(decoded.aead_ciphertext, aead_ciphertext);
    }

    #[test]
    fn hybrid_envelope_canonical_frame_roundtrip() {
        let pq_ciphertext = vec![1, 2, 3, 4, 5];
        let aead_ciphertext = vec![10, 20, 30, 40, 50, 60];

        let envelope = HybridEnvelope::new_mlkem768(pq_ciphertext.clone(), aead_ciphertext.clone());

        let encoded = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = HybridEnvelope::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.pq_algorithm, PQAlgorithm::MlKem768);
        assert_eq!(decoded.pq_ciphertext, pq_ciphertext);
        assert_eq!(decoded.aead_ciphertext, aead_ciphertext);
    }

    #[test]
    fn hybrid_envelope_from_bytes_accepts_canonical_frame() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let canonical = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = HybridEnvelope::from_bytes(&canonical).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn hybrid_envelope_from_bytes_rejects_legacy_payload() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let legacy = envelope.to_bytes().unwrap();

        assert!(HybridEnvelope::from_bytes(&legacy).is_err());
    }

    #[test]
    fn hybrid_envelope_canonical_frame_has_expected_header() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let encoded = envelope.to_canonical_frame_bytes().unwrap();

        let frame = Frame::from_bytes(&encoded).unwrap();

        assert_eq!(frame.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            frame.cipher_suite,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
        );
        assert_eq!(frame.frame_type, FrameType::HybridEnvelope);

        let payload = envelope.to_bytes().unwrap();

        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn hybrid_envelope_canonical_frame_hex_is_stable() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let encoded = envelope.to_canonical_frame_bytes().unwrap();

        assert_eq!(
            hex(&encoded),
            concat!(
                // magic = "MPQFRAME"
                "4d50514652414d45",
                // protocol_version = V2
                "0200",
                // cipher_suite = canonical suite id 1
                "0100",
                // frame_type = HybridEnvelope id 1
                "0100",
                // reserved = 0
                "0000",
                // payload length = 17 bytes
                "11000000",
                // payload:
                // version = 1
                "01",
                // pq_algorithm = MlKem768 = 1
                "01",
                // pq_ciphertext len = 3
                "03000000",
                // pq_ciphertext
                "010203",
                // aead_ciphertext len = 4
                "04000000",
                // aead_ciphertext
                "0a141e28"
            )
        );
    }

    #[test]
    fn hybrid_envelope_from_canonical_or_legacy_accepts_legacy() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let legacy = envelope.to_bytes().unwrap();
        let decoded = HybridEnvelope::from_canonical_or_legacy_bytes(&legacy).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn hybrid_envelope_from_canonical_or_legacy_accepts_canonical() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let canonical = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = HybridEnvelope::from_canonical_or_legacy_bytes(&canonical).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn canonical_parser_rejects_legacy_payload() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let legacy = envelope.to_bytes().unwrap();

        assert!(HybridEnvelope::from_canonical_frame_bytes(&legacy).is_err());
    }

    #[test]
    fn explicit_legacy_parser_rejects_canonical_frame() {
        let envelope = HybridEnvelope::new_mlkem768(vec![1, 2, 3], vec![10, 20, 30, 40]);

        let canonical = envelope.to_canonical_frame_bytes().unwrap();

        assert!(HybridEnvelope::from_legacy_bytes(&canonical).is_err());
    }

    #[test]
    fn reject_short_envelope() {
        let result = HybridEnvelope::from_bytes(&[1, 1, 0]);
        assert!(result.is_err());
    }

    #[test]
    fn reject_bad_version() {
        let bad = vec![99, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let result = HybridEnvelope::from_bytes(&bad);
        assert!(result.is_err());
    }

    #[test]
    fn reject_bad_algorithm() {
        let bad = vec![1, 99, 0, 0, 0, 0, 0, 0, 0, 0];
        let result = HybridEnvelope::from_bytes(&bad);
        assert!(result.is_err());
    }
}
