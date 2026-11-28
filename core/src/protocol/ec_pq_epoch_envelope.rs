use anyhow::{bail, Result};

use crate::general_sparse_pq::PQEpochUpdate;
use crate::protocol_encoding::{append_bytes, append_u64_le, append_u8, Decoder};
#[cfg(any(test, not(feature = "production")))]
use crate::protocol_frame::FRAME_MAGIC;
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

/// Structural version of the payload inside `EcPqEpochEnvelope`.
///
/// Sprint 2 changes the outer canonical frame to protocol V2 because the
/// hybrid message-key combiner changes to HKDF-SHA-256. The payload layout
/// itself remains version 1 for compatibility with the existing behavior
/// vectors.
pub const EC_PQ_EPOCH_STRUCTURAL_VERSION: u8 = 1;

/// Canonical frame protocol version for the Sprint 2 HKDF construction.
pub const EC_PQ_EPOCH_CANONICAL_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::V2;

fn ensure_structural_version(version: u8) -> Result<()> {
    if version != EC_PQ_EPOCH_STRUCTURAL_VERSION {
        bail!(
            "Unsupported EcPqEpochEnvelope structural version: expected {}, got {}",
            EC_PQ_EPOCH_STRUCTURAL_VERSION,
            version
        );
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcPqEpochEnvelope {
    pub version: u8,

    pub message_number: u64,

    pub sender_next_ec_public_key: Vec<u8>,

    pub epoch_id: u64,
    pub epoch_message_index: u64,
    pub pq_update: Option<PQEpochUpdate>,

    pub aead_ciphertext: Vec<u8>,
}

impl EcPqEpochEnvelope {
    pub fn new(
        message_number: u64,
        sender_next_ec_public_key: Vec<u8>,
        epoch_id: u64,
        epoch_message_index: u64,
        pq_update: Option<PQEpochUpdate>,
        aead_ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            version: EC_PQ_EPOCH_STRUCTURAL_VERSION,
            message_number,
            sender_next_ec_public_key,
            epoch_id,
            epoch_message_index,
            pq_update,
            aead_ciphertext,
        }
    }

    /// Legacy payload format.
    ///
    /// Legacy payload without the global Frame:
    ///
    /// ```text
    /// u8    version
    /// u64le message_number
    /// LP    sender_next_ec_public_key = u32le len || bytes
    /// u64le epoch_id
    /// u64le epoch_message_index
    /// u8    has_pq_update
    ///
    /// if has_pq_update == 1:
    ///   u64le update.epoch_id
    ///   u64le update.receiver_prekey_id
    ///   LP    update.pq_ciphertext = u32le len || bytes
    ///
    /// LP    aead_ciphertext = u32le len || bytes
    /// ```
    ///
    /// This function still encodes the legacy payload used inside the canonical Frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        ensure_structural_version(self.version)?;

        let mut output = Vec::new();

        append_u8(&mut output, self.version);
        append_u64_le(&mut output, self.message_number);

        append_bytes(&mut output, &self.sender_next_ec_public_key).map_err(|err| {
            anyhow::anyhow!("Failed to encode sender_next_ec_public_key: {:?}", err)
        })?;

        append_u64_le(&mut output, self.epoch_id);
        append_u64_le(&mut output, self.epoch_message_index);

        match &self.pq_update {
            Some(update) => {
                append_u8(&mut output, 1);

                append_u64_le(&mut output, update.epoch_id);
                append_u64_le(&mut output, update.receiver_prekey_id);

                append_bytes(&mut output, &update.pq_ciphertext).map_err(|err| {
                    anyhow::anyhow!("Failed to encode PQ update ciphertext: {:?}", err)
                })?;
            }
            None => {
                append_u8(&mut output, 0);
            }
        }

        append_bytes(&mut output, &self.aead_ciphertext)
            .map_err(|err| anyhow::anyhow!("Failed to encode AEAD ciphertext: {:?}", err))?;

        Ok(output)
    }

    /// Public strict parser for the current canonical wire format.
    ///
    /// Sprint 2 requires an outer `MPQFRAME` with protocol version V2. The
    /// structural payload inside the frame remains version 1. Raw structural
    /// payloads are accepted only by the explicitly named legacy parser in
    /// test, migration, or non-production builds.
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
            .map_err(|err| anyhow::anyhow!("Missing envelope version: {:?}", err))?;

        ensure_structural_version(version)?;

        let message_number = decoder
            .read_u64_le()
            .map_err(|err| anyhow::anyhow!("Missing message_number: {:?}", err))?;

        let sender_next_ec_public_key = decoder.read_bytes().map_err(|err| {
            anyhow::anyhow!("Failed to read sender_next_ec_public_key: {:?}", err)
        })?;

        let epoch_id = decoder
            .read_u64_le()
            .map_err(|err| anyhow::anyhow!("Missing epoch_id: {:?}", err))?;

        let epoch_message_index = decoder
            .read_u64_le()
            .map_err(|err| anyhow::anyhow!("Missing epoch_message_index: {:?}", err))?;

        let has_pq_update = decoder
            .read_u8()
            .map_err(|err| anyhow::anyhow!("Missing pq_update flag: {:?}", err))?;

        let pq_update = match has_pq_update {
            0 => None,
            1 => {
                let update_epoch_id = decoder
                    .read_u64_le()
                    .map_err(|err| anyhow::anyhow!("Missing PQ update epoch_id: {:?}", err))?;

                let receiver_prekey_id = decoder.read_u64_le().map_err(|err| {
                    anyhow::anyhow!("Missing PQ update receiver_prekey_id: {:?}", err)
                })?;

                let pq_ciphertext = decoder.read_bytes().map_err(|err| {
                    anyhow::anyhow!("Failed to read PQ update ciphertext: {:?}", err)
                })?;

                Some(PQEpochUpdate {
                    epoch_id: update_epoch_id,
                    receiver_prekey_id,
                    pq_ciphertext,
                })
            }
            _ => bail!("Invalid pq_update flag"),
        };

        let aead_ciphertext = decoder
            .read_bytes()
            .map_err(|err| anyhow::anyhow!("Failed to read AEAD ciphertext: {:?}", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| anyhow::anyhow!("EcPqEpochEnvelope has trailing bytes: {:?}", err))?;

        Ok(Self {
            version,
            message_number,
            sender_next_ec_public_key,
            epoch_id,
            epoch_message_index,
            pq_update,
            aead_ciphertext,
        })
    }

    /// Create the canonical global Frame for EcPqEpochEnvelope using V2 framing with a V1 structural payload.
    ///
    /// Outer header:
    ///
    /// ```text
    /// magic            = "MPQFRAME"
    /// protocol_version = V2
    /// cipher_suite     = canonical suite
    /// frame_type       = EcPqEpochEnvelope
    /// reserved         = 0
    /// payload          = EcPqEpochEnvelope structural payload version 1
    /// ```
    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            EC_PQ_EPOCH_CANONICAL_PROTOCOL_VERSION,
            FrameType::EcPqEpochEnvelope,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            EC_PQ_EPOCH_CANONICAL_PROTOCOL_VERSION,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::EcPqEpochEnvelope,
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

    fn sample_envelope_without_pq_update() -> EcPqEpochEnvelope {
        EcPqEpochEnvelope::new(7, vec![1, 2, 3], 100, 5, None, vec![10, 20, 30, 40])
    }

    fn sample_envelope_with_pq_update() -> EcPqEpochEnvelope {
        EcPqEpochEnvelope::new(
            8,
            vec![1, 2, 3, 4],
            101,
            6,
            Some(PQEpochUpdate {
                epoch_id: 101,
                receiver_prekey_id: 9001,
                pq_ciphertext: vec![50, 51, 52],
            }),
            vec![60, 61, 62, 63],
        )
    }

    #[test]
    fn ec_pq_epoch_envelope_roundtrip_legacy_without_pq_update() {
        let envelope = sample_envelope_without_pq_update();

        let encoded = envelope.to_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_envelope_roundtrip_legacy_with_pq_update() {
        let envelope = sample_envelope_with_pq_update();

        let encoded = envelope.to_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_legacy_bytes(&encoded).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_envelope_canonical_frame_roundtrip_without_pq_update() {
        let envelope = sample_envelope_without_pq_update();

        let encoded = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_envelope_canonical_frame_roundtrip_with_pq_update() {
        let envelope = sample_envelope_with_pq_update();

        let encoded = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_canonical_frame_bytes(&encoded).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_envelope_from_bytes_accepts_canonical_frame() {
        let envelope = sample_envelope_with_pq_update();

        let canonical = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_bytes(&canonical).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_envelope_from_bytes_rejects_legacy_payload() {
        let envelope = sample_envelope_with_pq_update();

        let legacy = envelope.to_bytes().unwrap();

        assert!(EcPqEpochEnvelope::from_bytes(&legacy).is_err());
    }

    #[test]
    fn ec_pq_epoch_envelope_canonical_frame_has_expected_header() {
        let envelope = sample_envelope_without_pq_update();

        let encoded = envelope.to_canonical_frame_bytes().unwrap();
        let frame = Frame::from_bytes(&encoded).unwrap();

        assert_eq!(frame.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            frame.cipher_suite,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
        );
        assert_eq!(frame.frame_type, FrameType::EcPqEpochEnvelope);

        let payload = envelope.to_bytes().unwrap();

        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn ec_pq_epoch_envelope_canonical_frame_hex_is_stable() {
        let envelope = sample_envelope_without_pq_update();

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
                // frame_type = EcPqEpochEnvelope id 2
                "0200",
                // reserved = 0
                "0000",
                // payload length = 41 bytes
                "29000000",
                // payload:
                // payload version = 1
                "01",
                // message_number = 7
                "0700000000000000",
                // sender_next_ec_public_key len = 3
                "03000000",
                // sender_next_ec_public_key
                "010203",
                // epoch_id = 100
                "6400000000000000",
                // epoch_message_index = 5
                "0500000000000000",
                // has_pq_update = 0
                "00",
                // aead_ciphertext len = 4
                "04000000",
                // aead_ciphertext
                "0a141e28"
            )
        );
    }

    #[test]
    fn ec_pq_epoch_ratchet_from_canonical_or_legacy_accepts_legacy() {
        let envelope = sample_envelope_with_pq_update();

        let legacy = envelope.to_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_canonical_or_legacy_bytes(&legacy).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn ec_pq_epoch_ratchet_from_canonical_or_legacy_accepts_canonical() {
        let envelope = sample_envelope_with_pq_update();

        let canonical = envelope.to_canonical_frame_bytes().unwrap();
        let decoded = EcPqEpochEnvelope::from_canonical_or_legacy_bytes(&canonical).unwrap();

        assert_eq!(decoded, envelope);
    }

    #[test]
    fn canonical_parser_rejects_legacy_payload() {
        let envelope = sample_envelope_without_pq_update();

        let legacy = envelope.to_bytes().unwrap();

        assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&legacy).is_err());
    }

    #[test]
    fn explicit_legacy_parser_rejects_canonical_frame() {
        let envelope = sample_envelope_without_pq_update();

        let canonical = envelope.to_canonical_frame_bytes().unwrap();

        assert!(EcPqEpochEnvelope::from_legacy_bytes(&canonical).is_err());
    }

    #[test]
    fn reject_bad_version() {
        let mut encoded = sample_envelope_without_pq_update().to_bytes().unwrap();

        encoded[0] = 99;

        assert!(EcPqEpochEnvelope::from_legacy_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_bad_pq_update_flag() {
        let mut encoded = sample_envelope_without_pq_update().to_bytes().unwrap();

        // Layout up to the flag:
        // version 1 byte
        // message_number 8 bytes
        // sender_next_ec_public_key LP = 4 + 3 bytes
        // epoch_id 8 bytes
        // epoch_message_index 8 bytes
        //
        // flag offset = 1 + 8 + 4 + 3 + 8 + 8 = 32
        encoded[32] = 99;

        assert!(EcPqEpochEnvelope::from_legacy_bytes(&encoded).is_err());
    }

    #[test]
    fn ec_pq_epoch_envelope_rejects_v1_frame_after_hkdf_upgrade() {
        let envelope = sample_envelope_without_pq_update();
        let old_frame = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::EcPqEpochEnvelope,
            envelope.to_bytes().unwrap(),
        );
        let encoded = old_frame.to_bytes().unwrap();

        assert!(EcPqEpochEnvelope::from_canonical_frame_bytes(&encoded).is_err());
    }
}
