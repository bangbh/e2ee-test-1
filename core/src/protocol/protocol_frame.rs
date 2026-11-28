use anyhow::{bail, Result};

use crate::protocol_encoding::{append_bytes, append_u16_le, Decoder, ProtocolEncodingError};

pub const FRAME_MAGIC: [u8; 8] = *b"MPQFRAME";

const RESERVED_ZERO: u16 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ProtocolVersion {
    V1 = 1,
    V2 = 2,
}

impl ProtocolVersion {
    pub fn from_u16(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => bail!("Unsupported protocol_version: {}", value),
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CipherSuite {
    /// Canonical suite:
    ///
    /// ML-KEM-768 + X25519/Olm + XChaCha20-Poly1305
    /// + HKDF-SHA256 + SHA-256 + Ed25519 + ML-DSA-44.
    MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44 = 1,
}

impl CipherSuite {
    pub fn canonical_for_protocol(_protocol_version: ProtocolVersion) -> Self {
        Self::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
    }

    pub fn from_u16(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44),
            _ => bail!("Unsupported cipher_suite: {}", value),
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum FrameType {
    HybridEnvelope = 1,
    EcPqEpochEnvelope = 2,
    SignedPQPublicKey = 3,
    DevicePublicBundle = 4,
    RoomKeyPayload = 5,
    RoomInboundSession = 6,
    RoomMessageEnvelope = 7,
    PQEpochKeyBatch = 8,
}

impl FrameType {
    pub fn from_u16(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::HybridEnvelope),
            2 => Ok(Self::EcPqEpochEnvelope),
            3 => Ok(Self::SignedPQPublicKey),
            4 => Ok(Self::DevicePublicBundle),
            5 => Ok(Self::RoomKeyPayload),
            6 => Ok(Self::RoomInboundSession),
            7 => Ok(Self::RoomMessageEnvelope),
            8 => Ok(Self::PQEpochKeyBatch),
            _ => bail!("Unsupported frame_type: {}", value),
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub protocol_version: ProtocolVersion,
    pub cipher_suite: CipherSuite,
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(
        protocol_version: ProtocolVersion,
        cipher_suite: CipherSuite,
        frame_type: FrameType,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            protocol_version,
            cipher_suite,
            frame_type,
            payload,
        }
    }

    pub fn canonical(
        protocol_version: ProtocolVersion,
        frame_type: FrameType,
        payload: Vec<u8>,
    ) -> Self {
        Self::new(
            protocol_version,
            CipherSuite::canonical_for_protocol(protocol_version),
            frame_type,
            payload,
        )
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(20 + self.payload.len());

        out.extend_from_slice(&FRAME_MAGIC);

        append_u16_le(&mut out, self.protocol_version.as_u16());
        append_u16_le(&mut out, self.cipher_suite.as_u16());
        append_u16_le(&mut out, self.frame_type.as_u16());
        append_u16_le(&mut out, RESERVED_ZERO);

        append_bytes(&mut out, &self.payload)
            .map_err(|err| encoding_err("failed to encode canonical frame payload", err))?;

        Ok(out)
    }

    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let magic = decoder
            .read_fixed::<8>()
            .map_err(|err| encoding_err("canonical frame missing magic", err))?;

        if magic != FRAME_MAGIC {
            bail!("Invalid canonical frame magic");
        }

        let protocol_version_raw = decoder
            .read_u16_le()
            .map_err(|err| encoding_err("canonical frame missing protocol_version", err))?;

        let cipher_suite_raw = decoder
            .read_u16_le()
            .map_err(|err| encoding_err("canonical frame missing cipher_suite", err))?;

        let frame_type_raw = decoder
            .read_u16_le()
            .map_err(|err| encoding_err("canonical frame missing frame_type", err))?;

        let reserved = decoder
            .read_u16_le()
            .map_err(|err| encoding_err("canonical frame missing reserved field", err))?;

        if reserved != RESERVED_ZERO {
            bail!("Canonical frame reserved field must be zero");
        }

        let payload = decoder
            .read_bytes()
            .map_err(|err| encoding_err("canonical frame payload length mismatch", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("canonical frame has trailing bytes", err))?;

        Ok(Self {
            protocol_version: ProtocolVersion::from_u16(protocol_version_raw)?,
            cipher_suite: CipherSuite::from_u16(cipher_suite_raw)?,
            frame_type: FrameType::from_u16(frame_type_raw)?,
            payload,
        })
    }

    pub fn expect_header(
        &self,
        expected_protocol_version: ProtocolVersion,
        expected_cipher_suite: CipherSuite,
        expected_frame_type: FrameType,
    ) -> Result<()> {
        if self.protocol_version != expected_protocol_version {
            bail!(
                "protocol_version mismatch: expected {:?}, got {:?}",
                expected_protocol_version,
                self.protocol_version
            );
        }

        if self.cipher_suite != expected_cipher_suite {
            bail!(
                "cipher_suite mismatch: expected {:?}, got {:?}",
                expected_cipher_suite,
                self.cipher_suite
            );
        }

        if self.frame_type != expected_frame_type {
            bail!(
                "frame_type mismatch: expected {:?}, got {:?}",
                expected_frame_type,
                self.frame_type
            );
        }

        Ok(())
    }
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow::anyhow!("{}: {:?}", context, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn canonical_frame_roundtrip_v1_hybrid_envelope() {
        let frame = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"hello".to_vec(),
        );

        let encoded = frame.to_bytes().unwrap();

        assert_eq!(
            hex(&encoded),
            concat!(
                "4d50514652414d45",
                "0100",
                "0100",
                "0100",
                "0000",
                "05000000",
                "68656c6c6f"
            )
        );

        let decoded = Frame::from_bytes(&encoded).unwrap();

        assert_eq!(decoded, frame);
    }

    #[test]
    fn canonical_frame_roundtrip_v2_device_public_bundle() {
        let frame = Frame::canonical(
            ProtocolVersion::V2,
            FrameType::DevicePublicBundle,
            b"bundle".to_vec(),
        );

        let encoded = frame.to_bytes().unwrap();
        let decoded = Frame::from_bytes(&encoded).unwrap();

        decoded
            .expect_header(
                ProtocolVersion::V2,
                CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
                FrameType::DevicePublicBundle,
            )
            .unwrap();

        assert_eq!(decoded.payload, b"bundle");
    }

    #[test]
    fn reject_bad_magic() {
        let mut encoded = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"payload".to_vec(),
        )
        .to_bytes()
        .unwrap();

        encoded[0] = b'X';

        assert!(Frame::from_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_nonzero_reserved_field() {
        let mut encoded = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"payload".to_vec(),
        )
        .to_bytes()
        .unwrap();

        // Layout:
        // 0..8   magic
        // 8..10  protocol_version
        // 10..12 cipher_suite
        // 12..14 frame_type
        // 14..16 reserved
        encoded[14] = 1;

        assert!(Frame::from_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_unknown_protocol_version() {
        let mut encoded = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"payload".to_vec(),
        )
        .to_bytes()
        .unwrap();

        encoded[8] = 99;
        encoded[9] = 0;

        assert!(Frame::from_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_unknown_cipher_suite() {
        let mut encoded = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"payload".to_vec(),
        )
        .to_bytes()
        .unwrap();

        encoded[10] = 99;
        encoded[11] = 0;

        assert!(Frame::from_bytes(&encoded).is_err());
    }

    #[test]
    fn reject_unknown_frame_type() {
        let mut encoded = Frame::canonical(
            ProtocolVersion::V1,
            FrameType::HybridEnvelope,
            b"payload".to_vec(),
        )
        .to_bytes()
        .unwrap();

        encoded[12] = 99;
        encoded[13] = 0;

        assert!(Frame::from_bytes(&encoded).is_err());
    }
}
