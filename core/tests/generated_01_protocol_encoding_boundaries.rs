//! Generated regression tests: canonical protocol encoding and MPQFRAME parser boundaries.
//!
//! Goal:
//! - Exercise byte-level Decoder failure modes that can lead to parser confusion.
//! - Ensure canonical frames reject unknown versions/suites/types, non-zero reserved bytes,
//!   truncation, and trailing bytes.
//! - These tests are cheap and should run on every PR.

use safe_e2ee_core::protocol_encoding::{
    append_bytes, append_fixed, append_string, append_u16_le, append_u32_le, append_u64_le,
    append_u8, Decoder, ProtocolEncodingError,
};
use safe_e2ee_core::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion, FRAME_MAGIC};

#[test]
fn generated_protocol_decoder_reads_exactly_and_rejects_trailing_bytes() {
    let mut encoded = Vec::new();

    // Writer side: one byte, little-endian integers, a fixed field, bytes, and UTF-8 string.
    append_u8(&mut encoded, 0xaa);
    append_u16_le(&mut encoded, 0x1234);
    append_u32_le(&mut encoded, 0x89abcdef);
    append_u64_le(&mut encoded, 0x0123_4567_89ab_cdef);
    append_fixed::<4>(&mut encoded, b"ABCD").unwrap();
    append_bytes(&mut encoded, b"payload").unwrap();
    append_string(&mut encoded, "xin chao").unwrap();

    // Reader side: exact field order must match. This catches accidental format drift.
    let mut decoder = Decoder::new(&encoded);
    assert_eq!(decoder.read_u8().unwrap(), 0xaa);
    assert_eq!(decoder.read_u16_le().unwrap(), 0x1234);
    assert_eq!(decoder.read_u32_le().unwrap(), 0x89abcdef);
    assert_eq!(decoder.read_u64_le().unwrap(), 0x0123_4567_89ab_cdef);
    assert_eq!(decoder.read_fixed::<4>().unwrap(), *b"ABCD");
    assert_eq!(decoder.read_bytes().unwrap(), b"payload");
    assert_eq!(decoder.read_string().unwrap(), "xin chao");
    decoder.ensure_finished().unwrap();

    // One extra byte must not be ignored by a parser.
    let mut with_trailing = encoded.clone();
    with_trailing.push(0x00);
    let mut decoder = Decoder::new(&with_trailing);
    decoder.read_u8().unwrap();
    decoder.read_u16_le().unwrap();
    decoder.read_u32_le().unwrap();
    decoder.read_u64_le().unwrap();
    decoder.read_fixed::<4>().unwrap();
    decoder.read_bytes().unwrap();
    decoder.read_string().unwrap();

    assert!(matches!(
        decoder.ensure_finished(),
        Err(ProtocolEncodingError::TrailingBytes { remaining: 1 })
    ));
}

#[test]
fn generated_protocol_decoder_rejects_truncated_length_prefixed_bytes() {
    // length says 8, only 3 bytes follow.
    let mut encoded = Vec::new();
    append_u32_le(&mut encoded, 8);
    encoded.extend_from_slice(b"abc");

    let mut decoder = Decoder::new(&encoded);
    assert!(matches!(
        decoder.read_bytes(),
        Err(ProtocolEncodingError::Truncated {
            needed: 8,
            remaining: 3
        })
    ));
}

#[test]
fn generated_protocol_decoder_rejects_invalid_utf8_string() {
    let mut encoded = Vec::new();
    append_bytes(&mut encoded, &[0xff, 0xfe, 0xfd]).unwrap();

    let mut decoder = Decoder::new(&encoded);
    assert!(matches!(
        decoder.read_string(),
        Err(ProtocolEncodingError::InvalidUtf8)
    ));
}

#[test]
fn generated_frame_roundtrip_and_header_expectation_are_exact() {
    let frame = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::EcPqEpochEnvelope,
        b"inner-envelope".to_vec(),
    );

    let encoded = frame.to_bytes().unwrap();
    let decoded = Frame::from_bytes(&encoded).unwrap();

    assert_eq!(decoded, frame);
    decoded
        .expect_header(
            ProtocolVersion::V1,
            CipherSuite::canonical_for_protocol(ProtocolVersion::V1),
            FrameType::EcPqEpochEnvelope,
        )
        .unwrap();

    assert!(decoded
        .expect_header(
            ProtocolVersion::V2,
            CipherSuite::canonical_for_protocol(ProtocolVersion::V2),
            FrameType::EcPqEpochEnvelope,
        )
        .is_err());
}

#[test]
fn generated_frame_rejects_unknown_header_values_and_reserved_bits() {
    let frame = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::HybridEnvelope,
        b"x".to_vec(),
    );
    let encoded = frame.to_bytes().unwrap();

    // Layout: magic[0..8], version[8..10], suite[10..12], type[12..14], reserved[14..16].
    let mutate_u16 = |offset: usize, value: u16| {
        let mut bytes = encoded.clone();
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        bytes
    };

    assert!(Frame::from_bytes(&mutate_u16(8, 99)).is_err()); // unsupported version
    assert!(Frame::from_bytes(&mutate_u16(10, 99)).is_err()); // unsupported suite
    assert!(Frame::from_bytes(&mutate_u16(12, 99)).is_err()); // unsupported frame type
    assert!(Frame::from_bytes(&mutate_u16(14, 1)).is_err()); // reserved must be zero
}

#[test]
fn generated_frame_rejects_bad_magic_truncation_and_trailing_bytes() {
    let frame = Frame::canonical(
        ProtocolVersion::V1,
        FrameType::HybridEnvelope,
        b"x".to_vec(),
    );
    let mut encoded = frame.to_bytes().unwrap();

    let mut bad_magic = encoded.clone();
    bad_magic[..FRAME_MAGIC.len()].copy_from_slice(b"NOTFRAME");
    assert!(Frame::from_bytes(&bad_magic).is_err());

    for len in 0..encoded.len() {
        assert!(
            Frame::from_bytes(&encoded[..len]).is_err(),
            "truncated length {len} parsed"
        );
    }

    encoded.push(0x42);
    assert!(Frame::from_bytes(&encoded).is_err());
}
