use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde_json::Value;

use safe_e2ee_core::protocol_frame::{Frame, FrameType, ProtocolVersion};

const FRAME_V2_HYBRID_ENVELOPE_FILE: &str = "frame_v2_hybrid_envelope.json";

const FRAME_V2_DEVICE_BUNDLE_PAYLOAD_STUB_FILE: &str = "frame_v2_device_bundle_payload_stub.json";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn vector_path(file_name: &str) -> Result<PathBuf> {
    let candidates = [
        repo_root()
            .join("tests")
            .join("test_vectors")
            .join("canonical")
            .join(file_name),
        repo_root()
            .join("src")
            .join("test_vectors")
            .join("canonical")
            .join(file_name),
        repo_root()
            .join("test_vectors")
            .join("canonical")
            .join(file_name),
    ];

    for path in candidates {
        if path.exists() {
            return Ok(path);
        }
    }

    bail!(
        "test vector file not found: {}. Tried: tests/test_vectors/canonical, src/test_vectors/canonical, test_vectors/canonical",
        file_name
    );
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        bail!("hex string has odd length");
    }

    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();

    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2])?;
        let value = u8::from_str_radix(pair, 16)?;
        out.push(value);
    }

    Ok(out)
}

fn load_vector_file(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path).map_err(|err| {
        anyhow::anyhow!(
            "failed to read test vector file: {}: {}",
            path.display(),
            err
        )
    })?;

    let value: Value = serde_json::from_str(&text)?;

    Ok(value)
}

fn load_vector(file_name: &str) -> Result<Value> {
    let path = vector_path(file_name)?;
    load_vector_file(&path)
}

fn required_str<'a>(value: &'a Value, path: &[&str]) -> Result<&'a str> {
    let mut current = value;

    for key in path {
        current = current
            .get(*key)
            .ok_or_else(|| anyhow::anyhow!("missing JSON key: {}", path.join(".")))?;
    }

    current
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("JSON value is not string: {}", path.join(".")))
}

fn required_u64(value: &Value, path: &[&str]) -> Result<u64> {
    let mut current = value;

    for key in path {
        current = current
            .get(*key)
            .ok_or_else(|| anyhow::anyhow!("missing JSON key: {}", path.join(".")))?;
    }

    current
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("JSON value is not u64: {}", path.join(".")))
}

#[test]
fn test_vector_frame_v2_hybrid_envelope_matches_decoder() -> Result<()> {
    let vector = load_vector(FRAME_V2_HYBRID_ENVELOPE_FILE)?;

    let encoded_hex = required_str(&vector, &["encoded_frame", "hex"])?;
    let encoded = hex_to_bytes(encoded_hex)?;

    let frame = Frame::from_bytes(&encoded)?;

    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::HybridEnvelope);

    assert_eq!(
        required_u64(&vector, &["frame", "protocol_version", "id"])?,
        frame.protocol_version as u64
    );

    assert_eq!(
        required_u64(&vector, &["frame", "frame_type", "id"])?,
        frame.frame_type as u64
    );

    assert_eq!(
        required_u64(&vector, &["frame", "payload_length", "value"])?,
        frame.payload.len() as u64
    );

    assert_eq!(
        required_str(&vector, &["frame", "payload", "hex"])?,
        "010103000000010203040000000a141e28"
    );

    assert_eq!(frame.to_bytes()?, encoded);

    Ok(())
}

#[test]
fn test_vector_frame_v2_device_bundle_payload_stub_matches_decoder() -> Result<()> {
    let vector = load_vector(FRAME_V2_DEVICE_BUNDLE_PAYLOAD_STUB_FILE)?;

    let encoded_hex = required_str(&vector, &["encoded_frame", "hex"])?;
    let encoded = hex_to_bytes(encoded_hex)?;

    let frame = Frame::from_bytes(&encoded)?;

    assert_eq!(frame.protocol_version, ProtocolVersion::V2);
    assert_eq!(frame.frame_type, FrameType::DevicePublicBundle);

    assert_eq!(
        required_u64(&vector, &["frame", "protocol_version", "id"])?,
        frame.protocol_version as u64
    );

    assert_eq!(
        required_u64(&vector, &["frame", "frame_type", "id"])?,
        frame.frame_type as u64
    );

    assert_eq!(
        required_u64(&vector, &["frame", "payload_length", "value"])?,
        frame.payload.len() as u64
    );

    assert_eq!(frame.payload, b"bundle");

    assert_eq!(frame.to_bytes()?, encoded);

    Ok(())
}
