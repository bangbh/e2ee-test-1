//! Versioned, canonical E2EE state envelope.
//!
//! P3 productionization adds an explicit, versioned envelope for plaintext
//! state bytes before they are handed to an authenticated encrypted store. This
//! does not replace `E2eeSecretStore` encryption or P1 anti-rollback markers.
//! It gives persisted E2EE state a stable magic/version/type/context/hash so
//! migrations, crash recovery, and cross-SDK test vectors have a canonical
//! format to verify.

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::e2ee_secret_store::{E2eeSecretRecordType, SecretBytes};
use crate::protocol_encoding::{
    append_bytes, append_string, append_u16_le, append_u64_le, Decoder, ProtocolEncodingError,
    ProtocolEncodingResult,
};

/// Magic prefix for versioned E2EE state envelopes.
pub const E2EE_STATE_ENVELOPE_MAGIC: &[u8; 8] = b"MPQSTATE";

/// Current P3 envelope format version.
pub const E2EE_STATE_ENVELOPE_VERSION_V1: u16 = 1;

/// Canonical context that must match when a persisted state blob is opened.
///
/// All fields are non-secret and are authenticated by both the envelope hash
/// and the outer `E2eeSecretStore` AAD/anti-rollback marker when used through
/// production wrappers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eeStateEnvelopeContext {
    pub owner_user_id: String,
    pub owner_device_id: String,
    pub record_type: E2eeSecretRecordType,
    pub record_id: String,
    /// Logical record version. This should match the storage record version.
    pub record_version: u64,
    /// Anti-rollback generation expected for this persisted value.
    pub rollback_generation: u64,
}

impl E2eeStateEnvelopeContext {
    #[must_use]
    pub fn new(
        owner_user_id: impl Into<String>,
        owner_device_id: impl Into<String>,
        record_type: E2eeSecretRecordType,
        record_id: impl Into<String>,
        record_version: u64,
        rollback_generation: u64,
    ) -> Self {
        Self {
            owner_user_id: owner_user_id.into(),
            owner_device_id: owner_device_id.into(),
            record_type,
            record_id: record_id.into(),
            record_version,
            rollback_generation,
        }
    }
}

/// Parsed state envelope metadata plus redacted payload bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct VersionedE2eeStateEnvelope {
    pub context: E2eeStateEnvelopeContext,
    pub payload_sha256: [u8; 32],
    payload: SecretBytes,
}

impl VersionedE2eeStateEnvelope {
    #[must_use]
    pub fn payload(&self) -> &SecretBytes {
        &self.payload
    }

    #[must_use]
    pub fn into_payload(self) -> SecretBytes {
        self.payload
    }
}

impl core::fmt::Debug for VersionedE2eeStateEnvelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VersionedE2eeStateEnvelope")
            .field("context", &self.context)
            .field("payload_sha256", &hex_prefix(&self.payload_sha256, 8))
            .field("payload", &"<redacted>")
            .finish()
    }
}

#[must_use]
pub fn e2ee_state_payload_sha256(payload: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(payload);
    digest.into()
}

/// Encode a versioned state envelope.
///
/// The payload is not encrypted by this function. It is wrapped with metadata
/// and a SHA-256 integrity check before being handed to an authenticated
/// encrypted storage layer.
pub fn encode_versioned_e2ee_state_envelope(
    context: &E2eeStateEnvelopeContext,
    payload: impl Into<SecretBytes>,
) -> Result<SecretBytes> {
    let payload = payload.into();
    let encoded = encode_state_envelope_inner(context, payload.as_slice()).map_err(|err| {
        anyhow::anyhow!("failed to encode versioned E2EE state envelope: {:?}", err)
    })?;

    Ok(SecretBytes::new(encoded))
}

/// Decode and validate a versioned state envelope against the expected context.
///
/// This fails closed on magic/version mismatch, context mismatch, trailing
/// bytes, malformed record type, or payload hash mismatch.
pub fn decode_versioned_e2ee_state_envelope(
    expected_context: &E2eeStateEnvelopeContext,
    envelope: &[u8],
) -> Result<VersionedE2eeStateEnvelope> {
    let parsed = decode_state_envelope_inner(envelope).map_err(|err| {
        anyhow::anyhow!("failed to decode versioned E2EE state envelope: {:?}", err)
    })?;

    if &parsed.context != expected_context {
        bail!(
            "versioned E2EE state envelope context mismatch: expected {:?}, got {:?}",
            expected_context,
            parsed.context
        );
    }

    let actual_hash = e2ee_state_payload_sha256(parsed.payload.as_slice());
    if actual_hash != parsed.payload_sha256 {
        bail!("versioned E2EE state envelope payload hash mismatch");
    }

    Ok(parsed)
}

/// Decode an envelope without enforcing an expected context.
///
/// This is useful for migration tooling and diagnostics. Production load paths
/// should prefer `decode_versioned_e2ee_state_envelope`.
pub fn inspect_versioned_e2ee_state_envelope(
    envelope: &[u8],
) -> Result<VersionedE2eeStateEnvelope> {
    let parsed = decode_state_envelope_inner(envelope).map_err(|err| {
        anyhow::anyhow!("failed to inspect versioned E2EE state envelope: {:?}", err)
    })?;

    let actual_hash = e2ee_state_payload_sha256(parsed.payload.as_slice());
    if actual_hash != parsed.payload_sha256 {
        bail!("versioned E2EE state envelope payload hash mismatch");
    }

    Ok(parsed)
}

fn encode_state_envelope_inner(
    context: &E2eeStateEnvelopeContext,
    payload: &[u8],
) -> ProtocolEncodingResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(E2EE_STATE_ENVELOPE_MAGIC);
    append_u16_le(&mut out, E2EE_STATE_ENVELOPE_VERSION_V1);
    append_string(&mut out, &context.owner_user_id)?;
    append_string(&mut out, &context.owner_device_id)?;
    append_string(&mut out, context.record_type.as_str())?;
    append_string(&mut out, &context.record_id)?;
    append_u64_le(&mut out, context.record_version);
    append_u64_le(&mut out, context.rollback_generation);
    out.extend_from_slice(&e2ee_state_payload_sha256(payload));
    append_bytes(&mut out, payload)?;
    Ok(out)
}

fn decode_state_envelope_inner(
    envelope: &[u8],
) -> ProtocolEncodingResult<VersionedE2eeStateEnvelope> {
    let mut decoder = Decoder::new(envelope);
    let magic = decoder.read_fixed::<8>()?;
    if &magic != E2EE_STATE_ENVELOPE_MAGIC {
        return Err(ProtocolEncodingError::InvalidFixedLength {
            expected: E2EE_STATE_ENVELOPE_MAGIC.len(),
            actual: 0,
        });
    }

    let version = decoder.read_u16_le()?;
    if version != E2EE_STATE_ENVELOPE_VERSION_V1 {
        return Err(ProtocolEncodingError::InvalidFixedLength {
            expected: E2EE_STATE_ENVELOPE_VERSION_V1 as usize,
            actual: version as usize,
        });
    }

    let owner_user_id = decoder.read_string()?;
    let owner_device_id = decoder.read_string()?;
    let record_type_str = decoder.read_string()?;
    let record_type =
        parse_record_type(&record_type_str).map_err(|_| ProtocolEncodingError::InvalidUtf8)?;
    let record_id = decoder.read_string()?;
    let record_version = decoder.read_u64_le()?;
    let rollback_generation = decoder.read_u64_le()?;
    let payload_sha256 = decoder.read_fixed::<32>()?;
    let payload = decoder.read_bytes()?;
    decoder.ensure_finished()?;

    Ok(VersionedE2eeStateEnvelope {
        context: E2eeStateEnvelopeContext {
            owner_user_id,
            owner_device_id,
            record_type,
            record_id,
            record_version,
            rollback_generation,
        },
        payload_sha256,
        payload: SecretBytes::from_zeroizing(Zeroizing::new(payload)),
    })
}

fn parse_record_type(value: &str) -> Result<E2eeSecretRecordType, ()> {
    let record_type = match value {
        "mlkem_prekey_secret" => E2eeSecretRecordType::MlKemPrekeySecret,
        "mlkem_identity_secret" => E2eeSecretRecordType::MlKemIdentitySecret,
        "mldsa_identity_secret" => E2eeSecretRecordType::MlDsaIdentitySecret,
        "ed25519_identity_secret" => E2eeSecretRecordType::Ed25519IdentitySecret,
        "olm_account" => E2eeSecretRecordType::OlmAccount,
        "olm_session" => E2eeSecretRecordType::OlmSession,
        "room_session" => E2eeSecretRecordType::RoomSession,
        "room_chain_key" => E2eeSecretRecordType::RoomChainKey,
        "room_message_key" => E2eeSecretRecordType::RoomMessageKey,
        "ratchet_state" => E2eeSecretRecordType::RatchetState,
        "trust_store" => E2eeSecretRecordType::TrustStore,
        "replay_state" => E2eeSecretRecordType::ReplayState,
        "device_list_state" => E2eeSecretRecordType::DeviceListState,
        "key_transparency_state" => E2eeSecretRecordType::KeyTransparencyState,
        "verified_room_state" => E2eeSecretRecordType::VerifiedRoomState,
        "anti_rollback_marker" => E2eeSecretRecordType::AntiRollbackMarker,
        "backup_encryption_key" => E2eeSecretRecordType::BackupEncryptionKey,
        _ => return Err(()),
    };

    Ok(record_type)
}

fn hex_prefix(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for byte in bytes.iter().take(max) {
        use core::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    if bytes.len() > max {
        out.push_str("...");
    }
    out
}
