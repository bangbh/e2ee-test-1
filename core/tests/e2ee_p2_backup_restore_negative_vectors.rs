#![cfg(any(feature = "post-quantum", feature = "mlkem-pqcrypto"))]

//! P2 — backup/export/recovery envelope negative vectors.
//!
//! These tests are server-free. They exercise the client-side E2EE backup
//! envelope contract: public backup metadata must be authenticated as AEAD AAD,
//! recovery context must match exactly, malformed envelope bytes must fail
//! closed, and application restore adapters must not import partial state when
//! envelope validation fails.

use anyhow::Result;
use safe_e2ee_core::backup_envelope::{
    open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupExportEnvelope,
    BackupRecoveryKey,
};
use safe_e2ee_core::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType,
};

const OWNER: &str = "@alice:example.org";
const DEVICE: &str = "ALICE_PHONE";
const BACKUP_ID: &str = "backup-main";
const CREATED_AT: u64 = 1_782_000_000;

fn recovery_key(seed: u8) -> BackupRecoveryKey {
    BackupRecoveryKey::from_high_entropy_bytes(vec![seed; 32])
        .expect("static test recovery key has sufficient entropy-length bytes")
}

fn context(version: u64) -> BackupExportContext {
    BackupExportContext::new(OWNER, DEVICE, BACKUP_ID, version, CREATED_AT)
}

fn record(
    record_type: E2eeSecretRecordType,
    record_id: &str,
    version: u64,
    secret: &[u8],
) -> E2eeSecretRecord {
    E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(OWNER, DEVICE, record_type, record_id, version),
        secret,
    )
}

fn sample_records() -> Vec<E2eeSecretRecord> {
    vec![
        record(
            E2eeSecretRecordType::RatchetState,
            "session/@bob:example.org/BOB_PHONE",
            7,
            b"ratchet-state-secret",
        ),
        record(
            E2eeSecretRecordType::RoomChainKey,
            "room/!secure:example.org/session-a",
            3,
            b"room-chain-key-secret",
        ),
        record(
            E2eeSecretRecordType::TrustStore,
            "trust/main",
            2,
            b"trust-store-secret",
        ),
    ]
}

fn sealed_backup() -> Result<(
    BackupExportContext,
    BackupRecoveryKey,
    BackupExportEnvelope,
    Vec<u8>,
)> {
    let ctx = context(41);
    let key = recovery_key(0x42);
    let envelope = seal_e2ee_backup_records(ctx.clone(), &key, &sample_records())?;
    let bytes = envelope.to_bytes()?;

    Ok((ctx, key, envelope, bytes))
}

fn assert_open_rejects(
    label: &str,
    ctx: &BackupExportContext,
    key: &BackupRecoveryKey,
    bytes: &[u8],
) {
    assert!(
        open_e2ee_backup_records(ctx, key, bytes).is_err(),
        "{label} unexpectedly restored successfully"
    );
}

fn ciphertext_len_offset(context: &BackupExportContext) -> usize {
    let mut offset = b"MPQBACKUP".len();
    offset += 1; // envelope version
    offset += 2; // schema version

    for value in [
        context.owner_user_id.as_str(),
        context.owner_device_id.as_str(),
        context.backup_id.as_str(),
    ] {
        offset += 4; // string length prefix
        offset += value.len();
    }

    offset += 8; // backup_version
    offset += 8; // created_at_unix_seconds
    offset += 32; // salt
    offset += 24; // XChaCha20 nonce
    offset
}

fn set_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn valid_backup_roundtrip_still_restores_all_records() -> Result<()> {
    let (ctx, key, _envelope, bytes) = sealed_backup()?;
    let restored = open_e2ee_backup_records(&ctx, &key, &bytes)?;

    assert_eq!(restored, sample_records());

    Ok(())
}

#[test]
fn restore_rejects_wrong_expected_owner_device_backup_id_version_and_created_at() -> Result<()> {
    let (ctx, key, _envelope, bytes) = sealed_backup()?;

    let wrong_owner = BackupExportContext::new(
        "@mallory:example.org",
        DEVICE,
        BACKUP_ID,
        ctx.backup_version,
        ctx.created_at_unix_seconds,
    );
    assert_open_rejects("wrong expected owner", &wrong_owner, &key, &bytes);

    let wrong_device = BackupExportContext::new(
        OWNER,
        "ALICE_LAPTOP",
        BACKUP_ID,
        ctx.backup_version,
        ctx.created_at_unix_seconds,
    );
    assert_open_rejects("wrong expected device", &wrong_device, &key, &bytes);

    let wrong_backup_id = BackupExportContext::new(
        OWNER,
        DEVICE,
        "backup-secondary",
        ctx.backup_version,
        ctx.created_at_unix_seconds,
    );
    assert_open_rejects("wrong expected backup id", &wrong_backup_id, &key, &bytes);

    let wrong_version = BackupExportContext::new(
        OWNER,
        DEVICE,
        BACKUP_ID,
        ctx.backup_version + 1,
        ctx.created_at_unix_seconds,
    );
    assert_open_rejects(
        "wrong expected backup version",
        &wrong_version,
        &key,
        &bytes,
    );

    let wrong_created_at = BackupExportContext::new(
        OWNER,
        DEVICE,
        BACKUP_ID,
        ctx.backup_version,
        ctx.created_at_unix_seconds + 1,
    );
    assert_open_rejects("wrong expected created_at", &wrong_created_at, &key, &bytes);

    Ok(())
}

#[test]
fn restore_rejects_header_context_rebinding_even_when_expected_context_matches_mutation(
) -> Result<()> {
    let (_ctx, key, envelope, _bytes) = sealed_backup()?;

    let mut owner_rebound = envelope.clone();
    owner_rebound.header.context.owner_user_id = "@mallory:example.org".to_owned();
    assert_open_rejects(
        "owner header rebinding",
        &owner_rebound.header.context,
        &key,
        &owner_rebound.to_bytes()?,
    );

    let mut device_rebound = envelope.clone();
    device_rebound.header.context.owner_device_id = "ALICE_LAPTOP".to_owned();
    assert_open_rejects(
        "device header rebinding",
        &device_rebound.header.context,
        &key,
        &device_rebound.to_bytes()?,
    );

    let mut backup_id_rebound = envelope.clone();
    backup_id_rebound.header.context.backup_id = "backup-secondary".to_owned();
    assert_open_rejects(
        "backup id header rebinding",
        &backup_id_rebound.header.context,
        &key,
        &backup_id_rebound.to_bytes()?,
    );

    let mut version_rebound = envelope.clone();
    version_rebound.header.context.backup_version += 1;
    assert_open_rejects(
        "backup version header rebinding",
        &version_rebound.header.context,
        &key,
        &version_rebound.to_bytes()?,
    );

    let mut created_at_rebound = envelope.clone();
    created_at_rebound.header.context.created_at_unix_seconds += 1;
    assert_open_rejects(
        "created_at header rebinding",
        &created_at_rebound.header.context,
        &key,
        &created_at_rebound.to_bytes()?,
    );

    Ok(())
}

#[test]
fn restore_rejects_salt_nonce_ciphertext_and_tag_tampering() -> Result<()> {
    let (ctx, key, envelope, _bytes) = sealed_backup()?;

    let mut salt_tampered = envelope.clone();
    salt_tampered.header.salt[0] ^= 0x80;
    assert_open_rejects("salt tamper", &ctx, &key, &salt_tampered.to_bytes()?);

    let mut nonce_tampered = envelope.clone();
    nonce_tampered.header.nonce[0] ^= 0x40;
    assert_open_rejects("nonce tamper", &ctx, &key, &nonce_tampered.to_bytes()?);

    let mut ciphertext_tampered = envelope.clone();
    assert!(!ciphertext_tampered.ciphertext.is_empty());
    ciphertext_tampered.ciphertext[0] ^= 0x20;
    assert_open_rejects(
        "ciphertext tamper",
        &ctx,
        &key,
        &ciphertext_tampered.to_bytes()?,
    );

    let mut tag_tampered = envelope;
    let last = tag_tampered
        .ciphertext
        .last_mut()
        .expect("XChaCha20-Poly1305 ciphertext contains authentication tag bytes");
    *last ^= 0x10;
    assert_open_rejects("auth tag tamper", &ctx, &key, &tag_tampered.to_bytes()?);

    Ok(())
}

#[test]
fn envelope_parser_rejects_truncation_trailing_bytes_and_malformed_ciphertext_lengths() -> Result<()>
{
    let (ctx, _key, _envelope, bytes) = sealed_backup()?;

    for prefix_len in 0..bytes.len() {
        assert!(
            BackupExportEnvelope::from_bytes(&bytes[..prefix_len]).is_err(),
            "truncated envelope prefix of length {prefix_len} unexpectedly parsed"
        );
    }

    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"duplicate trailing metadata");
    assert!(BackupExportEnvelope::from_bytes(&trailing).is_err());

    let ciphertext_len_offset = ciphertext_len_offset(&ctx);
    let declared_len = u32::from_le_bytes(
        bytes[ciphertext_len_offset..ciphertext_len_offset + 4]
            .try_into()
            .expect("ciphertext length prefix is four bytes"),
    );

    let mut declared_too_short = bytes.clone();
    set_u32_le(
        &mut declared_too_short,
        ciphertext_len_offset,
        declared_len.saturating_sub(1),
    );
    assert!(BackupExportEnvelope::from_bytes(&declared_too_short).is_err());

    let mut declared_too_long = bytes;
    set_u32_le(
        &mut declared_too_long,
        ciphertext_len_offset,
        declared_len.saturating_add(1),
    );
    assert!(BackupExportEnvelope::from_bytes(&declared_too_long).is_err());

    Ok(())
}

#[test]
fn malformed_envelope_bytes_fail_closed() -> Result<()> {
    let (ctx, key, _envelope, bytes) = sealed_backup()?;

    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0x01;
    assert_open_rejects("bad envelope magic", &ctx, &key, &bad_magic);

    let mut bad_version = bytes.clone();
    bad_version[b"MPQBACKUP".len()] = 0xff;
    assert_open_rejects("bad envelope version", &ctx, &key, &bad_version);

    let mut bad_schema = bytes.clone();
    let schema_offset = b"MPQBACKUP".len() + 1;
    bad_schema[schema_offset] ^= 0x01;
    assert_open_rejects("bad backup schema", &ctx, &key, &bad_schema);

    for garbage in [
        Vec::new(),
        b"MPQBACKUP".to_vec(),
        b"not a backup".to_vec(),
        vec![0xff; 96],
    ] {
        assert_open_rejects("garbage envelope bytes", &ctx, &key, &garbage);
    }

    Ok(())
}

#[test]
fn backup_seal_rejects_records_from_other_owner_or_device() -> Result<()> {
    let ctx = context(42);
    let key = recovery_key(0x51);

    let wrong_owner = E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            "@mallory:example.org",
            DEVICE,
            E2eeSecretRecordType::RoomChainKey,
            "room/!secure:example.org/session-a",
            1,
        ),
        b"cross-owner secret".as_slice(),
    );
    assert!(seal_e2ee_backup_records(ctx.clone(), &key, &[wrong_owner]).is_err());

    let wrong_device = E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            OWNER,
            "ALICE_LAPTOP",
            E2eeSecretRecordType::RoomChainKey,
            "room/!secure:example.org/session-a",
            1,
        ),
        b"cross-device secret".as_slice(),
    );
    assert!(seal_e2ee_backup_records(ctx, &key, &[wrong_device]).is_err());

    Ok(())
}

#[test]
fn restore_adapter_is_all_or_nothing_when_backup_open_fails() -> Result<()> {
    fn restore_into_memory_store(
        expected_context: &BackupExportContext,
        recovery_key: &BackupRecoveryKey,
        envelope_bytes: &[u8],
        imported: &mut Vec<E2eeSecretRecord>,
    ) -> Result<()> {
        let records = open_e2ee_backup_records(expected_context, recovery_key, envelope_bytes)?;
        imported.extend(records);
        Ok(())
    }

    let (ctx, key, _envelope, mut bytes) = sealed_backup()?;
    let mut imported = Vec::new();

    let last = bytes
        .last_mut()
        .expect("sealed backup envelope contains ciphertext bytes");
    *last ^= 0x01;

    assert!(restore_into_memory_store(&ctx, &key, &bytes, &mut imported).is_err());
    assert!(
        imported.is_empty(),
        "failed restore must not import a prefix of the backup records"
    );

    let valid_bytes = seal_e2ee_backup_records(ctx.clone(), &key, &sample_records())?.to_bytes()?;
    restore_into_memory_store(&ctx, &key, &valid_bytes, &mut imported)?;
    assert_eq!(imported, sample_records());

    Ok(())
}

#[test]
fn recovery_key_length_and_debug_output_are_hardened() {
    assert!(BackupRecoveryKey::from_high_entropy_bytes(vec![0x11; 31]).is_err());

    let key = recovery_key(0x99);
    let debug = format!("{key:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("153"));
    assert!(!debug.contains("0x99"));
}

#[test]
fn backup_envelope_debug_does_not_expose_record_secrets() -> Result<()> {
    let (_ctx, _key, envelope, bytes) = sealed_backup()?;
    let debug = format!("{envelope:?}");
    let bytes_debug = format!("{:?}", BackupExportEnvelope::from_bytes(&bytes)?);

    for rendered in [debug, bytes_debug] {
        assert!(rendered.contains("ciphertext_len"));
        assert!(rendered.contains("<encrypted>"));
        assert!(!rendered.contains("ratchet-state-secret"));
        assert!(!rendered.contains("room-chain-key-secret"));
        assert!(!rendered.contains("trust-store-secret"));
    }

    Ok(())
}
