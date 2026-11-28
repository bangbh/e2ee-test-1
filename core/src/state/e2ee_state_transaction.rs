//! Phase 3 E2EE state persistence contract.
//!
//! This module defines the transaction boundary that production E2EE receive
//! paths should use before exposing plaintext to application code. It is a
//! storage-agnostic contract: the E2EE core defines record identity, AAD, and
//! commit/rollback ordering. Sprint 3 also provides an atomic checksummed file
//! journal for already-encrypted state records. It is not a replacement for an
//! OS keystore, database encryption, or rollback-resistant monotonic storage.

use std::{
    collections::HashSet,
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::fs::File;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const ATOMIC_STATE_BATCH_MAGIC: [u8; 8] = *b"E2EETX1\0";
const ATOMIC_STATE_BATCH_HASH_DOMAIN: &[u8] = b"matrix-vodozemac-e2ee-atomic-state-batch-sha256-v1";
const ATOMIC_STATE_BATCH_EXTENSION: &str = "e2eetx";
const ATOMIC_STATE_BATCH_HEADER_LEN: usize = 8 + 4 + 8 + 32;
const ATOMIC_STATE_BATCH_MAX_RECORDS: u32 = 4_096;
const ATOMIC_STATE_BATCH_MAX_BODY_LEN: u64 = 256 * 1024 * 1024;
const ATOMIC_STATE_FIELD_MAX_LEN: usize = 64 * 1024 * 1024;
const PRODUCTION_RECEIVE_STATE_BATCH_HASH_DOMAIN: &[u8] =
    b"matrix-vodozemac-production-receive-state-batch-sha256-v1";
static ATOMIC_STATE_BATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum E2eeStateRecordType {
    RatchetState,
    ReplayState,
    TrustState,
    RoomOutboundState,
    RoomInboundState,
    DeviceSessionState,
    PendingMessageState,
    ProductionReceiveCommitMarker,
}

impl E2eeStateRecordType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RatchetState => "ratchet-state",
            Self::ReplayState => "replay-state",
            Self::TrustState => "trust-state",
            Self::RoomOutboundState => "room-outbound-state",
            Self::RoomInboundState => "room-inbound-state",
            Self::DeviceSessionState => "device-session-state",
            Self::PendingMessageState => "pending-message-state",
            Self::ProductionReceiveCommitMarker => "production-receive-commit-marker",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct E2eeStateRecordKey {
    pub owner_user_id: String,
    pub owner_device_id: String,
    pub record_type: E2eeStateRecordType,
    pub scope: String,
    pub version: u64,
}

impl E2eeStateRecordKey {
    #[must_use]
    pub fn new(
        owner_user_id: impl Into<String>,
        owner_device_id: impl Into<String>,
        record_type: E2eeStateRecordType,
        scope: impl Into<String>,
        version: u64,
    ) -> Self {
        Self {
            owner_user_id: owner_user_id.into(),
            owner_device_id: owner_device_id.into(),
            record_type,
            scope: scope.into(),
            version,
        }
    }

    #[must_use]
    pub fn aad(&self) -> Vec<u8> {
        format!(
            "matrix-vodozemac-e2ee-state-v1|user={}|device={}|type={}|scope={}|version={}",
            self.owner_user_id,
            self.owner_device_id,
            self.record_type.as_str(),
            self.scope,
            self.version
        )
        .into_bytes()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct E2eeStateRecord {
    pub key: E2eeStateRecordKey,
    pub aad: Vec<u8>,
    pub value: Vec<u8>,
}

impl E2eeStateRecord {
    #[must_use]
    pub fn new(key: E2eeStateRecordKey, value: impl Into<Vec<u8>>) -> Self {
        let aad = key.aad();

        Self {
            key,
            aad,
            value: value.into(),
        }
    }
}

impl fmt::Debug for E2eeStateRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("E2eeStateRecord")
            .field("key", &self.key)
            .field("aad_len", &self.aad.len())
            .field(
                "value",
                &format_args!("<{} redacted bytes>", self.value.len()),
            )
            .finish()
    }
}

/// Storage-agnostic E2EE state transaction.
///
/// Production receive code should stage the ratchet/replay/trust/session state
/// records it needs, call `commit()`, and expose plaintext only after commit
/// succeeds. If commit fails, plaintext must be zeroized/redacted and returned
/// as an error instead of being delivered to application code.
pub trait E2eeStateTransaction {
    fn stage_record(&mut self, record: E2eeStateRecord) -> Result<()>;
    fn commit(&mut self) -> Result<()>;
    fn rollback(&mut self) -> Result<()>;
}

/// Test/local transaction implementation.
///
/// This type is intentionally in-memory. It proves the Phase 3 ordering
/// contract without claiming production secure storage, anti-rollback, or
/// hardware-backed persistence.
#[derive(Debug, Clone, Default)]
pub struct InMemoryE2eeStateTransaction {
    staged: Vec<E2eeStateRecord>,
    committed: Vec<E2eeStateRecord>,
    fail_commit: bool,
    closed: bool,
}

impl InMemoryE2eeStateTransaction {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new_failing_commit() -> Self {
        Self {
            fail_commit: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn staged_records(&self) -> &[E2eeStateRecord] {
        &self.staged
    }

    #[must_use]
    pub fn committed_records(&self) -> &[E2eeStateRecord] {
        &self.committed
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

impl E2eeStateTransaction for InMemoryE2eeStateTransaction {
    fn stage_record(&mut self, record: E2eeStateRecord) -> Result<()> {
        if self.closed {
            bail!("cannot stage E2EE state record after transaction is closed");
        }

        self.staged.push(record);

        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        if self.closed {
            bail!("cannot commit closed E2EE state transaction");
        }

        if self.fail_commit {
            bail!("injected E2EE state transaction commit failure");
        }

        self.committed.append(&mut self.staged);
        self.closed = true;

        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            bail!("cannot rollback closed E2EE state transaction");
        }

        self.staged.clear();
        self.closed = true;

        Ok(())
    }
}

pub enum TransactionalDecryptResult {
    CommittedPlaintext(Vec<u8>),
    Buffered,
}

impl TransactionalDecryptResult {
    #[must_use]
    pub fn is_committed_plaintext(&self) -> bool {
        matches!(self, Self::CommittedPlaintext(_))
    }

    #[must_use]
    pub fn is_buffered(&self) -> bool {
        matches!(self, Self::Buffered)
    }

    #[must_use]
    pub fn plaintext(&self) -> Option<&[u8]> {
        match self {
            Self::CommittedPlaintext(plaintext) => Some(plaintext),
            Self::Buffered => None,
        }
    }
}

impl fmt::Debug for TransactionalDecryptResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CommittedPlaintext(plaintext) => f
                .debug_tuple("CommittedPlaintext")
                .field(&format_args!(
                    "<{} redacted plaintext bytes>",
                    plaintext.len()
                ))
                .finish(),
            Self::Buffered => f.write_str("Buffered"),
        }
    }
}

/// Commit an E2EE state transaction before plaintext is released.
///
/// If the caller-supplied transaction cannot commit, the plaintext buffer is
/// zeroized before the error is returned. This helper keeps production receive
/// paths fail-closed: application code must only receive plaintext after the
/// ratchet/replay/session state has crossed its storage boundary.
pub fn commit_transaction_or_zeroize_plaintext<T: E2eeStateTransaction>(
    tx: &mut T,
    plaintext: &mut Vec<u8>,
) -> Result<()> {
    if let Err(error) = tx.commit() {
        plaintext.zeroize();
        return Err(error);
    }

    Ok(())
}

/// Zeroize every plaintext buffer in-place.
pub fn zeroize_plaintexts(plaintexts: &mut [Vec<u8>]) {
    for plaintext in plaintexts {
        plaintext.zeroize();
    }
}

/// Commit an E2EE state transaction before a batch of plaintexts is released.
///
/// If the transaction fails, every plaintext buffer in the batch is zeroized
/// before the error is returned.
pub fn commit_transaction_or_zeroize_plaintexts<T: E2eeStateTransaction>(
    tx: &mut T,
    plaintexts: &mut [Vec<u8>],
) -> Result<()> {
    if let Err(error) = tx.commit() {
        zeroize_plaintexts(plaintexts);
        return Err(error);
    }

    Ok(())
}

#[must_use]
pub fn production_receive_marker_record(
    owner_user_id: &str,
    owner_device_id: &str,
    peer_device_id: &str,
    olm_session_id: &str,
    record_type: E2eeStateRecordType,
) -> E2eeStateRecord {
    let scope = format!("peer={peer_device_id}|session={olm_session_id}");
    let key = E2eeStateRecordKey::new(owner_user_id, owner_device_id, record_type, scope, 1);

    E2eeStateRecord::new(key, b"phase3-production-receive-commit-marker-v1".to_vec())
}

pub fn stage_production_receive_commit_markers<T: E2eeStateTransaction>(
    tx: &mut T,
    owner_user_id: &str,
    owner_device_id: &str,
    peer_device_id: &str,
    olm_session_id: &str,
) -> Result<()> {
    tx.stage_record(production_receive_marker_record(
        owner_user_id,
        owner_device_id,
        peer_device_id,
        olm_session_id,
        E2eeStateRecordType::RatchetState,
    ))?;

    tx.stage_record(production_receive_marker_record(
        owner_user_id,
        owner_device_id,
        peer_device_id,
        olm_session_id,
        E2eeStateRecordType::ReplayState,
    ))?;

    tx.stage_record(production_receive_marker_record(
        owner_user_id,
        owner_device_id,
        peer_device_id,
        olm_session_id,
        E2eeStateRecordType::ProductionReceiveCommitMarker,
    ))?;

    Ok(())
}

/// Stage the actual encoded ratchet and replay state in one transaction.
///
/// The caller is responsible for passing encrypted/versioned state bytes. The
/// commit marker stores a SHA-256 binding over both canonical record AAD values
/// and ciphertext values, preventing mix-and-match across batches.
// The explicit arguments are intentional because this function defines a
// security-sensitive atomic receive-state boundary and keeps all bound
// context visible at the call site.
#[allow(clippy::too_many_arguments)]
pub fn stage_production_receive_state_batch<T: E2eeStateTransaction>(
    tx: &mut T,
    owner_user_id: &str,
    owner_device_id: &str,
    peer_device_id: &str,
    olm_session_id: &str,
    version: u64,
    ratchet_state: impl Into<Vec<u8>>,
    replay_state: impl Into<Vec<u8>>,
) -> Result<()> {
    let scope = format!("peer={peer_device_id}|session={olm_session_id}");
    let ratchet_record = E2eeStateRecord::new(
        E2eeStateRecordKey::new(
            owner_user_id,
            owner_device_id,
            E2eeStateRecordType::RatchetState,
            scope.clone(),
            version,
        ),
        ratchet_state,
    );
    let replay_record = E2eeStateRecord::new(
        E2eeStateRecordKey::new(
            owner_user_id,
            owner_device_id,
            E2eeStateRecordType::ReplayState,
            scope.clone(),
            version,
        ),
        replay_state,
    );
    let marker_value = production_receive_state_batch_digest(&ratchet_record, &replay_record);
    let marker_record = E2eeStateRecord::new(
        E2eeStateRecordKey::new(
            owner_user_id,
            owner_device_id,
            E2eeStateRecordType::ProductionReceiveCommitMarker,
            scope,
            version,
        ),
        marker_value,
    );

    tx.stage_record(ratchet_record)?;
    tx.stage_record(replay_record)?;
    tx.stage_record(marker_record)?;
    Ok(())
}

/// Verify that a committed receive batch contains exactly one ratchet record,
/// one replay record, and their matching digest-bound commit marker.
pub fn verify_production_receive_state_batch(records: &[E2eeStateRecord]) -> Result<()> {
    if records.len() != 3 {
        bail!("production receive state batch must contain exactly three records");
    }

    let ratchet = records
        .iter()
        .find(|record| record.key.record_type == E2eeStateRecordType::RatchetState)
        .ok_or_else(|| anyhow::anyhow!("production receive batch missing ratchet state"))?;
    let replay = records
        .iter()
        .find(|record| record.key.record_type == E2eeStateRecordType::ReplayState)
        .ok_or_else(|| anyhow::anyhow!("production receive batch missing replay state"))?;
    let marker = records
        .iter()
        .find(|record| record.key.record_type == E2eeStateRecordType::ProductionReceiveCommitMarker)
        .ok_or_else(|| anyhow::anyhow!("production receive batch missing commit marker"))?;

    if ratchet.key.owner_user_id != replay.key.owner_user_id
        || ratchet.key.owner_user_id != marker.key.owner_user_id
        || ratchet.key.owner_device_id != replay.key.owner_device_id
        || ratchet.key.owner_device_id != marker.key.owner_device_id
        || ratchet.key.scope != replay.key.scope
        || ratchet.key.scope != marker.key.scope
        || ratchet.key.version != replay.key.version
        || ratchet.key.version != marker.key.version
    {
        bail!("production receive state batch record identities do not match");
    }

    let expected = production_receive_state_batch_digest(ratchet, replay);
    if marker.value.as_slice() != expected.as_slice() {
        bail!("production receive state batch commit marker digest mismatch");
    }

    Ok(())
}

fn production_receive_state_batch_digest(
    ratchet: &E2eeStateRecord,
    replay: &E2eeStateRecord,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(PRODUCTION_RECEIVE_STATE_BATCH_HASH_DOMAIN);
    append_state_digest_field(&mut hasher, &ratchet.aad);
    append_state_digest_field(&mut hasher, &ratchet.value);
    append_state_digest_field(&mut hasher, &replay.aad);
    append_state_digest_field(&mut hasher, &replay.value);
    hasher.finalize().to_vec()
}

fn append_state_digest_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

/// One durably published all-or-nothing state batch.
#[derive(Clone)]
pub struct AtomicE2eeStateBatch {
    pub transaction_id: String,
    pub records: Vec<E2eeStateRecord>,
}

impl fmt::Debug for AtomicE2eeStateBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicE2eeStateBatch")
            .field("transaction_id", &self.transaction_id)
            .field("record_count", &self.records.len())
            .finish()
    }
}

/// Crash-consistent journal for state records that are already encrypted by the
/// host integration.
///
/// Every transaction is encoded into one checksummed immutable batch file. The
/// file is written and fsynced under a temporary name, then atomically renamed
/// into the journal directory. Readers ignore temporary files and reject any
/// published batch whose length, checksum, AAD, or record encoding is invalid.
#[derive(Debug, Clone)]
pub struct AtomicFileE2eeStateStore {
    root: PathBuf,
    journal_dir: PathBuf,
}

impl AtomicFileE2eeStateStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let journal_dir = root.join("transactions");
        fs::create_dir_all(&journal_dir).with_context(|| {
            format!(
                "Unable to create atomic E2EE state journal directory: {}",
                journal_dir.display()
            )
        })?;

        Ok(Self { root, journal_dir })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn journal_directory(&self) -> &Path {
        &self.journal_dir
    }

    #[must_use = "AtomicFileE2eeStateTransaction must be committed or rolled back"]
    pub fn begin_transaction(&self) -> AtomicFileE2eeStateTransaction {
        AtomicFileE2eeStateTransaction {
            journal_dir: self.journal_dir.clone(),
            staged: Vec::new(),
            closed: false,
            fail_before_publish: false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use = "AtomicFileE2eeStateTransaction must be committed or rolled back"]
    pub fn begin_failing_transaction_for_test(&self) -> AtomicFileE2eeStateTransaction {
        AtomicFileE2eeStateTransaction {
            journal_dir: self.journal_dir.clone(),
            staged: Vec::new(),
            closed: false,
            fail_before_publish: true,
        }
    }

    pub fn load_committed_batches(&self) -> Result<Vec<AtomicE2eeStateBatch>> {
        let mut paths = Vec::new();

        for entry in fs::read_dir(&self.journal_dir).with_context(|| {
            format!(
                "Unable to enumerate atomic E2EE state journal: {}",
                self.journal_dir.display()
            )
        })? {
            let path = entry?.path();

            if path.extension().and_then(|value| value.to_str())
                == Some(ATOMIC_STATE_BATCH_EXTENSION)
            {
                paths.push(path);
            }
        }

        paths.sort();
        let mut batches = Vec::with_capacity(paths.len());

        for path in paths {
            let metadata = fs::metadata(&path).with_context(|| {
                format!(
                    "Unable to inspect atomic E2EE state batch: {}",
                    path.display()
                )
            })?;
            let max_batch_len =
                ATOMIC_STATE_BATCH_HEADER_LEN as u64 + ATOMIC_STATE_BATCH_MAX_BODY_LEN;
            if metadata.len() > max_batch_len {
                bail!(
                    "Atomic E2EE state batch exceeds maximum supported size: {}",
                    path.display()
                );
            }
            let bytes = fs::read(&path).with_context(|| {
                format!("Unable to read atomic E2EE state batch: {}", path.display())
            })?;
            let records = decode_atomic_state_batch(&bytes).with_context(|| {
                format!(
                    "Invalid published E2EE state batch; refusing partial/corrupt state: {}",
                    path.display()
                )
            })?;
            let transaction_id = path
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or("unknown")
                .to_owned();

            batches.push(AtomicE2eeStateBatch {
                transaction_id,
                records,
            });
        }

        Ok(batches)
    }

    pub fn load_committed_records(&self) -> Result<Vec<E2eeStateRecord>> {
        let mut records = Vec::new();

        for batch in self.load_committed_batches()? {
            records.extend(batch.records);
        }

        Ok(records)
    }

    pub fn committed_transaction_count(&self) -> Result<usize> {
        Ok(self.load_committed_batches()?.len())
    }
}

#[must_use = "AtomicFileE2eeStateTransaction must be committed or rolled back"]
pub struct AtomicFileE2eeStateTransaction {
    journal_dir: PathBuf,
    staged: Vec<E2eeStateRecord>,
    closed: bool,
    fail_before_publish: bool,
}

impl fmt::Debug for AtomicFileE2eeStateTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicFileE2eeStateTransaction")
            .field("journal_dir", &self.journal_dir)
            .field("staged_record_count", &self.staged.len())
            .field("closed", &self.closed)
            .finish()
    }
}

impl AtomicFileE2eeStateTransaction {
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        self.staged.len()
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn zeroize_staged(&mut self) {
        for record in &mut self.staged {
            record.value.zeroize();
        }
        self.staged.clear();
    }
}

impl E2eeStateTransaction for AtomicFileE2eeStateTransaction {
    fn stage_record(&mut self, record: E2eeStateRecord) -> Result<()> {
        if self.closed {
            bail!("cannot stage E2EE state record after transaction is closed");
        }

        if record.aad != record.key.aad() {
            bail!("E2EE state record AAD does not match its canonical key-derived AAD");
        }

        if self
            .staged
            .iter()
            .any(|existing| existing.key == record.key)
        {
            bail!("duplicate E2EE state record key in one atomic transaction");
        }

        self.staged.push(record);
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        if self.closed {
            bail!("cannot commit closed E2EE state transaction");
        }

        if self.fail_before_publish {
            bail!("injected atomic E2EE state commit failure before publish");
        }
        if self.staged.is_empty() {
            bail!("cannot commit an empty atomic E2EE state transaction");
        }

        publish_atomic_state_batch(&self.journal_dir, &self.staged)?;
        self.zeroize_staged();
        self.closed = true;
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            bail!("cannot rollback closed E2EE state transaction");
        }

        self.zeroize_staged();
        self.closed = true;
        Ok(())
    }
}

impl Drop for AtomicFileE2eeStateTransaction {
    fn drop(&mut self) {
        if !self.closed {
            self.zeroize_staged();
        }
    }
}

fn publish_atomic_state_batch(journal_dir: &Path, records: &[E2eeStateRecord]) -> Result<PathBuf> {
    fs::create_dir_all(journal_dir).with_context(|| {
        format!(
            "Unable to create atomic E2EE state journal directory: {}",
            journal_dir.display()
        )
    })?;

    let bytes = encode_atomic_state_batch(records)?;
    let (tmp_path, final_path) = unique_atomic_state_batch_paths(journal_dir);
    let result = (|| -> Result<()> {
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| {
                    format!(
                        "Unable to create atomic E2EE state temp batch: {}",
                        tmp_path.display()
                    )
                })?;
            file.write_all(&bytes).with_context(|| {
                format!(
                    "Unable to write atomic E2EE state temp batch: {}",
                    tmp_path.display()
                )
            })?;
            file.sync_all().with_context(|| {
                format!(
                    "Unable to fsync atomic E2EE state temp batch: {}",
                    tmp_path.display()
                )
            })?;
        }

        fs::rename(&tmp_path, &final_path).with_context(|| {
            format!(
                "Unable to atomically publish E2EE state batch {} -> {}",
                tmp_path.display(),
                final_path.display()
            )
        })?;
        sync_atomic_state_directory(journal_dir)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    result?;
    Ok(final_path)
}

fn encode_atomic_state_batch(records: &[E2eeStateRecord]) -> Result<Vec<u8>> {
    let record_count = u32::try_from(records.len())
        .map_err(|_| anyhow::anyhow!("Too many E2EE state records in one transaction"))?;
    if record_count == 0 {
        bail!("cannot encode an empty atomic E2EE state transaction");
    }
    if record_count > ATOMIC_STATE_BATCH_MAX_RECORDS {
        bail!("Atomic E2EE state transaction exceeds maximum record count");
    }
    let mut body = Vec::new();

    for record in records {
        if record.aad != record.key.aad() {
            bail!("E2EE state record AAD does not match canonical AAD");
        }

        append_atomic_string(&mut body, &record.key.owner_user_id)?;
        append_atomic_string(&mut body, &record.key.owner_device_id)?;
        body.push(record_type_tag(record.key.record_type));
        append_atomic_string(&mut body, &record.key.scope)?;
        body.extend_from_slice(&record.key.version.to_le_bytes());
        append_atomic_bytes(&mut body, &record.value)?;
    }

    let body_len = u64::try_from(body.len())
        .map_err(|_| anyhow::anyhow!("Atomic E2EE state batch is too large"))?;
    if body_len > ATOMIC_STATE_BATCH_MAX_BODY_LEN {
        bail!("Atomic E2EE state batch exceeds maximum supported size");
    }
    let checksum = atomic_state_batch_checksum(record_count, body_len, &body);
    let mut output = Vec::with_capacity(8 + 4 + 8 + 32 + body.len());
    output.extend_from_slice(&ATOMIC_STATE_BATCH_MAGIC);
    output.extend_from_slice(&record_count.to_le_bytes());
    output.extend_from_slice(&body_len.to_le_bytes());
    output.extend_from_slice(&checksum);
    output.extend_from_slice(&body);
    Ok(output)
}

fn decode_atomic_state_batch(bytes: &[u8]) -> Result<Vec<E2eeStateRecord>> {
    if bytes.len() < ATOMIC_STATE_BATCH_HEADER_LEN {
        bail!("truncated atomic E2EE state batch header");
    }

    if bytes.get(..ATOMIC_STATE_BATCH_MAGIC.len()) != Some(&ATOMIC_STATE_BATCH_MAGIC[..]) {
        bail!("unsupported atomic E2EE state batch magic/version");
    }

    let record_count = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .expect("atomic batch record count slice checked"),
    );
    let body_len = u64::from_le_bytes(
        bytes[12..20]
            .try_into()
            .expect("atomic batch body length slice checked"),
    );
    if record_count == 0 {
        bail!("atomic E2EE state batch cannot be empty");
    }
    if record_count > ATOMIC_STATE_BATCH_MAX_RECORDS {
        bail!("atomic E2EE state batch exceeds maximum record count");
    }
    if body_len > ATOMIC_STATE_BATCH_MAX_BODY_LEN {
        bail!("atomic E2EE state batch exceeds maximum supported size");
    }
    let body_len_usize = usize::try_from(body_len)
        .map_err(|_| anyhow::anyhow!("Atomic state body length does not fit usize"))?;
    let expected_len = ATOMIC_STATE_BATCH_HEADER_LEN
        .checked_add(body_len_usize)
        .ok_or_else(|| anyhow::anyhow!("Atomic state batch length overflow"))?;

    if bytes.len() != expected_len {
        bail!("atomic E2EE state batch length mismatch");
    }

    let expected_checksum: [u8; 32] = bytes[20..52]
        .try_into()
        .expect("atomic batch checksum slice checked");
    let body = &bytes[ATOMIC_STATE_BATCH_HEADER_LEN..];
    let actual_checksum = atomic_state_batch_checksum(record_count, body_len, body);

    if expected_checksum != actual_checksum {
        bail!("atomic E2EE state batch checksum mismatch");
    }

    let mut cursor = AtomicStateCursor::new(body);
    let mut records = Vec::with_capacity(record_count as usize);
    let mut keys = HashSet::with_capacity(record_count as usize);

    for _ in 0..record_count {
        let owner_user_id = cursor.read_string()?;
        let owner_device_id = cursor.read_string()?;
        let record_type = record_type_from_tag(cursor.read_u8()?)?;
        let scope = cursor.read_string()?;
        let version = cursor.read_u64()?;
        let value = cursor.read_bytes()?.to_vec();
        let key =
            E2eeStateRecordKey::new(owner_user_id, owner_device_id, record_type, scope, version);
        if !keys.insert(key.clone()) {
            bail!("atomic E2EE state batch contains duplicate record keys");
        }
        records.push(E2eeStateRecord::new(key, value));
    }

    if !cursor.is_finished() {
        bail!("atomic E2EE state batch contains trailing bytes");
    }

    Ok(records)
}

fn atomic_state_batch_checksum(record_count: u32, body_len: u64, body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ATOMIC_STATE_BATCH_HASH_DOMAIN);
    hasher.update(record_count.to_le_bytes());
    hasher.update(body_len.to_le_bytes());
    hasher.update(body);
    hasher.finalize().into()
}

fn append_atomic_string(out: &mut Vec<u8>, value: &str) -> Result<()> {
    append_atomic_bytes(out, value.as_bytes())
}

fn append_atomic_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    if value.len() > ATOMIC_STATE_FIELD_MAX_LEN {
        bail!("Atomic E2EE state field exceeds maximum supported size");
    }
    let len = u32::try_from(value.len())
        .map_err(|_| anyhow::anyhow!("Atomic E2EE state field is too large"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn record_type_tag(record_type: E2eeStateRecordType) -> u8 {
    match record_type {
        E2eeStateRecordType::RatchetState => 1,
        E2eeStateRecordType::ReplayState => 2,
        E2eeStateRecordType::TrustState => 3,
        E2eeStateRecordType::RoomOutboundState => 4,
        E2eeStateRecordType::RoomInboundState => 5,
        E2eeStateRecordType::DeviceSessionState => 6,
        E2eeStateRecordType::PendingMessageState => 7,
        E2eeStateRecordType::ProductionReceiveCommitMarker => 8,
    }
}

fn record_type_from_tag(tag: u8) -> Result<E2eeStateRecordType> {
    match tag {
        1 => Ok(E2eeStateRecordType::RatchetState),
        2 => Ok(E2eeStateRecordType::ReplayState),
        3 => Ok(E2eeStateRecordType::TrustState),
        4 => Ok(E2eeStateRecordType::RoomOutboundState),
        5 => Ok(E2eeStateRecordType::RoomInboundState),
        6 => Ok(E2eeStateRecordType::DeviceSessionState),
        7 => Ok(E2eeStateRecordType::PendingMessageState),
        8 => Ok(E2eeStateRecordType::ProductionReceiveCommitMarker),
        _ => bail!("unsupported E2EE state record type tag: {tag}"),
    }
}

struct AtomicStateCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> AtomicStateCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        if self.offset >= self.bytes.len() {
            bail!("truncated atomic E2EE state record type");
        }

        let value = self.bytes[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn read_u64(&mut self) -> Result<u64> {
        let end = self
            .offset
            .checked_add(8)
            .ok_or_else(|| anyhow::anyhow!("atomic E2EE state version length overflow"))?;
        if end > self.bytes.len() {
            bail!("truncated atomic E2EE state record version");
        }

        let value = u64::from_le_bytes(
            self.bytes[self.offset..end]
                .try_into()
                .expect("atomic state version slice checked"),
        );
        self.offset = end;
        Ok(value)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let length_end = self
            .offset
            .checked_add(4)
            .ok_or_else(|| anyhow::anyhow!("atomic E2EE state field length overflow"))?;
        if length_end > self.bytes.len() {
            bail!("truncated atomic E2EE state field length");
        }

        let len = u32::from_le_bytes(
            self.bytes[self.offset..length_end]
                .try_into()
                .expect("atomic state field length slice checked"),
        ) as usize;
        self.offset = length_end;
        if len > ATOMIC_STATE_FIELD_MAX_LEN {
            bail!("atomic E2EE state field exceeds maximum supported size");
        }
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("atomic E2EE state field length overflow"))?;

        if end > self.bytes.len() {
            bail!("truncated atomic E2EE state field");
        }

        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn read_string(&mut self) -> Result<String> {
        String::from_utf8(self.read_bytes()?.to_vec())
            .map_err(|_| anyhow::anyhow!("invalid UTF-8 in atomic E2EE state record key"))
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

fn unique_atomic_state_batch_paths(journal_dir: &Path) -> (PathBuf, PathBuf) {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = ATOMIC_STATE_BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stem = format!("{nanos:032x}-{pid:08x}-{counter:016x}");

    (
        journal_dir.join(format!(".{stem}.tmp")),
        journal_dir.join(format!("{stem}.{ATOMIC_STATE_BATCH_EXTENSION}")),
    )
}

#[cfg(unix)]
fn sync_atomic_state_directory(path: &Path) -> Result<()> {
    let dir = File::open(path).with_context(|| {
        format!(
            "Unable to open atomic E2EE state journal directory for fsync: {}",
            path.display()
        )
    })?;
    dir.sync_all().with_context(|| {
        format!(
            "Unable to fsync atomic E2EE state journal directory: {}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_atomic_state_directory(_path: &Path) -> Result<()> {
    // std does not expose portable directory fsync on Windows. The batch file
    // itself is fsynced and published by same-directory atomic rename. A native
    // Windows production backend should additionally FlushFileBuffers on a
    // directory handle or use a transactional database/WAL.
    Ok(())
}

#[cfg(test)]
mod sprint3_atomic_file_tests {
    use super::*;

    fn unique_root(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("safe-e2ee-{prefix}-{}-{nanos}", std::process::id()))
    }

    fn sample_record() -> E2eeStateRecord {
        let key = E2eeStateRecordKey::new(
            "@alice:example.org",
            "ALICE_DEVICE",
            E2eeStateRecordType::RatchetState,
            "peer=BOB_DEVICE|session=s1",
            1,
        );
        E2eeStateRecord::new(key, b"encrypted-ratchet-state".to_vec())
    }

    #[test]
    fn empty_atomic_transaction_is_rejected() {
        let root = unique_root("atomic-empty");
        let store = AtomicFileE2eeStateStore::open(&root).unwrap();
        let mut tx = store.begin_transaction();

        assert!(tx.commit().is_err());
        assert_eq!(store.committed_transaction_count().unwrap(), 0);
        tx.rollback().unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn injected_failure_before_publish_leaves_no_visible_batch() {
        let root = unique_root("atomic-failure");
        let store = AtomicFileE2eeStateStore::open(&root).unwrap();
        let mut tx = store.begin_failing_transaction_for_test();
        tx.stage_record(sample_record()).unwrap();

        assert!(tx.commit().is_err());
        assert_eq!(store.committed_transaction_count().unwrap(), 0);
        assert_eq!(tx.staged_record_count(), 1);

        tx.rollback().unwrap();
        let _ = fs::remove_dir_all(root);
    }
}
