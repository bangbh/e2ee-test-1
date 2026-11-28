use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::fs::File;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::ec_pq_epoch_envelope::EcPqEpochEnvelope;
use crate::room_key_distribution::EncryptedRoomKeyForDevice;

const REPLAY_INITIAL_HYBRID_ENVELOPE_HASH_DOMAIN: &[u8] =
    b"safemeet-core-replay-initial-olm-mlkem-envelope-hash-v2";
// Historical compatibility identifier retained for already-persisted EC-PQ epoch
// replay records. The text is not the current public protocol name.
const REPLAY_EC_PQ_EPOCH_SESSION_ID_HASH_DOMAIN: &[u8] =
    b"matrix-vodozemac-replay-triple-envelope-session-id-hash-v1";
const REPLAY_ROOM_KEY_EVENT_HASH_DOMAIN: &[u8] = b"matrix-vodozemac-replay-room-key-event-hash-v1";
const REPLAY_SEGMENT_HASH_DOMAIN: &[u8] = b"matrix-vodozemac-replay-segment-sha256-v1";
const REPLAY_SEGMENT_MAGIC: [u8; 8] = *b"RPLSEG1\0";
const REPLAY_SEGMENT_EXTENSION: &str = "rpl";
const REPLAY_SEGMENT_HEADER_LEN: usize = 8 + 4 + 8 + 32;
const REPLAY_SEGMENT_MAX_ENTRIES: u32 = 1_000_000;
const REPLAY_SEGMENT_MAX_BODY_LEN: u64 = 256 * 1024 * 1024;
const REPLAY_LOCK_STALE_AFTER: Duration = Duration::from_secs(300);
const REPLAY_LOCK_WAIT: Duration = Duration::from_millis(10);
const REPLAY_LOCK_MAX_ATTEMPTS: usize = 500;
static REPLAY_SEGMENT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Client-side replay protection backed by an append-only, checksummed journal.
///
/// Storage layout:
/// - `replay_seen.log`: optional legacy full-set snapshot (read-only compatibility)
/// - `replay_seen.log.segments/*.rpl`: immutable atomic commit segments
///
/// Each transaction writes only its newly staged replay keys. The segment is
/// fsynced and atomically renamed into place before the in-memory index changes.
/// Reload unions the compacted snapshot with every valid segment. A truncated or
/// checksum-invalid segment fails closed instead of silently forgetting replays.
///
/// `compact()` publishes one full-set segment and only then removes older
/// segments. A crash before cleanup is harmless because reload unions all valid
/// sources.
pub struct ReplayProtectionState {
    owner: String,
    path: PathBuf,
    segment_dir: PathBuf,
    seen: HashSet<String>,
    segment_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCompactionReport {
    pub entry_count: usize,
    pub removed_segments: usize,
}

/// Staged replay-state update.
///
/// Use this for inbound decrypt flows:
///
/// 1. `state.reject_if_seen_*(...)`
/// 2. authenticate/decrypt the message
/// 3. `let mut tx = state.begin_transaction();`
/// 4. `tx.stage_*(...)`
/// 5. `tx.commit()`
/// 6. only then expose plaintext to the caller
///
/// If authentication/decryption fails, do not commit. Dropping the transaction
/// leaves replay state unchanged.
#[must_use = "ReplayProtectionTransaction must be committed to persist staged replay keys"]
pub struct ReplayProtectionTransaction<'a> {
    state: &'a mut ReplayProtectionState,
    staged: HashSet<String>,
}

impl ReplayProtectionState {
    pub fn load(owner: &str) -> Result<Self> {
        let dir = PathBuf::from("test_key_material").join(owner);

        fs::create_dir_all(&dir)
            .with_context(|| format!("Unable to create replay directory for {owner}"))?;

        let path = dir.join("replay_seen.log");

        Self::load_from_path(owner, path)
    }

    pub fn load_from_path(owner: &str, path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Unable to create replay directory: {}", parent.display())
            })?;
        }

        let segment_dir = segment_directory_for(&path);
        let (seen, segment_count) = load_replay_disk_state(&path, &segment_dir)?;

        Ok(Self {
            owner: owner.to_owned(),
            path,
            segment_dir,
            seen,
            segment_count,
        })
    }

    /// Start a staged replay-state transaction.
    ///
    /// The transaction stores only its delta. Starting a transaction is O(1)
    /// with respect to the number of previously seen messages.
    pub fn begin_transaction(&mut self) -> ReplayProtectionTransaction<'_> {
        ReplayProtectionTransaction {
            state: self,
            staged: HashSet::new(),
        }
    }

    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.seen.len()
    }

    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segment_count
    }

    /// Compact all replay deltas into one immutable full-set segment.
    ///
    /// The replacement segment is durably published before old segments are
    /// deleted. A crash during cleanup can therefore leave duplicates, but it
    /// cannot make a previously committed replay disappear. This avoids relying
    /// on destination-replacing rename semantics that differ across platforms.
    pub fn compact(&mut self) -> Result<ReplayCompactionReport> {
        let _lock = ReplayCommitLock::acquire(&lock_path_for(&self.path))?;
        let (disk_seen, _segment_count) = load_replay_disk_state(&self.path, &self.segment_dir)?;
        let compacted_segment = if disk_seen.is_empty() {
            None
        } else {
            Some(write_replay_segment_atomic(&self.segment_dir, &disk_seen)?)
        };
        let removed_segments =
            remove_replay_segments_except(&self.segment_dir, compacted_segment.as_deref())?;

        self.seen = disk_seen;
        self.segment_count = if compacted_segment.is_some() { 1 } else { 0 };

        Ok(ReplayCompactionReport {
            entry_count: self.seen.len(),
            removed_segments,
        })
    }

    pub fn compact_if_needed(
        &mut self,
        max_segments: usize,
    ) -> Result<Option<ReplayCompactionReport>> {
        if self.segment_count < max_segments {
            return Ok(None);
        }

        self.compact().map(Some)
    }

    /// Check replay for an initial hybrid Olm/SafeMeet Olm-ML-KEM Session Binding message.
    ///
    /// Call before opening the initial payload.
    pub fn reject_if_seen_initial_hybrid_setup(
        &self,
        peer_device_id: &str,
        hybrid_envelope_bytes: &[u8],
    ) -> Result<()> {
        let key =
            initial_hybrid_setup_replay_key(&self.owner, peer_device_id, hybrid_envelope_bytes);

        reject_if_key_seen(
            &self.seen,
            &key,
            "Replay detected: initial SafeMeet Olm-ML-KEM binding message was already processed",
        )
    }

    /// Convenience API: record an initial SafeMeet Olm-ML-KEM binding message durably.
    ///
    /// Prefer the staged transaction API in production inbound flows so replay
    /// state is committed only after the associated authentication/decryption
    /// succeeds.
    pub fn record_initial_hybrid_setup(
        &mut self,
        peer_device_id: &str,
        hybrid_envelope_bytes: &[u8],
    ) -> Result<()> {
        let key =
            initial_hybrid_setup_replay_key(&self.owner, peer_device_id, hybrid_envelope_bytes);

        self.record_key_durable(key)
    }

    /// Check replay for a EcPqEpochEnvelope.
    ///
    /// Call after parsing the envelope but before attempting to decrypt or
    /// buffer it.
    pub fn reject_if_seen_ec_pq_epoch_envelope(
        &self,
        peer_device_id: &str,
        hybrid_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<()> {
        let key = ec_pq_epoch_envelope_replay_key(
            &self.owner,
            peer_device_id,
            hybrid_session_id,
            envelope,
        );

        if self.seen.contains(&key) {
            bail!(
                "Replay detected: envelope already processed. epoch={}, message_number={}, epoch_message_index={}",
                envelope.epoch_id,
                envelope.message_number,
                envelope.epoch_message_index,
            );
        }

        Ok(())
    }

    /// Convenience API: record a ratchet envelope durably.
    ///
    /// Call this only after AEAD authentication succeeds. For production flows,
    /// prefer the staged transaction API and commit before exposing plaintext.
    pub fn record_ec_pq_epoch_envelope(
        &mut self,
        peer_device_id: &str,
        hybrid_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<()> {
        let key = ec_pq_epoch_envelope_replay_key(
            &self.owner,
            peer_device_id,
            hybrid_session_id,
            envelope,
        );

        self.record_key_durable(key)
    }

    pub fn has_seen_ec_pq_epoch_envelope(
        &self,
        peer_device_id: &str,
        hybrid_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> bool {
        let key = ec_pq_epoch_envelope_replay_key(
            &self.owner,
            peer_device_id,
            hybrid_session_id,
            envelope,
        );

        self.seen.contains(&key)
    }

    /// Check replay for an encrypted room-key to-device event.
    ///
    /// A replayed room-key event can reset a room inbound session if an app
    /// accepts it as a fresh key share. Production callers should check and
    /// record this event before installing the returned `RoomInboundSession`.
    pub fn reject_if_seen_room_key_event(
        &self,
        encrypted: &EncryptedRoomKeyForDevice,
    ) -> Result<()> {
        let key = room_key_event_replay_key(&self.owner, encrypted);

        reject_if_key_seen(
            &self.seen,
            &key,
            "Replay detected: encrypted room-key event was already processed",
        )
    }

    /// Record an encrypted room-key event durably.
    ///
    /// Call this only after recipient binding and transport authentication
    /// succeed. For the production open path, prefer
    /// `ProductionE2eeContext::open_room_key_from_device_replay_protected`,
    /// which records before returning an installable room session.
    pub fn record_room_key_event(&mut self, encrypted: &EncryptedRoomKeyForDevice) -> Result<()> {
        let key = room_key_event_replay_key(&self.owner, encrypted);

        self.record_key_durable(key)
    }

    pub fn has_seen_room_key_event(&self, encrypted: &EncryptedRoomKeyForDevice) -> bool {
        let key = room_key_event_replay_key(&self.owner, encrypted);

        self.seen.contains(&key)
    }

    fn record_key_durable(&mut self, key: String) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.stage_key(key)?;
        tx.commit()
    }

    fn commit_staged_keys(&mut self, staged: HashSet<String>) -> Result<()> {
        if staged.is_empty() {
            return Ok(());
        }

        let _lock = ReplayCommitLock::acquire(&lock_path_for(&self.path))?;
        let (mut disk_seen, segment_count) = load_replay_disk_state(&self.path, &self.segment_dir)?;

        if staged.iter().any(|key| disk_seen.contains(key)) {
            bail!("Replay key already recorded by another transaction");
        }

        write_replay_segment_atomic(&self.segment_dir, &staged)?;
        disk_seen.extend(staged);

        self.seen = disk_seen;
        self.segment_count = segment_count + 1;

        Ok(())
    }
}

impl<'a> ReplayProtectionTransaction<'a> {
    /// Check replay against the committed state plus this transaction's delta.
    pub fn reject_if_seen_initial_hybrid_setup(
        &self,
        peer_device_id: &str,
        hybrid_envelope_bytes: &[u8],
    ) -> Result<()> {
        let key = initial_hybrid_setup_replay_key(
            &self.state.owner,
            peer_device_id,
            hybrid_envelope_bytes,
        );

        if self.contains_key(&key) {
            bail!("Replay detected: initial SafeMeet Olm-ML-KEM binding message was already processed");
        }

        Ok(())
    }

    /// Stage an initial hybrid setup replay key without mutating durable state.
    pub fn stage_initial_hybrid_setup(
        &mut self,
        peer_device_id: &str,
        hybrid_envelope_bytes: &[u8],
    ) -> Result<()> {
        let key = initial_hybrid_setup_replay_key(
            &self.state.owner,
            peer_device_id,
            hybrid_envelope_bytes,
        );

        self.stage_key(key)
    }

    /// Check replay against the committed state plus this transaction's delta.
    pub fn reject_if_seen_ec_pq_epoch_envelope(
        &self,
        peer_device_id: &str,
        hybrid_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<()> {
        let key = ec_pq_epoch_envelope_replay_key(
            &self.state.owner,
            peer_device_id,
            hybrid_session_id,
            envelope,
        );

        if self.contains_key(&key) {
            bail!(
                "Replay detected: envelope already processed. epoch={}, message_number={}, epoch_message_index={}",
                envelope.epoch_id,
                envelope.message_number,
                envelope.epoch_message_index,
            );
        }

        Ok(())
    }

    /// Stage a ratchet-envelope replay key without mutating durable state.
    pub fn stage_ec_pq_epoch_envelope(
        &mut self,
        peer_device_id: &str,
        hybrid_session_id: &str,
        envelope: &EcPqEpochEnvelope,
    ) -> Result<()> {
        let key = ec_pq_epoch_envelope_replay_key(
            &self.state.owner,
            peer_device_id,
            hybrid_session_id,
            envelope,
        );

        self.stage_key(key)
    }

    /// Check room-key-event replay against the staged transaction view.
    pub fn reject_if_seen_room_key_event(
        &self,
        encrypted: &EncryptedRoomKeyForDevice,
    ) -> Result<()> {
        let key = room_key_event_replay_key(&self.state.owner, encrypted);

        if self.contains_key(&key) {
            bail!("Replay detected: encrypted room-key event was already processed");
        }

        Ok(())
    }

    /// Stage a room-key-event replay key without mutating durable state.
    pub fn stage_room_key_event(&mut self, encrypted: &EncryptedRoomKeyForDevice) -> Result<()> {
        let key = room_key_event_replay_key(&self.state.owner, encrypted);

        self.stage_key(key)
    }

    #[must_use]
    pub fn staged_key_count(&self) -> usize {
        self.staged.len()
    }

    /// Persist the delta as one immutable atomic segment and update memory only
    /// after the durable publication succeeds.
    pub fn commit(self) -> Result<()> {
        self.state.commit_staged_keys(self.staged)
    }

    fn contains_key(&self, key: &str) -> bool {
        self.state.seen.contains(key) || self.staged.contains(key)
    }

    fn stage_key(&mut self, key: String) -> Result<()> {
        if key.contains('\r') || key.contains('\n') {
            bail!("Replay key contains an invalid line separator");
        }

        if self.contains_key(&key) {
            bail!("Replay key already recorded");
        }

        self.staged.insert(key);

        Ok(())
    }
}

fn reject_if_key_seen(seen: &HashSet<String>, key: &str, error: &str) -> Result<()> {
    if seen.contains(key) {
        bail!(error.to_owned());
    }

    Ok(())
}

fn initial_hybrid_setup_replay_key(
    owner: &str,
    peer_device_id: &str,
    hybrid_envelope_bytes: &[u8],
) -> String {
    format!(
        "initial-olm-mlkem-v2|owner={}|peer={}|hybrid_envelope_hash={}",
        owner,
        peer_device_id,
        initial_hybrid_envelope_hash(hybrid_envelope_bytes),
    )
}

fn ec_pq_epoch_envelope_replay_key(
    owner: &str,
    peer_device_id: &str,
    hybrid_session_id: &str,
    envelope: &EcPqEpochEnvelope,
) -> String {
    // Keep the persisted replay-key prefix stable across the terminology-only
    // EC-PQ ratchet rename. New initial-session replay records use the new v2 namespace.
    format!(
        "triple-envelope-v1|owner={}|peer={}|session={}|epoch={}|message_number={}|epoch_message_index={}",
        owner,
        peer_device_id,
        ec_pq_epoch_session_id_hash(hybrid_session_id),
        envelope.epoch_id,
        envelope.message_number,
        envelope.epoch_message_index,
    )
}

fn room_key_event_replay_key(owner: &str, encrypted: &EncryptedRoomKeyForDevice) -> String {
    format!(
        "room-key-event-v1|owner={}|event_hash={}",
        owner,
        room_key_event_hash(encrypted),
    )
}

fn room_key_event_hash(encrypted: &EncryptedRoomKeyForDevice) -> String {
    let mut hasher = Sha256::new();

    hasher.update(REPLAY_ROOM_KEY_EVENT_HASH_DOMAIN);
    append_hash_bytes(&mut hasher, encrypted.sender_user_id.as_bytes());
    append_hash_bytes(&mut hasher, encrypted.sender_device_id.as_bytes());
    append_hash_bytes(&mut hasher, encrypted.recipient_user_id.as_bytes());
    append_hash_bytes(&mut hasher, encrypted.recipient_device_id.as_bytes());
    append_hash_bytes(&mut hasher, encrypted.room_id.as_bytes());
    append_hash_bytes(&mut hasher, encrypted.session_id.as_bytes());
    append_hash_bytes(&mut hasher, &encrypted.ciphertext);

    let digest = hasher.finalize();

    hex(&digest)
}

fn load_replay_disk_state(path: &Path, segment_dir: &Path) -> Result<(HashSet<String>, usize)> {
    let mut seen = HashSet::new();

    if path.exists() {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Unable to read replay snapshot: {}", path.display()))?;

        for line in content.lines() {
            let line = line.trim();

            if line.is_empty() {
                continue;
            }

            if line.contains('\r') || line.contains('\n') {
                bail!("Replay snapshot contains an invalid line separator");
            }

            seen.insert(line.to_owned());
        }
    }

    let mut segment_paths = Vec::new();

    if segment_dir.exists() {
        for entry in fs::read_dir(segment_dir).with_context(|| {
            format!(
                "Unable to enumerate replay segment directory: {}",
                segment_dir.display()
            )
        })? {
            let entry = entry.with_context(|| {
                format!(
                    "Unable to read replay segment directory entry: {}",
                    segment_dir.display()
                )
            })?;
            let path = entry.path();

            if path.extension().and_then(|value| value.to_str()) == Some(REPLAY_SEGMENT_EXTENSION) {
                segment_paths.push(path);
            }
        }
    }

    segment_paths.sort();

    for segment_path in &segment_paths {
        let metadata = fs::metadata(segment_path).with_context(|| {
            format!(
                "Unable to inspect replay segment: {}",
                segment_path.display()
            )
        })?;
        let max_segment_len = REPLAY_SEGMENT_HEADER_LEN as u64 + REPLAY_SEGMENT_MAX_BODY_LEN;
        if metadata.len() > max_segment_len {
            bail!(
                "Replay segment exceeds maximum supported size: {}",
                segment_path.display()
            );
        }
        let bytes = fs::read(segment_path).with_context(|| {
            format!("Unable to read replay segment: {}", segment_path.display())
        })?;
        let entries = decode_replay_segment(&bytes).with_context(|| {
            format!(
                "Invalid replay segment; refusing to forget committed replay state: {}",
                segment_path.display()
            )
        })?;

        seen.extend(entries);
    }

    Ok((seen, segment_paths.len()))
}

fn encode_replay_segment(entries: &HashSet<String>) -> Result<Vec<u8>> {
    let mut sorted: Vec<&String> = entries.iter().collect();
    sorted.sort();

    let entry_count = u32::try_from(sorted.len())
        .map_err(|_| anyhow::anyhow!("Too many replay keys in one transaction"))?;
    if entry_count == 0 {
        bail!("Replay segment cannot be empty");
    }
    if entry_count > REPLAY_SEGMENT_MAX_ENTRIES {
        bail!("Replay segment exceeds maximum entry count");
    }
    let mut body = Vec::new();

    for entry in sorted {
        if entry.contains('\r') || entry.contains('\n') {
            bail!("Replay key contains an invalid line separator");
        }

        let bytes = entry.as_bytes();
        let len =
            u32::try_from(bytes.len()).map_err(|_| anyhow::anyhow!("Replay key is too large"))?;
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(bytes);
    }

    let body_len = u64::try_from(body.len())
        .map_err(|_| anyhow::anyhow!("Replay segment body is too large"))?;
    if body_len > REPLAY_SEGMENT_MAX_BODY_LEN {
        bail!("Replay segment body exceeds maximum supported size");
    }
    let checksum = replay_segment_checksum(entry_count, body_len, &body);
    let mut output = Vec::with_capacity(8 + 4 + 8 + 32 + body.len());

    output.extend_from_slice(&REPLAY_SEGMENT_MAGIC);
    output.extend_from_slice(&entry_count.to_le_bytes());
    output.extend_from_slice(&body_len.to_le_bytes());
    output.extend_from_slice(&checksum);
    output.extend_from_slice(&body);

    Ok(output)
}

fn decode_replay_segment(bytes: &[u8]) -> Result<HashSet<String>> {
    if bytes.len() < REPLAY_SEGMENT_HEADER_LEN {
        bail!("truncated replay segment header");
    }

    if bytes.get(..REPLAY_SEGMENT_MAGIC.len()) != Some(&REPLAY_SEGMENT_MAGIC[..]) {
        bail!("unsupported replay segment magic/version");
    }

    let entry_count = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .expect("replay segment count slice length checked"),
    );
    let body_len = u64::from_le_bytes(
        bytes[12..20]
            .try_into()
            .expect("replay segment body length slice checked"),
    );
    if entry_count == 0 {
        bail!("Replay segment cannot be empty");
    }
    if entry_count > REPLAY_SEGMENT_MAX_ENTRIES {
        bail!("Replay segment exceeds maximum entry count");
    }
    if body_len > REPLAY_SEGMENT_MAX_BODY_LEN {
        bail!("Replay segment body exceeds maximum supported size");
    }
    if u64::from(entry_count).saturating_mul(4) > body_len {
        bail!("Replay segment entry count is inconsistent with body length");
    }
    let body_len_usize = usize::try_from(body_len)
        .map_err(|_| anyhow::anyhow!("Replay segment body length does not fit usize"))?;
    let expected_len = REPLAY_SEGMENT_HEADER_LEN
        .checked_add(body_len_usize)
        .ok_or_else(|| anyhow::anyhow!("Replay segment length overflow"))?;

    if bytes.len() != expected_len {
        bail!("replay segment length mismatch");
    }

    let expected_checksum: [u8; 32] = bytes[20..52]
        .try_into()
        .expect("replay segment checksum slice length checked");
    let body = &bytes[REPLAY_SEGMENT_HEADER_LEN..];
    let actual_checksum = replay_segment_checksum(entry_count, body_len, body);

    if expected_checksum != actual_checksum {
        bail!("replay segment checksum mismatch");
    }

    let mut offset = 0usize;
    let mut entries = HashSet::with_capacity(entry_count as usize);

    for _ in 0..entry_count {
        let length_end = offset
            .checked_add(4)
            .ok_or_else(|| anyhow::anyhow!("Replay segment key length overflow"))?;
        if length_end > body.len() {
            bail!("truncated replay segment key length");
        }

        let key_len = u32::from_le_bytes(
            body[offset..length_end]
                .try_into()
                .expect("replay key length slice checked"),
        ) as usize;
        offset = length_end;

        let key_end = offset
            .checked_add(key_len)
            .ok_or_else(|| anyhow::anyhow!("Replay segment key length overflow"))?;
        if key_end > body.len() {
            bail!("truncated replay segment key");
        }

        let key = std::str::from_utf8(&body[offset..key_end])
            .map_err(|_| anyhow::anyhow!("Replay segment key is not valid UTF-8"))?;
        offset = key_end;

        if key.is_empty() || key.contains('\r') || key.contains('\n') {
            bail!("Replay segment contains an invalid key");
        }

        if !entries.insert(key.to_owned()) {
            bail!("Replay segment contains duplicate keys");
        }
    }

    if offset != body.len() {
        bail!("Replay segment contains trailing bytes");
    }

    Ok(entries)
}

fn replay_segment_checksum(entry_count: u32, body_len: u64, body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REPLAY_SEGMENT_HASH_DOMAIN);
    hasher.update(entry_count.to_le_bytes());
    hasher.update(body_len.to_le_bytes());
    hasher.update(body);
    hasher.finalize().into()
}

fn write_replay_segment_atomic(segment_dir: &Path, entries: &HashSet<String>) -> Result<PathBuf> {
    fs::create_dir_all(segment_dir).with_context(|| {
        format!(
            "Unable to create replay segment directory: {}",
            segment_dir.display()
        )
    })?;

    let bytes = encode_replay_segment(entries)?;
    let (tmp_path, final_path) = unique_segment_paths(segment_dir);
    let result = (|| -> Result<()> {
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| {
                    format!(
                        "Unable to create replay segment temp file: {}",
                        tmp_path.display()
                    )
                })?;
            file.write_all(&bytes).with_context(|| {
                format!(
                    "Unable to write replay segment temp file: {}",
                    tmp_path.display()
                )
            })?;
            file.sync_all().with_context(|| {
                format!(
                    "Unable to fsync replay segment temp file: {}",
                    tmp_path.display()
                )
            })?;
        }

        fs::rename(&tmp_path, &final_path).with_context(|| {
            format!(
                "Unable to publish replay segment {} -> {}",
                tmp_path.display(),
                final_path.display()
            )
        })?;
        sync_directory(segment_dir)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    result?;
    Ok(final_path)
}

fn remove_replay_segments_except(segment_dir: &Path, keep: Option<&Path>) -> Result<usize> {
    if !segment_dir.exists() {
        return Ok(0);
    }

    let mut removed = 0usize;

    for entry in fs::read_dir(segment_dir).with_context(|| {
        format!(
            "Unable to enumerate replay segment directory: {}",
            segment_dir.display()
        )
    })? {
        let path = entry?.path();

        if path.extension().and_then(|value| value.to_str()) == Some(REPLAY_SEGMENT_EXTENSION)
            && keep != Some(path.as_path())
        {
            fs::remove_file(&path).with_context(|| {
                format!(
                    "Unable to remove compacted replay segment: {}",
                    path.display()
                )
            })?;
            removed += 1;
        }
    }

    sync_directory(segment_dir)?;
    Ok(removed)
}

fn unique_segment_paths(segment_dir: &Path) -> (PathBuf, PathBuf) {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = REPLAY_SEGMENT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stem = format!("{nanos:032x}-{pid:08x}-{counter:016x}");

    (
        segment_dir.join(format!(".{stem}.tmp")),
        segment_dir.join(format!("{stem}.{REPLAY_SEGMENT_EXTENSION}")),
    )
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn segment_directory_for(path: &Path) -> PathBuf {
    append_path_suffix(path, ".segments")
}

fn lock_path_for(path: &Path) -> PathBuf {
    append_path_suffix(path, ".lock")
}

/// Flush directory metadata after publishing or deleting journal files.
///
/// Unix supports opening a directory and calling `sync_all()` on it. The Rust
/// standard library does not expose a portable equivalent on Windows, so the
/// Windows/non-Unix implementation is a best-effort no-op. File contents are
/// still flushed with `File::sync_all()` before every atomic rename.
#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    let directory = File::open(path)
        .with_context(|| format!("Unable to open directory for fsync: {}", path.display()))?;

    directory
        .sync_all()
        .with_context(|| format!("Unable to fsync directory: {}", path.display()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

struct ReplayCommitLock {
    path: PathBuf,
}

impl ReplayCommitLock {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Unable to create replay lock directory: {}",
                    parent.display()
                )
            })?;
        }

        for _ in 0..REPLAY_LOCK_MAX_ATTEMPTS {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut file) => {
                    writeln!(
                        file,
                        "pid={} created_nanos={}",
                        std::process::id(),
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos()
                    )?;
                    file.sync_all()?;
                    return Ok(Self {
                        path: path.to_owned(),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if replay_lock_is_stale(path) {
                        let _ = fs::remove_file(path);
                        continue;
                    }

                    thread::sleep(REPLAY_LOCK_WAIT);
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Unable to acquire replay commit lock: {}", path.display())
                    });
                }
            }
        }

        bail!(
            "Timed out waiting for replay commit lock: {}",
            path.display()
        )
    }
}

impl Drop for ReplayCommitLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);

        if let Some(parent) = self.path.parent() {
            let _ = sync_directory(parent);
        }
    }
}

fn replay_lock_is_stale(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return false;
    };

    age >= REPLAY_LOCK_STALE_AFTER
}

fn initial_hybrid_envelope_hash(hybrid_envelope_bytes: &[u8]) -> String {
    hash_with_domain_hex(
        REPLAY_INITIAL_HYBRID_ENVELOPE_HASH_DOMAIN,
        hybrid_envelope_bytes,
    )
}

fn ec_pq_epoch_session_id_hash(hybrid_session_id: &str) -> String {
    hash_with_domain_hex(
        REPLAY_EC_PQ_EPOCH_SESSION_ID_HASH_DOMAIN,
        hybrid_session_id.as_bytes(),
    )
}

fn hash_with_domain_hex(domain: &[u8], input: &[u8]) -> String {
    let mut hasher = Sha256::new();

    hasher.update(domain);
    append_hash_bytes(&mut hasher, input);

    let digest = hasher.finalize();

    hex(&digest)
}

fn append_hash_bytes(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u32).to_le_bytes());
    hasher.update(value);
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push_str(&format!("{:02x}", byte));
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_owner(prefix: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        format!("{}-{}-{}", prefix, std::process::id(), nanos)
    }

    fn cleanup_owner(owner: &str) {
        let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(owner));
    }

    fn sample_ec_pq_epoch_envelope() -> EcPqEpochEnvelope {
        EcPqEpochEnvelope::new(7, vec![1u8; 32], 3, 2, None, vec![9, 8, 7, 6])
    }

    #[test]
    fn replay_protection_rejects_recorded_ec_pq_epoch_envelope() {
        let owner = unique_owner("replay-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        assert!(state
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_ok());

        state
            .record_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .unwrap();

        assert!(state
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn replay_protection_persists_recorded_ec_pq_epoch_envelope() {
        let owner = unique_owner("replay-persist-test");
        let envelope = sample_ec_pq_epoch_envelope();

        {
            let mut state = ReplayProtectionState::load(&owner).unwrap();

            state
                .record_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
                .unwrap();
        }

        let reloaded = ReplayProtectionState::load(&owner).unwrap();

        assert!(reloaded
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn replay_protection_allows_same_message_number_in_different_sessions() {
        let owner = unique_owner("replay-session-scope-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        state
            .record_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .unwrap();

        assert!(state
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-2", &envelope)
            .is_ok());

        cleanup_owner(&owner);
    }

    #[test]
    fn replay_protection_rejects_duplicate_record() {
        let owner = unique_owner("replay-duplicate-record-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        state
            .record_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .unwrap();

        let duplicate_record =
            state.record_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope);

        assert!(duplicate_record.is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn staged_transaction_does_not_mark_seen_until_commit() {
        let owner = unique_owner("replay-staged-drop-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        {
            let mut tx = state.begin_transaction();
            tx.stage_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
                .unwrap();
            // Drop without commit simulates authentication/decryption failure or
            // a crash before durable replay-state commit.
        }

        assert!(state
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_ok());

        let reloaded = ReplayProtectionState::load(&owner).unwrap();
        assert!(reloaded
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_ok());

        cleanup_owner(&owner);
    }

    #[test]
    fn staged_transaction_marks_seen_after_commit() {
        let owner = unique_owner("replay-staged-commit-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        {
            let mut tx = state.begin_transaction();
            tx.stage_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
                .unwrap();
            tx.commit().unwrap();
        }

        assert!(state
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_err());

        let reloaded = ReplayProtectionState::load(&owner).unwrap();
        assert!(reloaded
            .reject_if_seen_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn staged_transaction_rejects_duplicate_within_same_transaction() {
        let owner = unique_owner("replay-staged-duplicate-test");
        let envelope = sample_ec_pq_epoch_envelope();

        let mut state = ReplayProtectionState::load(&owner).unwrap();
        let mut tx = state.begin_transaction();

        tx.stage_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope)
            .unwrap();

        let duplicate = tx.stage_ec_pq_epoch_envelope("PEER_DEVICE", "hybrid-session-1", &envelope);

        assert!(duplicate.is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn initial_hybrid_setup_can_be_staged_and_committed() {
        let owner = unique_owner("replay-initial-staged-test");
        let bytes = b"initial-hybrid-envelope";

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        assert!(state
            .reject_if_seen_initial_hybrid_setup("PEER_DEVICE", bytes)
            .is_ok());

        {
            let mut tx = state.begin_transaction();
            tx.stage_initial_hybrid_setup("PEER_DEVICE", bytes).unwrap();
            tx.commit().unwrap();
        }

        assert!(state
            .reject_if_seen_initial_hybrid_setup("PEER_DEVICE", bytes)
            .is_err());

        cleanup_owner(&owner);
    }

    fn sample_room_key_event() -> EncryptedRoomKeyForDevice {
        EncryptedRoomKeyForDevice {
            recipient_user_id: "@bob:example.org".to_owned(),
            recipient_device_id: "BOB_DEVICE".to_owned(),
            sender_user_id: "@alice:example.org".to_owned(),
            sender_device_id: "ALICE_DEVICE".to_owned(),
            room_id: "!room:example.org".to_owned(),
            session_id: "room-session".to_owned(),
            ciphertext: vec![1, 2, 3, 4, 5],
        }
    }

    #[test]
    fn replay_protection_rejects_recorded_room_key_event() {
        let owner = unique_owner("room-key-replay-test");
        let event = sample_room_key_event();

        let mut state = ReplayProtectionState::load(&owner).unwrap();

        assert!(state.reject_if_seen_room_key_event(&event).is_ok());
        state.record_room_key_event(&event).unwrap();
        assert!(state.reject_if_seen_room_key_event(&event).is_err());

        cleanup_owner(&owner);
    }
}
