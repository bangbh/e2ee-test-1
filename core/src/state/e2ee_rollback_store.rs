//! Rollback-aware persistence helpers for E2EE state records.
//!
//! This module connects three existing production boundaries:
//!
//! - [`E2eeSecretStore`]: authenticated/encrypted local persistence supplied by the host app;
//! - [`MonotonicVersionStore`]: rollback-resistant version floor supplied by the host app;
//! - [`AntiRollbackMarker`]: marker persisted next to the encrypted state bytes.
//!
//! The helpers are intentionally storage-agnostic. They do **not** make a plain
//! file or database rollback-resistant by themselves. They fail closed unless
//! the caller provides a monotonic store whose value cannot be rolled back with
//! normal local state.
//!
//! Production integration note: writes for one `RollbackProtectedStateId` should
//! be serialized by the host app. Without a per-scope lock or transactional
//! store, two concurrent writers may race to write the same next generation.

use anyhow::{anyhow, bail, Result};
use zeroize::Zeroizing;

use crate::anti_rollback::{
    AntiRollbackDomain, AntiRollbackMarker, AntiRollbackScope, MonotonicVersionStore,
};
use crate::e2ee_secret_store::{
    E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore, SecretBytes,
};

const MARKER_ENCODING_DOMAIN: &[u8] = b"safe-e2ee-core:anti-rollback-marker:v1";
const MARKER_DIGEST_PRESENT: u8 = 1;
const MARKER_DIGEST_ABSENT: u8 = 0;

/// Stable identity for one rollback-protected E2EE state record.
///
/// `record_type` identifies the state bytes. The companion marker is always
/// stored under `E2eeSecretRecordType::AntiRollbackMarker` using the same owner
/// and version, so the marker AAD is also bound to the local user/device and
/// generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackProtectedStateId {
    pub owner_user_id: String,
    pub owner_device_id: String,
    pub record_type: E2eeSecretRecordType,
    pub record_id: String,
    pub anti_rollback_domain: AntiRollbackDomain,
    pub anti_rollback_scope: String,
}

impl RollbackProtectedStateId {
    #[must_use]
    pub fn new(
        owner_user_id: impl Into<String>,
        owner_device_id: impl Into<String>,
        record_type: E2eeSecretRecordType,
        record_id: impl Into<String>,
        anti_rollback_domain: AntiRollbackDomain,
        anti_rollback_scope: impl Into<String>,
    ) -> Self {
        Self {
            owner_user_id: owner_user_id.into(),
            owner_device_id: owner_device_id.into(),
            record_type,
            record_id: record_id.into(),
            anti_rollback_domain,
            anti_rollback_scope: anti_rollback_scope.into(),
        }
    }

    /// Convenience constructor for verified room-state persistence.
    #[must_use]
    pub fn verified_room_state(
        owner_user_id: impl Into<String>,
        owner_device_id: impl Into<String>,
        room_id: impl Into<String>,
    ) -> Self {
        let room_id = room_id.into();
        Self::new(
            owner_user_id,
            owner_device_id,
            E2eeSecretRecordType::VerifiedRoomState,
            format!("verified-room-state:{room_id}"),
            AntiRollbackDomain::VerifiedRoomState,
            room_id,
        )
    }

    #[must_use]
    pub fn anti_rollback_scope(&self) -> AntiRollbackScope {
        AntiRollbackScope::new(
            self.owner_user_id.clone(),
            self.owner_device_id.clone(),
            self.anti_rollback_domain.clone(),
            self.anti_rollback_scope.clone(),
        )
    }

    #[must_use]
    pub fn scope_id(&self) -> String {
        self.anti_rollback_scope().canonical_id()
    }

    #[must_use]
    pub fn state_record_key(&self, generation: u64) -> E2eeSecretRecordKey {
        E2eeSecretRecordKey::new(
            self.owner_user_id.clone(),
            self.owner_device_id.clone(),
            self.record_type,
            self.record_id.clone(),
            generation,
        )
    }

    #[must_use]
    pub fn marker_record_key(&self, generation: u64) -> E2eeSecretRecordKey {
        E2eeSecretRecordKey::new(
            self.owner_user_id.clone(),
            self.owner_device_id.clone(),
            E2eeSecretRecordType::AntiRollbackMarker,
            format!("anti-rollback-marker:{}", self.scope_id()),
            generation,
        )
    }
}

/// Loaded rollback-protected plaintext state plus its verified marker.
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedRollbackProtectedState {
    pub id: RollbackProtectedStateId,
    pub marker: AntiRollbackMarker,
    pub state: SecretBytes,
}

impl core::fmt::Debug for LoadedRollbackProtectedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoadedRollbackProtectedState")
            .field("id", &self.id)
            .field("marker", &self.marker)
            .field("state", &self.state)
            .finish()
    }
}

/// Encode a marker in a canonical, scope-bound byte format for storage in
/// `E2eeSecretStore`.
pub fn encode_anti_rollback_marker(marker: &AntiRollbackMarker) -> Vec<u8> {
    let mut out = Vec::new();
    append_bytes(&mut out, MARKER_ENCODING_DOMAIN);
    append_string(&mut out, &marker.scope_id());
    out.extend_from_slice(&marker.generation().to_le_bytes());

    match marker.state_digest() {
        Some(digest) => {
            out.push(MARKER_DIGEST_PRESENT);
            out.extend_from_slice(&digest);
        }
        None => out.push(MARKER_DIGEST_ABSENT),
    }

    out
}

/// Decode a stored marker and bind it to the expected scope.
///
/// The decoded scope id must match `expected_scope.canonical_id()` exactly;
/// otherwise the marker is rejected before any state bytes are trusted.
pub fn decode_anti_rollback_marker(
    expected_scope: &AntiRollbackScope,
    bytes: &[u8],
) -> Result<AntiRollbackMarker> {
    let mut cursor = Cursor::new(bytes);
    let domain = cursor.read_bytes()?;
    if domain != MARKER_ENCODING_DOMAIN {
        bail!("invalid E2EE anti-rollback marker domain");
    }

    let stored_scope_id = cursor.read_string()?;
    let expected_scope_id = expected_scope.canonical_id();
    if stored_scope_id != expected_scope_id {
        bail!(
            "E2EE anti-rollback marker scope mismatch: stored `{}`, expected `{}`",
            stored_scope_id,
            expected_scope_id
        );
    }

    let generation = cursor.read_u64_le()?;

    let state_digest = if cursor.is_finished() {
        // Backward compatibility for old generation-only marker records.
        None
    } else {
        match cursor.read_u8()? {
            MARKER_DIGEST_ABSENT => None,
            MARKER_DIGEST_PRESENT => Some(cursor.read_digest32()?),
            _ => bail!("invalid E2EE anti-rollback marker digest tag"),
        }
    };

    cursor.ensure_finished()?;

    Ok(AntiRollbackMarker::from_digest(
        expected_scope.clone(),
        generation,
        state_digest,
    ))
}

/// Store the first version of a rollback-protected E2EE state record.
///
/// The state and marker are written before the monotonic version is advanced.
/// If the monotonic compare-and-set fails, the newly written generation is not
/// trusted by future loads.
pub fn save_initial_rollback_protected_state<S, M>(
    secret_store: &S,
    monotonic_store: &mut M,
    id: &RollbackProtectedStateId,
    state_plaintext: impl Into<SecretBytes>,
) -> Result<AntiRollbackMarker>
where
    S: E2eeSecretStore,
    M: MonotonicVersionStore,
{
    let scope = id.anti_rollback_scope();
    let scope_id = scope.canonical_id();

    if monotonic_store.current_version(&scope_id)?.is_some() {
        bail!("rollback-protected E2EE state already has a trusted generation");
    }

    let state_plaintext: SecretBytes = state_plaintext.into();
    let marker = AntiRollbackMarker::new_with_state_digest(scope, 1, state_plaintext.as_slice());
    put_state_and_marker(secret_store, id, &marker, state_plaintext)?;
    monotonic_store.compare_and_set_version(&scope_id, None, marker.generation())?;

    Ok(marker)
}

/// Load and verify the current trusted generation of a rollback-protected E2EE
/// state record.
///
/// The current generation is read from the monotonic store first. The matching
/// marker and state records are then loaded from `E2eeSecretStore` using AAD
/// that includes the same generation. The loaded marker must verify against the
/// monotonic store before plaintext state is returned.
pub fn load_rollback_protected_state<S, M>(
    secret_store: &S,
    monotonic_store: &M,
    id: &RollbackProtectedStateId,
) -> Result<LoadedRollbackProtectedState>
where
    S: E2eeSecretStore,
    M: MonotonicVersionStore,
{
    let scope = id.anti_rollback_scope();
    let scope_id = scope.canonical_id();
    let generation = monotonic_store
        .current_version(&scope_id)?
        .ok_or_else(|| anyhow!("missing trusted generation for rollback-protected E2EE state"))?;

    let marker_key = id.marker_record_key(generation);
    let marker_bytes = secret_store.get_record(&marker_key)?;
    let marker = decode_anti_rollback_marker(&scope, marker_bytes.as_slice())?;
    marker.verify_against_store(monotonic_store)?;

    let state_key = id.state_record_key(generation);
    let state = secret_store.get_record(&state_key)?;
    marker.verify_state_digest(state.as_slice())?;

    Ok(LoadedRollbackProtectedState {
        id: id.clone(),
        marker,
        state,
    })
}

/// Store the next version of a rollback-protected E2EE state record.
///
/// This fails closed if `loaded.marker` is stale compared with the monotonic
/// store. The newly written state is trusted only after the monotonic compare-
/// and-set succeeds.
pub fn save_next_rollback_protected_state<S, M>(
    secret_store: &S,
    monotonic_store: &mut M,
    loaded: &LoadedRollbackProtectedState,
    next_state_plaintext: impl Into<SecretBytes>,
) -> Result<AntiRollbackMarker>
where
    S: E2eeSecretStore,
    M: MonotonicVersionStore,
{
    loaded.marker.verify_against_store(monotonic_store)?;

    let next_generation = loaded
        .marker
        .generation()
        .checked_add(1)
        .ok_or_else(|| anyhow!("E2EE anti-rollback generation overflow"))?;
    let next_state_plaintext: SecretBytes = next_state_plaintext.into();
    let next_marker = AntiRollbackMarker::new_with_state_digest(
        loaded.marker.scope().clone(),
        next_generation,
        next_state_plaintext.as_slice(),
    );

    put_state_and_marker(secret_store, &loaded.id, &next_marker, next_state_plaintext)?;

    let scope_id = loaded.marker.scope_id();
    monotonic_store.compare_and_set_version(
        &scope_id,
        Some(loaded.marker.generation()),
        next_marker.generation(),
    )?;

    Ok(next_marker)
}

fn put_state_and_marker<S: E2eeSecretStore>(
    secret_store: &S,
    id: &RollbackProtectedStateId,
    marker: &AntiRollbackMarker,
    state_plaintext: SecretBytes,
) -> Result<()> {
    let generation = marker.generation();

    let state_record = E2eeSecretRecord::new(id.state_record_key(generation), state_plaintext);
    secret_store.put_record(&state_record)?;

    let marker_bytes = Zeroizing::new(encode_anti_rollback_marker(marker));
    let marker_record = E2eeSecretRecord::new(
        id.marker_record_key(generation),
        SecretBytes::from_zeroizing(marker_bytes),
    );
    secret_store.put_record(&marker_record)?;

    Ok(())
}

fn append_bytes(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("anti-rollback marker field too large");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
}

fn append_string(out: &mut Vec<u8>, value: &str) {
    append_bytes(out, value.as_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        if self.offset + 4 > self.bytes.len() {
            bail!("truncated E2EE anti-rollback marker length");
        }

        let len_bytes: [u8; 4] = self.bytes[self.offset..self.offset + 4]
            .try_into()
            .expect("slice length checked");
        self.offset += 4;

        let len = u32::from_le_bytes(len_bytes) as usize;
        if self.offset + len > self.bytes.len() {
            bail!("truncated E2EE anti-rollback marker field");
        }

        let value = &self.bytes[self.offset..self.offset + len];
        self.offset += len;
        Ok(value)
    }

    fn read_string(&mut self) -> Result<String> {
        String::from_utf8(self.read_bytes()?.to_vec())
            .map_err(|_| anyhow!("invalid UTF-8 in E2EE anti-rollback marker"))
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        if self.offset + 8 > self.bytes.len() {
            bail!("truncated E2EE anti-rollback marker generation");
        }

        let value = u64::from_le_bytes(
            self.bytes[self.offset..self.offset + 8]
                .try_into()
                .expect("slice length checked"),
        );
        self.offset += 8;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8> {
        if self.offset >= self.bytes.len() {
            bail!("truncated E2EE anti-rollback marker digest tag");
        }

        let value = self.bytes[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn read_digest32(&mut self) -> Result<[u8; 32]> {
        if self.offset + 32 > self.bytes.len() {
            bail!("truncated E2EE anti-rollback marker state digest");
        }

        let digest = self.bytes[self.offset..self.offset + 32]
            .try_into()
            .expect("slice length checked");
        self.offset += 32;
        Ok(digest)
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn ensure_finished(&self) -> Result<()> {
        if self.offset != self.bytes.len() {
            bail!("trailing bytes in E2EE anti-rollback marker");
        }
        Ok(())
    }
}
