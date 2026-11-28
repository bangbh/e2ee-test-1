#![allow(dead_code)]
//! Storage-agnostic anti-rollback marker contract for production E2EE state.
//!
//! This module does **not** make a normal local file rollback-proof by itself.
//! Its job is to define the production boundary that the host app/platform must
//! back with a monotonic, rollback-resistant primitive such as secure storage,
//! a trusted counter, an append-only log, or a server-side monotonic generation.
//!
//! Security model:
//!
//! - normal encrypted state storage may be rolled back by an attacker;
//! - the monotonic store must not roll back with normal state storage;
//! - loaded state is trusted only if its persisted marker matches the trusted
//!   monotonic generation and, when present, the marker's state digest;
//! - writes must advance the trusted generation atomically with compare-and-set.

use std::collections::HashMap;
use std::fmt;

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

/// Security domain for a rollback-protected E2EE state record.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AntiRollbackDomain {
    ReplayState,
    RatchetState,
    TrustState,
    RoomInboundSession,
    RoomOutboundSession,
    RoomKeyEvent,
    VerifiedRoomState,
    DeviceSessionState,
    DeviceBundleState,
    Custom(String),
}

impl AntiRollbackDomain {
    fn canonical_component(&self) -> String {
        match self {
            Self::ReplayState => "replay-state".to_owned(),
            Self::RatchetState => "ratchet-state".to_owned(),
            Self::TrustState => "trust-state".to_owned(),
            Self::RoomInboundSession => "room-inbound-session".to_owned(),
            Self::RoomOutboundSession => "room-outbound-session".to_owned(),
            Self::RoomKeyEvent => "room-key-event".to_owned(),
            Self::VerifiedRoomState => "verified-room-state".to_owned(),
            Self::DeviceSessionState => "device-session-state".to_owned(),
            Self::DeviceBundleState => "device-bundle-state".to_owned(),
            Self::Custom(value) => format!("custom:{}", escape_component(value)),
        }
    }
}

/// Stable scope identity for one rollback-protected E2EE state record.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AntiRollbackScope {
    owner_user_id: String,
    owner_device_id: String,
    domain: AntiRollbackDomain,
    scope: String,
}

impl AntiRollbackScope {
    #[must_use]
    pub fn new(
        owner_user_id: impl Into<String>,
        owner_device_id: impl Into<String>,
        domain: AntiRollbackDomain,
        scope: impl Into<String>,
    ) -> Self {
        Self {
            owner_user_id: owner_user_id.into(),
            owner_device_id: owner_device_id.into(),
            domain,
            scope: scope.into(),
        }
    }

    #[must_use]
    pub fn canonical_id(&self) -> String {
        format!(
            "matrix-vodozemac-e2ee-anti-rollback-v1|user={}|device={}|domain={}|scope={}",
            escape_component(&self.owner_user_id),
            escape_component(&self.owner_device_id),
            self.domain.canonical_component(),
            escape_component(&self.scope),
        )
    }

    #[must_use]
    pub fn owner_user_id(&self) -> &str {
        &self.owner_user_id
    }

    #[must_use]
    pub fn owner_device_id(&self) -> &str {
        &self.owner_device_id
    }

    #[must_use]
    pub fn domain(&self) -> &AntiRollbackDomain {
        &self.domain
    }

    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }
}

/// Trusted marker stored in the monotonic rollback store.
///
/// `state_digest` is optional for backward compatibility with older marker
/// records. New production code should write it so a generation cannot be
/// reused with different state bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackStoreEntry {
    generation: u64,
    state_digest: Option<[u8; 32]>,
}

impl RollbackStoreEntry {
    #[must_use]
    pub fn new(generation: u64, state_digest: Option<[u8; 32]>) -> Self {
        Self {
            generation,
            state_digest,
        }
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn state_digest(&self) -> Option<[u8; 32]> {
        self.state_digest
    }
}

/// Marker persisted next to the protected state bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct AntiRollbackMarker {
    scope: AntiRollbackScope,
    generation: u64,
    state_digest: Option<[u8; 32]>,
}

impl fmt::Debug for AntiRollbackMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("AntiRollbackMarker");
        debug
            .field("scope_id", &self.scope.canonical_id())
            .field("generation", &self.generation);

        if let Some(digest) = self.state_digest {
            debug.field("state_digest", &hex_encode(&digest));
        } else {
            debug.field("state_digest", &"<not-bound>");
        }

        debug.finish()
    }
}

impl AntiRollbackMarker {
    /// Backward-compatible constructor for generation-only markers.
    ///
    /// Prefer [`Self::new_with_state_digest`] for new production persistence.
    #[must_use]
    pub fn new(scope: AntiRollbackScope, generation: u64) -> Self {
        Self {
            scope,
            generation,
            state_digest: None,
        }
    }

    #[must_use]
    pub fn new_with_state_digest(
        scope: AntiRollbackScope,
        generation: u64,
        state_plaintext: &[u8],
    ) -> Self {
        Self {
            scope,
            generation,
            state_digest: Some(Self::state_digest_for_bytes(state_plaintext)),
        }
    }

    #[must_use]
    pub fn from_digest(
        scope: AntiRollbackScope,
        generation: u64,
        state_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            scope,
            generation,
            state_digest,
        }
    }

    #[must_use]
    pub fn state_digest_for_bytes(state_plaintext: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(state_plaintext);
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    #[must_use]
    pub fn scope(&self) -> &AntiRollbackScope {
        &self.scope
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn state_digest(&self) -> Option<[u8; 32]> {
        self.state_digest
    }

    #[must_use]
    pub fn scope_id(&self) -> String {
        self.scope.canonical_id()
    }

    #[must_use]
    pub fn rollback_store_entry(&self) -> RollbackStoreEntry {
        RollbackStoreEntry::new(self.generation, self.state_digest)
    }

    /// Verify that plaintext state bytes match the marker digest.
    ///
    /// Generation-only legacy markers are accepted here for compatibility; the
    /// stronger fail-closed production path is [`Self::verify_against_rollback_store`].
    pub fn verify_state_digest(&self, state_plaintext: &[u8]) -> Result<()> {
        let Some(expected) = self.state_digest else {
            return Ok(());
        };

        let actual = Self::state_digest_for_bytes(state_plaintext);
        if actual != expected {
            bail!(
                "E2EE anti-rollback state digest mismatch for scope `{}` generation {}",
                self.scope_id(),
                self.generation
            );
        }

        Ok(())
    }

    /// Verify a loaded marker against the trusted monotonic generation store.
    ///
    /// This catches rollback when normal encrypted state storage has been
    /// restored to an older marker while the monotonic store still remembers a
    /// newer generation.
    pub fn verify_against_store<S: MonotonicVersionStore>(&self, store: &S) -> Result<()> {
        let scope_id = self.scope.canonical_id();
        let current = store.current_version(&scope_id)?;

        match current {
            Some(current_generation) if current_generation == self.generation => Ok(()),
            Some(current_generation) => bail!(
                "E2EE anti-rollback marker mismatch for scope `{}`: loaded generation {}, trusted generation {}",
                scope_id,
                self.generation,
                current_generation
            ),
            None => bail!(
                "E2EE anti-rollback marker missing from trusted store for scope `{}`",
                scope_id
            ),
        }
    }

    /// Stronger production check against a monotonic store that persists both
    /// generation and state digest.
    pub fn verify_against_rollback_store<S: MonotonicRollbackStore>(
        &self,
        store: &S,
    ) -> Result<()> {
        let scope_id = self.scope.canonical_id();
        let Some(entry) = store.load_marker(&scope_id)? else {
            bail!(
                "E2EE anti-rollback marker missing from trusted rollback store for scope `{}`",
                scope_id
            );
        };

        if entry.generation != self.generation {
            bail!(
                "E2EE anti-rollback marker mismatch for scope `{}`: loaded generation {}, trusted generation {}",
                scope_id,
                self.generation,
                entry.generation
            );
        }

        match (self.state_digest, entry.state_digest) {
            (Some(loaded), Some(trusted)) if loaded == trusted => Ok(()),
            (Some(_), Some(_)) => bail!(
                "E2EE anti-rollback state digest mismatch for scope `{}` generation {}",
                scope_id,
                self.generation
            ),
            _ => bail!(
                "E2EE anti-rollback state digest missing for scope `{}` generation {}",
                scope_id,
                self.generation
            ),
        }
    }

    /// Commit the first generation-only marker for a scope.
    ///
    /// Kept for compatibility with existing callers. Prefer
    /// [`Self::commit_initial_with_state_digest`] for new production code.
    pub fn commit_initial<S: MonotonicVersionStore>(
        store: &mut S,
        scope: AntiRollbackScope,
    ) -> Result<Self> {
        let scope_id = scope.canonical_id();
        store.compare_and_set_version(&scope_id, None, 1)?;
        Ok(Self::new(scope, 1))
    }

    pub fn commit_initial_with_state_digest<S: MonotonicRollbackStore>(
        store: &mut S,
        scope: AntiRollbackScope,
        state_plaintext: &[u8],
    ) -> Result<Self> {
        let marker = Self::new_with_state_digest(scope, 1, state_plaintext);
        let scope_id = marker.scope_id();
        store.compare_and_advance(&scope_id, None, marker.rollback_store_entry())?;
        Ok(marker)
    }

    /// Verify the loaded marker and commit the next generation.
    ///
    /// Kept for compatibility with existing callers. Prefer
    /// [`Self::commit_next_after_loaded_with_state_digest`] for new production
    /// code so the monotonic marker is also bound to state bytes.
    pub fn commit_next_after_loaded<S: MonotonicVersionStore>(
        store: &mut S,
        loaded: &Self,
    ) -> Result<Self> {
        loaded.verify_against_store(store)?;

        let next_generation = loaded
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("E2EE anti-rollback generation overflow"))?;

        let scope_id = loaded.scope.canonical_id();
        store.compare_and_set_version(&scope_id, Some(loaded.generation), next_generation)?;

        Ok(Self::new(loaded.scope.clone(), next_generation))
    }

    pub fn commit_next_after_loaded_with_state_digest<S: MonotonicRollbackStore>(
        store: &mut S,
        loaded: &Self,
        next_state_plaintext: &[u8],
    ) -> Result<Self> {
        loaded.verify_against_rollback_store(store)?;

        let next_generation = loaded
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("E2EE anti-rollback generation overflow"))?;

        let next_marker = Self::new_with_state_digest(
            loaded.scope.clone(),
            next_generation,
            next_state_plaintext,
        );
        let scope_id = loaded.scope.canonical_id();
        store.compare_and_advance(
            &scope_id,
            Some(loaded.rollback_store_entry()),
            next_marker.rollback_store_entry(),
        )?;

        Ok(next_marker)
    }
}

/// Trusted monotonic version store boundary.
///
/// Production integrations must back this trait with a rollback-resistant
/// implementation. `InMemoryMonotonicVersionStore` is only for tests and local
/// invariant checks.
pub trait MonotonicVersionStore {
    fn current_version(&self, scope_id: &str) -> Result<Option<u64>>;

    /// Advance the trusted version if and only if the current version matches
    /// `expected_current`. Implementations should make this operation atomic.
    fn compare_and_set_version(
        &mut self,
        scope_id: &str,
        expected_current: Option<u64>,
        next_version: u64,
    ) -> Result<()>;
}

/// Stronger monotonic rollback-store boundary.
///
/// This stores both generation and a digest of the state bytes for that
/// generation. New production integrations should implement this trait.
pub trait MonotonicRollbackStore {
    fn load_marker(&self, namespace: &str) -> Result<Option<RollbackStoreEntry>>;

    /// Atomically advance a namespace to `next` if the trusted current marker is
    /// exactly `expected_current`.
    fn compare_and_advance(
        &mut self,
        namespace: &str,
        expected_current: Option<RollbackStoreEntry>,
        next: RollbackStoreEntry,
    ) -> Result<()>;
}

/// Test-only/local implementation of the monotonic store contract.
///
/// This is not rollback-resistant on disk. It exists to test caller logic and
/// marker binding before wiring the trait to a production backend.
#[derive(Debug, Clone, Default)]
pub struct InMemoryMonotonicVersionStore {
    markers: HashMap<String, RollbackStoreEntry>,
}

impl InMemoryMonotonicVersionStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MonotonicVersionStore for InMemoryMonotonicVersionStore {
    fn current_version(&self, scope_id: &str) -> Result<Option<u64>> {
        Ok(self
            .markers
            .get(scope_id)
            .map(RollbackStoreEntry::generation))
    }

    fn compare_and_set_version(
        &mut self,
        scope_id: &str,
        expected_current: Option<u64>,
        next_version: u64,
    ) -> Result<()> {
        let current = self
            .markers
            .get(scope_id)
            .map(RollbackStoreEntry::generation);

        if current != expected_current {
            bail!(
                "E2EE anti-rollback compare-and-set failed for scope `{}`: expected {:?}, current {:?}",
                scope_id,
                expected_current,
                current
            );
        }

        let current_floor = current.unwrap_or(0);
        if next_version <= current_floor {
            bail!(
                "E2EE anti-rollback version must increase for scope `{}`: current {}, next {}",
                scope_id,
                current_floor,
                next_version
            );
        }

        self.markers.insert(
            scope_id.to_owned(),
            RollbackStoreEntry::new(next_version, None),
        );
        Ok(())
    }
}

impl MonotonicRollbackStore for InMemoryMonotonicVersionStore {
    fn load_marker(&self, namespace: &str) -> Result<Option<RollbackStoreEntry>> {
        Ok(self.markers.get(namespace).cloned())
    }

    fn compare_and_advance(
        &mut self,
        namespace: &str,
        expected_current: Option<RollbackStoreEntry>,
        next: RollbackStoreEntry,
    ) -> Result<()> {
        let current = self.markers.get(namespace).cloned();

        if current != expected_current {
            bail!(
                "E2EE anti-rollback compare-and-advance failed for scope `{}`: expected {:?}, current {:?}",
                namespace,
                expected_current,
                current
            );
        }

        let current_generation = current.as_ref().map_or(0, RollbackStoreEntry::generation);
        if next.generation() <= current_generation {
            bail!(
                "E2EE anti-rollback generation must increase for scope `{}`: current {}, next {}",
                namespace,
                current_generation,
                next.generation()
            );
        }

        if next.state_digest().is_none() {
            bail!(
                "E2EE anti-rollback state digest is required for scope `{}` generation {}",
                namespace,
                next.generation()
            );
        }

        self.markers.insert(namespace.to_owned(), next);
        Ok(())
    }
}

fn escape_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());

    for byte in input.bytes() {
        match byte {
            b'%' => out.push_str("%25"),
            b'|' => out.push_str("%7C"),
            b'=' => out.push_str("%3D"),
            b'\n' => out.push_str("%0A"),
            b'\r' => out.push_str("%0D"),
            _ => out.push(byte as char),
        }
    }

    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
