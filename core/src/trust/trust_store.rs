// FILE: src/trust_store.rs

use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::fs::File;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};

const TRUST_STORE_MLDSA_IDENTITY_PUBLIC_KEY_HASH_DOMAIN: &[u8] =
    b"matrix-vodozemac-trust-store-mldsa-identity-public-key-hash-v1";
const TRUST_STORE_SAFETY_NUMBER_HASH_DOMAIN: &[u8] = b"safe-e2ee-core-safety-number-v1";

/// Phase 5 device trust-state machine.
///
/// This enum is intentionally E2EE-core state, not a server-side device list.
/// The server may report public devices, but the client-side E2EE trust store
/// decides whether a device is eligible to receive room keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationState {
    /// The device bundle was observed and cryptographically well-formed, but
    /// the client has not pinned or verified it for E2EE use.
    Unverified,

    /// The device identity has been trust-on-first-use pinned. This is useful
    /// during incremental rollout, but product policy may still require the
    /// stronger `Verified` state before sharing high-value room keys.
    TofuPinned,

    /// The user or a higher-level verification ceremony confirmed the safety
    /// number / identity material.
    Verified,

    /// The user blocked this device locally. Normal verification flows must
    /// not silently unblock it.
    Blocked,

    /// The device was revoked. This is a terminal negative state for ordinary
    /// E2EE flows; a future explicit re-enrollment should use a new device
    /// record/version rather than mutating this one back to trusted.
    Revoked,

    /// The device was removed from the local E2EE trust view. Kept as an
    /// explicit tombstone to prevent stale server/device-list data from
    /// silently re-authorizing room-key distribution.
    Removed,
}

/// Product-level room-key sharing policy.
///
/// E2EE core exposes both modes because different products may choose TOFU for
/// low-friction migration or require explicit verification for stricter rooms.
/// The default compatibility method keeps the previous TOFU-or-verified
/// behavior; new production integrations should prefer `RequireVerified` for
/// sensitive rooms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomKeySharingPolicy {
    AllowTofuPinned,
    RequireVerified,
}

impl VerificationState {
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationState::Unverified => "unverified",
            VerificationState::TofuPinned => "tofu-pinned",
            VerificationState::Verified => "verified",
            VerificationState::Blocked => "blocked",
            VerificationState::Revoked => "revoked",
            VerificationState::Removed => "removed",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Result<Self> {
        match value {
            "unverified" => Ok(VerificationState::Unverified),
            "tofu-pinned" => Ok(VerificationState::TofuPinned),
            "verified" => Ok(VerificationState::Verified),
            "blocked" => Ok(VerificationState::Blocked),
            "revoked" => Ok(VerificationState::Revoked),
            "removed" => Ok(VerificationState::Removed),
            other => bail!("Unsupported trust state: {}", other),
        }
    }

    pub fn can_receive_room_key(self) -> bool {
        self.can_receive_room_key_with_policy(RoomKeySharingPolicy::AllowTofuPinned)
    }

    pub fn can_receive_room_key_with_policy(self, policy: RoomKeySharingPolicy) -> bool {
        match policy {
            RoomKeySharingPolicy::AllowTofuPinned => {
                matches!(
                    self,
                    VerificationState::TofuPinned | VerificationState::Verified
                )
            }
            RoomKeySharingPolicy::RequireVerified => matches!(self, VerificationState::Verified),
        }
    }

    pub fn is_terminal_negative(self) -> bool {
        matches!(
            self,
            VerificationState::Blocked | VerificationState::Revoked | VerificationState::Removed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTransparencyAuditResult {
    pub user_id: String,
    pub device_id: String,
    pub ed25519_key: String,
    pub mldsa_key_hash: String,
    pub audit_status: String,
    pub production_ready: bool,
}

#[derive(Debug, Clone)]
pub struct TrustedIdentity {
    pub user_id: String,
    pub device_id: String,
    pub ed25519_key: String,
    pub mldsa_key_hash: String,
    pub trust_state: String,
}

pub struct TrustStore {
    owner: String,
    path: PathBuf,
    identities: HashMap<(String, String), TrustedIdentity>,
}

pub struct TrustStoreTransaction<'a> {
    store: &'a mut TrustStore,
    staged_identities: HashMap<(String, String), TrustedIdentity>,
}

impl<'a> TrustStoreTransaction<'a> {
    pub fn verify_or_pin_expected_bundle(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        verify_or_pin_expected_bundle_in_identities(
            &self.store.owner,
            &mut self.staged_identities,
            expected,
            bundle,
        )
    }

    pub fn observe_unverified_expected_bundle(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        observe_expected_bundle_in_identities(
            &mut self.staged_identities,
            expected,
            bundle,
            VerificationState::Unverified,
        )
    }

    pub fn block_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        block_expected_device_in_identities(&mut self.staged_identities, expected)
    }

    pub fn revoke_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        set_negative_device_state_in_identities(
            &mut self.staged_identities,
            expected,
            VerificationState::Revoked,
            "revoke",
        )
    }

    pub fn remove_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        set_negative_device_state_in_identities(
            &mut self.staged_identities,
            expected,
            VerificationState::Removed,
            "remove",
        )
    }

    pub fn mark_expected_device_verified(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<()> {
        mark_expected_device_verified_in_identities(&mut self.staged_identities, expected)
    }

    pub fn mark_verified_after_safety_number_match(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        presented_safety_number: &str,
        local_bundle: &DevicePublicBundle,
        peer_bundle: &DevicePublicBundle,
    ) -> Result<()> {
        peer_bundle.verify_expected(expected)?;

        let expected_safety_number = TrustStore::expected_safety_number(local_bundle, peer_bundle);

        if normalize_safety_number(presented_safety_number)?
            != normalize_safety_number(&expected_safety_number)?
        {
            bail!(
                "safety number mismatch for {} {}",
                expected.user_id,
                expected.device_id,
            );
        }

        self.verify_or_pin_expected_bundle(expected, peer_bundle)?;
        self.mark_expected_device_verified(expected)
    }

    pub fn commit(self) -> Result<()> {
        save_identities_durable(&self.store.path, &self.staged_identities)?;
        self.store.identities = self.staged_identities;
        Ok(())
    }
}

impl TrustStore {
    pub fn load(owner: &str) -> Result<Self> {
        let dir = PathBuf::from("test_key_material").join(owner);
        fs::create_dir_all(&dir)?;

        let path = dir.join("trusted_identities.tsv");
        let identities = if path.exists() {
            parse_trust_file(&fs::read_to_string(&path)?)
                .with_context(|| format!("Unable to parse trust store: {}", path.display()))?
        } else {
            HashMap::new()
        };

        Ok(Self {
            owner: owner.to_owned(),
            path,
            identities,
        })
    }

    /// Begin a staged trust-store transaction.
    ///
    /// Production-sensitive flows should stage trust changes, finish all
    /// verification work, and call `commit()` only after the whole operation
    /// succeeds. Dropping the transaction rolls back the staged changes.
    pub fn begin_transaction(&mut self) -> TrustStoreTransaction<'_> {
        TrustStoreTransaction {
            staged_identities: self.identities.clone(),
            store: self,
        }
    }

    /// Safe TOFU/pinning API for downloaded bundles.
    ///
    /// The expected identity must come from the caller's conversation,
    /// routing, or device-list context, not from fields embedded inside
    /// the bundle itself.
    ///
    /// This prevents a malicious or inconsistent key server from returning
    /// a valid bundle belonging to another user/device under the requested
    /// lookup key.
    pub fn verify_or_pin_expected_bundle(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.verify_or_pin_expected_bundle(expected, bundle)?;
        tx.commit()
    }

    /// Observe a device bundle without authorizing it for E2EE room-key sharing.
    ///
    /// This is the Phase 5 server/device-list boundary. A server may return a
    /// valid public bundle, but E2EE core should be able to record it as
    /// `Unverified` until the product explicitly promotes it through TOFU or a
    /// safety-number/cross-signing/key-transparency verification flow.
    pub fn observe_unverified_expected_bundle(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.observe_unverified_expected_bundle(expected, bundle)?;
        tx.commit()
    }

    /// Legacy compatibility API.
    ///
    /// This preserves the old behavior: it verifies the bundle against the
    /// `user_id` and `device_id` contained inside the bundle itself.
    ///
    /// Production code should prefer `verify_or_pin_expected_bundle(...)`,
    /// where the expected user/device identity is supplied by the caller.
    pub fn verify_or_pin_bundle(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        self.verify_or_pin_expected_bundle(
            ExpectedDeviceIdentity::new(&bundle.user_id, &bundle.device_id),
            bundle,
        )
    }

    pub fn verification_state_for(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<VerificationState> {
        let key = (expected.user_id.to_owned(), expected.device_id.to_owned());

        let identity = self.identities.get(&key).ok_or_else(|| {
            anyhow!(
                "unknown device in trust store: {} {}",
                expected.user_id,
                expected.device_id,
            )
        })?;

        VerificationState::from_str(&identity.trust_state)
    }

    pub fn block_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.block_expected_device(expected)?;
        tx.commit()
    }

    pub fn revoke_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.revoke_expected_device(expected)?;
        tx.commit()
    }

    pub fn remove_expected_device(&mut self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.remove_expected_device(expected)?;
        tx.commit()
    }

    pub fn mark_expected_device_verified(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.mark_expected_device_verified(expected)?;
        tx.commit()
    }

    /// Check that the keys a caller presents are the ones recorded for `expected`, and return the
    /// device's trust state. Used to bind migration-policy authorizations to recorded identities.
    pub fn ensure_device_keys_match(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
        ed25519_key_base64: Option<&str>,
        mldsa_public_key: Option<&[u8]>,
    ) -> Result<VerificationState> {
        let key = (expected.user_id.to_owned(), expected.device_id.to_owned());
        let identity = self.identities.get(&key).ok_or_else(|| {
            anyhow!(
                "unknown device in trust store: {} {}",
                expected.user_id,
                expected.device_id
            )
        })?;
        if let Some(ed) = ed25519_key_base64 {
            if identity.ed25519_key != ed {
                bail!(
                    "device key mismatch for {} {}: ed25519",
                    expected.user_id,
                    expected.device_id
                );
            }
        }
        if let Some(pk) = mldsa_public_key {
            if identity.mldsa_key_hash != mldsa_identity_public_key_hash(pk) {
                bail!(
                    "device key mismatch for {} {}: ML-DSA",
                    expected.user_id,
                    expected.device_id
                );
            }
        }
        VerificationState::from_str(&identity.trust_state)
    }

    pub fn ensure_expected_device_can_receive_room_key(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<()> {
        self.ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::AllowTofuPinned,
        )
    }

    pub fn ensure_expected_verified_device_can_receive_room_key(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<()> {
        self.ensure_expected_device_can_receive_room_key_with_policy(
            expected,
            RoomKeySharingPolicy::RequireVerified,
        )
    }

    pub fn ensure_expected_device_can_receive_room_key_with_policy(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
        policy: RoomKeySharingPolicy,
    ) -> Result<()> {
        let state = self.verification_state_for(expected)?;

        if state.can_receive_room_key_with_policy(policy) {
            Ok(())
        } else {
            bail!(
                "room-key share rejected: device {} {} is in trust state {} under policy {:?}",
                expected.user_id,
                expected.device_id,
                state.as_str(),
                policy,
            );
        }
    }

    pub fn expected_safety_number(
        local_bundle: &DevicePublicBundle,
        peer_bundle: &DevicePublicBundle,
    ) -> String {
        Self::safety_number(local_bundle, peer_bundle)
    }

    pub fn mark_verified_after_safety_number_match(
        &mut self,
        expected: ExpectedDeviceIdentity<'_>,
        presented_safety_number: &str,
        local_bundle: &DevicePublicBundle,
        peer_bundle: &DevicePublicBundle,
    ) -> Result<()> {
        let mut tx = self.begin_transaction();
        tx.mark_verified_after_safety_number_match(
            expected,
            presented_safety_number,
            local_bundle,
            peer_bundle,
        )?;
        tx.commit()
    }

    /// Placeholder hook for future key-transparency integration.
    ///
    /// This verifies the bundle cryptographically and checks expected identity,
    /// but it does not query an append-only transparency log. Therefore
    /// `production_ready` is intentionally false.
    pub fn verify_key_transparency_placeholder(
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<KeyTransparencyAuditResult> {
        bundle.verify_expected(expected)?;

        Ok(KeyTransparencyAuditResult {
            user_id: expected.user_id.to_owned(),
            device_id: expected.device_id.to_owned(),
            ed25519_key: bundle.ed25519_key.to_base64(),
            mldsa_key_hash: mldsa_identity_public_key_hash(&bundle.mldsa_identity_public_key_bytes),
            audit_status: "placeholder-not-backed-by-transparency-log".to_owned(),
            production_ready: false,
        })
    }

    pub fn safety_number(
        local_bundle: &DevicePublicBundle,
        peer_bundle: &DevicePublicBundle,
    ) -> String {
        let mut entries = vec![
            identity_material(local_bundle),
            identity_material(peer_bundle),
        ];

        entries.sort();

        let mut hasher = Sha256::new();
        hasher.update(TRUST_STORE_SAFETY_NUMBER_HASH_DOMAIN);

        for entry in entries {
            hasher.update((entry.len() as u32).to_le_bytes());
            hasher.update(entry.as_bytes());
        }

        let digest = hasher.finalize();
        grouped_hex(&digest, 4, 12)
    }

    #[allow(dead_code)]
    fn save_durable(&self) -> Result<()> {
        save_identities_durable(&self.path, &self.identities)
    }
}

fn verify_or_pin_expected_bundle_in_identities(
    _owner: &str,
    identities: &mut HashMap<(String, String), TrustedIdentity>,
    expected: ExpectedDeviceIdentity<'_>,
    bundle: &DevicePublicBundle,
) -> Result<()> {
    observe_expected_bundle_in_identities(
        identities,
        expected,
        bundle,
        VerificationState::TofuPinned,
    )
}

fn observe_expected_bundle_in_identities(
    identities: &mut HashMap<(String, String), TrustedIdentity>,
    expected: ExpectedDeviceIdentity<'_>,
    bundle: &DevicePublicBundle,
    target_state_for_new_or_unverified: VerificationState,
) -> Result<()> {
    bundle.verify_expected(expected)?;

    let key = (expected.user_id.to_owned(), expected.device_id.to_owned());

    let current = TrustedIdentity {
        user_id: expected.user_id.to_owned(),
        device_id: expected.device_id.to_owned(),
        ed25519_key: bundle.ed25519_key.to_base64(),
        mldsa_key_hash: mldsa_identity_public_key_hash(&bundle.mldsa_identity_public_key_bytes),
        trust_state: target_state_for_new_or_unverified.as_str().to_owned(),
    };

    match identities.get_mut(&key) {
        None => {
            identities.insert(key, current);
            Ok(())
        }
        Some(existing) => {
            let existing_state = VerificationState::from_str(&existing.trust_state)?;

            if existing_state.is_terminal_negative() {
                bail!(
                    "TRUST FAILURE: device {} {} is {} and cannot be silently re-authorized",
                    expected.user_id,
                    expected.device_id,
                    existing_state.as_str(),
                );
            }

            if existing.ed25519_key != current.ed25519_key {
                bail!(
                    "TRUST FAILURE: Ed25519 identity key changed for {} {}. Possible MITM.",
                    expected.user_id,
                    expected.device_id,
                );
            }

            if existing.mldsa_key_hash != current.mldsa_key_hash {
                bail!(
                    "TRUST FAILURE: ML-DSA identity key changed for {} {}. Possible MITM.",
                    expected.user_id,
                    expected.device_id,
                );
            }

            if existing_state == VerificationState::Unverified
                && target_state_for_new_or_unverified == VerificationState::TofuPinned
            {
                existing.trust_state = VerificationState::TofuPinned.as_str().to_owned();
            }

            Ok(())
        }
    }
}

fn block_expected_device_in_identities(
    identities: &mut HashMap<(String, String), TrustedIdentity>,
    expected: ExpectedDeviceIdentity<'_>,
) -> Result<()> {
    set_negative_device_state_in_identities(
        identities,
        expected,
        VerificationState::Blocked,
        "block",
    )
}

fn set_negative_device_state_in_identities(
    identities: &mut HashMap<(String, String), TrustedIdentity>,
    expected: ExpectedDeviceIdentity<'_>,
    target_state: VerificationState,
    action_name: &str,
) -> Result<()> {
    debug_assert!(target_state.is_terminal_negative());

    let key = (expected.user_id.to_owned(), expected.device_id.to_owned());

    let identity = identities.get_mut(&key).ok_or_else(|| {
        anyhow!(
            "cannot {} unknown device: {} {}",
            action_name,
            expected.user_id,
            expected.device_id,
        )
    })?;

    identity.trust_state = target_state.as_str().to_owned();

    Ok(())
}

fn mark_expected_device_verified_in_identities(
    identities: &mut HashMap<(String, String), TrustedIdentity>,
    expected: ExpectedDeviceIdentity<'_>,
) -> Result<()> {
    let key = (expected.user_id.to_owned(), expected.device_id.to_owned());

    let identity = identities.get_mut(&key).ok_or_else(|| {
        anyhow!(
            "cannot verify unknown device: {} {}",
            expected.user_id,
            expected.device_id,
        )
    })?;

    let current_state = VerificationState::from_str(&identity.trust_state)?;

    if current_state.is_terminal_negative() {
        bail!(
            "cannot verify {} device without explicit re-enrollment flow: {} {}",
            current_state.as_str(),
            expected.user_id,
            expected.device_id,
        );
    }

    identity.trust_state = VerificationState::Verified.as_str().to_owned();

    Ok(())
}

fn save_identities_durable(
    path: &Path,
    identities: &HashMap<(String, String), TrustedIdentity>,
) -> Result<()> {
    let mut entries: Vec<&TrustedIdentity> = identities.values().collect();

    entries.sort_by(|a, b| (&a.user_id, &a.device_id).cmp(&(&b.user_id, &b.device_id)));

    let mut output = String::new();

    for entry in entries {
        validate_tsv_field("user_id", &entry.user_id)?;
        validate_tsv_field("device_id", &entry.device_id)?;
        validate_tsv_field("ed25519_key", &entry.ed25519_key)?;
        validate_tsv_field("mldsa_key_hash", &entry.mldsa_key_hash)?;
        validate_tsv_field("trust_state", &entry.trust_state)?;
        VerificationState::from_str(&entry.trust_state)?;

        output.push_str(&entry.user_id);
        output.push('\t');
        output.push_str(&entry.device_id);
        output.push('\t');
        output.push_str(&entry.ed25519_key);
        output.push('\t');
        output.push_str(&entry.mldsa_key_hash);
        output.push('\t');
        output.push_str(&entry.trust_state);
        output.push('\n');
    }

    atomic_write_durable(path, output.as_bytes())
}

fn parse_trust_file(input: &str) -> Result<HashMap<(String, String), TrustedIdentity>> {
    let mut output = HashMap::new();

    for (line_index, line) in input.lines().enumerate() {
        let line = line.trim();

        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split('\t').collect();

        if parts.len() != 5 {
            bail!("Invalid trust store line {}", line_index + 1);
        }

        for (field_name, value) in [
            ("user_id", parts[0]),
            ("device_id", parts[1]),
            ("ed25519_key", parts[2]),
            ("mldsa_key_hash", parts[3]),
            ("trust_state", parts[4]),
        ] {
            validate_tsv_field(field_name, value)
                .with_context(|| format!("Invalid trust store line {}", line_index + 1))?;
        }

        let trust_state = VerificationState::from_str(parts[4])?.as_str().to_owned();

        let identity = TrustedIdentity {
            user_id: parts[0].to_owned(),
            device_id: parts[1].to_owned(),
            ed25519_key: parts[2].to_owned(),
            mldsa_key_hash: parts[3].to_owned(),
            trust_state,
        };

        let key = (identity.user_id.clone(), identity.device_id.clone());

        if output.insert(key, identity).is_some() {
            bail!("Duplicate trust store identity on line {}", line_index + 1);
        }
    }

    Ok(output)
}

fn validate_tsv_field(field_name: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        bail!("Trust store field must not be empty: {}", field_name);
    }

    if value.contains('\t') || value.contains('\n') || value.contains('\r') {
        bail!(
            "Trust store field contains forbidden delimiter: {}",
            field_name
        );
    }

    Ok(())
}

fn normalize_safety_number(value: &str) -> Result<String> {
    let normalized: String = value
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .flat_map(|ch| ch.to_lowercase())
        .collect();

    if normalized.is_empty() {
        bail!("safety number must not be empty");
    }

    if !normalized.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("safety number contains non-hex characters");
    }

    Ok(normalized)
}

fn identity_material(bundle: &DevicePublicBundle) -> String {
    format!(
        "{}|{}|{}|{}",
        bundle.user_id,
        bundle.device_id,
        bundle.ed25519_key.to_base64(),
        mldsa_identity_public_key_hash(&bundle.mldsa_identity_public_key_bytes),
    )
}

fn atomic_write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Path has no parent: {}", path.display()))?;

    fs::create_dir_all(parent)?;

    let tmp_path = temporary_path_for(path);

    let result = (|| -> Result<()> {
        {
            let mut tmp = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| format!("Unable to create temp file: {}", tmp_path.display()))?;

            tmp.write_all(bytes)?;
            tmp.sync_all()?;
        }

        rename_replace(&tmp_path, path)?;
        sync_parent_directory(path)?;

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    result
}

fn rename_replace(from: &Path, to: &Path) -> Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(first_error) if to.exists() => {
            fs::remove_file(to).with_context(|| {
                format!(
                    "Unable to remove existing destination after rename failed: {}",
                    to.display()
                )
            })?;

            fs::rename(from, to).with_context(|| {
                format!(
                    "Unable to rename after removing existing destination: {}; first error was: {}",
                    to.display(),
                    first_error,
                )
            })
        }
        Err(error) => Err(error)
            .with_context(|| format!("Unable to rename {} -> {}", from.display(), to.display())),
    }
}

fn temporary_path_for(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("trust_store");

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    parent.join(format!(".{}.tmp.{}.{}", file_name, pid, nanos))
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Path has no parent: {}", path.display()))?;

    sync_directory(parent)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    let dir = File::open(path)?;
    dir.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

fn mldsa_identity_public_key_hash(public_key_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();

    hasher.update(TRUST_STORE_MLDSA_IDENTITY_PUBLIC_KEY_HASH_DOMAIN);
    append_hash_bytes(&mut hasher, public_key_bytes);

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

fn grouped_hex(bytes: &[u8], group_chars: usize, groups: usize) -> String {
    let full = hex(bytes);
    let wanted = group_chars * groups;
    let short: String = full.chars().take(wanted).collect();

    short
        .as_bytes()
        .chunks(group_chars)
        .map(|chunk| String::from_utf8_lossy(chunk).to_string())
        .collect::<Vec<String>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    use pqcrypto_mlkem::mlkem768;
    use vodozemac::olm::Account;

    use crate::mldsa_identity::MLDSAIdentityKeyPair;

    fn sample_device_bundle_for(user_id: &str, device_id: &str) -> DevicePublicBundle {
        let account = Account::new();
        let one_time_account = Account::new();
        let one_time_key = one_time_account.curve25519_key();

        let mldsa_identity = MLDSAIdentityKeyPair::new();
        let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

        DevicePublicBundle::create(
            user_id,
            device_id,
            &account,
            &mldsa_identity,
            one_time_key,
            &pq_public_key,
        )
        .unwrap()
    }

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

    #[test]
    fn trust_store_parser_rejects_malformed_line() {
        let input = "@alice:example.org\tALICE\tonly-three-fields\n";

        assert!(parse_trust_file(input).is_err());
    }

    #[test]
    fn trust_store_parser_rejects_duplicate_identity() {
        let input = concat!(
            "@alice:example.org\tALICE\ted-a\tmldsa-a\ttofu-pinned\n",
            "@alice:example.org\tALICE\ted-a\tmldsa-a\ttofu-pinned\n",
        );

        assert!(parse_trust_file(input).is_err());
    }

    #[test]
    fn trust_store_parser_rejects_unknown_trust_state() {
        let input = "@alice:example.org\tALICE\ted-a\tmldsa-a\tmystery\n";

        assert!(parse_trust_file(input).is_err());
    }

    #[test]
    fn trust_store_parser_accepts_single_identity() {
        let input = "@alice:example.org\tALICE\ted-a\tmldsa-a\ttofu-pinned\n";

        let parsed = parse_trust_file(input).unwrap();

        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains_key(&("@alice:example.org".to_owned(), "ALICE".to_owned())));
    }

    #[test]
    fn safety_number_is_stable_regardless_of_input_order() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let alice_view = TrustStore::safety_number(&alice, &bob);
        let bob_view = TrustStore::safety_number(&bob, &alice);

        assert_eq!(alice_view, bob_view);
        assert!(!alice_view.trim().is_empty());
    }

    #[test]
    fn safety_number_changes_when_peer_identity_key_changes() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob_original = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");
        let bob_replacement = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let original = TrustStore::safety_number(&alice, &bob_original);
        let replacement = TrustStore::safety_number(&alice, &bob_replacement);

        assert_ne!(original, replacement);
    }

    #[test]
    fn mark_verified_after_matching_safety_number_succeeds() {
        let owner = unique_owner("trust-verify-success");
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let safety_number = TrustStore::expected_safety_number(&alice, &bob);

        let mut store = TrustStore::load(&owner).unwrap();

        store
            .mark_verified_after_safety_number_match(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &safety_number,
                &alice,
                &bob,
            )
            .unwrap();

        assert_eq!(
            store
                .verification_state_for(ExpectedDeviceIdentity::new(
                    "@bob:example.org",
                    "BOB_PHONE",
                ))
                .unwrap(),
            VerificationState::Verified,
        );

        cleanup_owner(&owner);
    }

    #[test]
    fn mark_verified_after_wrong_safety_number_fails() {
        let owner = unique_owner("trust-verify-wrong-number");
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut store = TrustStore::load(&owner).unwrap();

        let result = store.mark_verified_after_safety_number_match(
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            "0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000 0000",
            &alice,
            &bob,
        );

        assert!(result.is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn blocked_device_cannot_be_marked_verified_by_normal_flow() {
        let owner = unique_owner("trust-blocked-cannot-verify");
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut store = TrustStore::load(&owner).unwrap();

        store
            .verify_or_pin_expected_bundle(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &bob,
            )
            .unwrap();

        store
            .block_expected_device(ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"))
            .unwrap();

        let safety_number = TrustStore::expected_safety_number(&alice, &bob);

        let result = store.mark_verified_after_safety_number_match(
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &safety_number,
            &alice,
            &bob,
        );

        assert!(result.is_err());
        assert!(store
            .ensure_expected_device_can_receive_room_key(ExpectedDeviceIdentity::new(
                "@bob:example.org",
                "BOB_PHONE",
            ))
            .is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn identity_key_change_after_pin_is_rejected() {
        let owner = unique_owner("trust-identity-change");
        let bob_original = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");
        let bob_replacement = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut store = TrustStore::load(&owner).unwrap();

        store
            .verify_or_pin_expected_bundle(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &bob_original,
            )
            .unwrap();

        let result = store.verify_or_pin_expected_bundle(
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob_replacement,
        );

        assert!(result.is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn key_transparency_placeholder_verifies_expected_identity_but_is_not_production_ready() {
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let audit = TrustStore::verify_key_transparency_placeholder(
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        )
        .unwrap();

        assert_eq!(audit.user_id, "@bob:example.org");
        assert_eq!(audit.device_id, "BOB_PHONE");
        assert!(!audit.production_ready);

        let wrong_identity_result = TrustStore::verify_key_transparency_placeholder(
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &bob,
        );

        assert!(wrong_identity_result.is_err());
    }
    #[test]
    fn staged_transaction_does_not_modify_store_until_commit() {
        let owner = unique_owner("trust-staged-no-commit");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut store = TrustStore::load(&owner).unwrap();

        {
            let mut tx = store.begin_transaction();
            tx.verify_or_pin_expected_bundle(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &bob,
            )
            .unwrap();
        }

        assert!(store
            .verification_state_for(ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE",))
            .is_err());

        cleanup_owner(&owner);
    }

    #[test]
    fn staged_transaction_persists_after_commit() {
        let owner = unique_owner("trust-staged-commit");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut store = TrustStore::load(&owner).unwrap();

        {
            let mut tx = store.begin_transaction();
            tx.verify_or_pin_expected_bundle(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &bob,
            )
            .unwrap();
            tx.commit().unwrap();
        }

        assert_eq!(
            store
                .verification_state_for(ExpectedDeviceIdentity::new(
                    "@bob:example.org",
                    "BOB_PHONE",
                ))
                .unwrap(),
            VerificationState::TofuPinned,
        );

        let reloaded = TrustStore::load(&owner).unwrap();
        assert_eq!(
            reloaded
                .verification_state_for(ExpectedDeviceIdentity::new(
                    "@bob:example.org",
                    "BOB_PHONE",
                ))
                .unwrap(),
            VerificationState::TofuPinned,
        );

        cleanup_owner(&owner);
    }

    #[test]
    fn safety_number_pin_and_verify_are_committed_atomically() {
        let owner = unique_owner("trust-staged-safety-atomic");
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");
        let safety_number = TrustStore::expected_safety_number(&alice, &bob);

        let mut store = TrustStore::load(&owner).unwrap();

        {
            let mut tx = store.begin_transaction();
            tx.mark_verified_after_safety_number_match(
                ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
                &safety_number,
                &alice,
                &bob,
            )
            .unwrap();
            tx.commit().unwrap();
        }

        assert_eq!(
            store
                .verification_state_for(ExpectedDeviceIdentity::new(
                    "@bob:example.org",
                    "BOB_PHONE",
                ))
                .unwrap(),
            VerificationState::Verified,
        );

        cleanup_owner(&owner);
    }
}
