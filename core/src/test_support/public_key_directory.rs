use std::collections::{HashMap, VecDeque};

use anyhow::{anyhow, bail, Result};

use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::e2ee_policy::E2eePolicy;
use crate::general_sparse_pq::PQEpochPreKeyPublic;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DeviceKey {
    user_id: String,
    device_id: String,
}

impl DeviceKey {
    fn new(user_id: &str, device_id: &str) -> Self {
        Self {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
        }
    }
}

/// In-memory public-key directory:
///
/// The server stores PUBLIC data only:
/// - serialized DevicePublicBundle
/// - PQ epoch public prekeys
///
/// The server does not have:
/// - Olm private account
/// - PQ private prekeys
/// - EC private keys
/// - session keys
/// - message keys
///
/// Sau canonical Frame refactor:
///
/// - New DevicePublicBundle values are published as canonical Frames:
///
/// ```text
/// Frame {
///   protocol_version = V2,
///   cipher_suite     = canonical suite,
///   frame_type       = DevicePublicBundle,
///   payload          = legacy/current DevicePublicBundle v2 bytes
/// }
/// ```
///
/// - The compatibility download path can still read both canonical and legacy forms.
/// - The production policy path accepts canonical MPQFRAME only.
pub struct InMemoryPublicKeyDirectory {
    device_bundles: HashMap<DeviceKey, Vec<u8>>,
    pq_epoch_prekeys: HashMap<DeviceKey, VecDeque<PQEpochPreKeyPublic>>,
}

impl Default for InMemoryPublicKeyDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryPublicKeyDirectory {
    pub fn new() -> Self {
        Self {
            device_bundles: HashMap::new(),
            pq_epoch_prekeys: HashMap::new(),
        }
    }

    /// New publishing format: canonical global Frame.
    ///
    /// This is the preferred function for new code.
    pub fn publish_device_bundle(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        let key = DeviceKey::new(&bundle.user_id, &bundle.device_id);

        let bundle_bytes = bundle.to_canonical_frame_bytes()?;

        self.device_bundles.insert(key, bundle_bytes);

        Ok(())
    }

    /// Legacy publishing format: legacy/current payload without the global Frame.
    ///
    /// Retained for compatibility tests or simulation of older server data.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn publish_device_bundle_legacy(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        let key = DeviceKey::new(&bundle.user_id, &bundle.device_id);

        let bundle_bytes = bundle.to_bytes()?;

        self.device_bundles.insert(key, bundle_bytes);

        Ok(())
    }

    pub fn download_device_bundle_bytes(&self, user_id: &str, device_id: &str) -> Result<Vec<u8>> {
        let key = DeviceKey::new(user_id, device_id);

        self.device_bundles
            .get(&key)
            .cloned()
            .ok_or_else(|| anyhow!("Device bundle not found for {} {}", user_id, device_id))
    }

    /// Production default download parser.
    ///
    /// This accepts canonical MPQFRAME bytes only. Use the explicit
    /// legacy/migration helper when reading old server data.
    pub fn download_device_bundle(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bundle_bytes = self.download_device_bundle_bytes(user_id, device_id)?;

        DevicePublicBundle::from_bytes(&bundle_bytes)
    }

    /// Explicit legacy/migration download helper.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    #[allow(deprecated)]
    pub fn download_device_bundle_legacy_migration(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bundle_bytes = self.download_device_bundle_bytes(user_id, device_id)?;

        DevicePublicBundle::from_canonical_or_legacy_bytes(&bundle_bytes)
    }

    /// Download and verify the bundle against the caller-supplied expected identity.
    ///
    /// This prevents a malicious or corrupt key server from returning a bundle
    /// that is signature-valid but belongs to a different user/device.
    ///
    /// Default behavior is production-strict and accepts canonical MPQFRAME bytes only.
    pub fn download_verified_device_bundle(
        &self,
        expected_user_id: &str,
        expected_device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bundle_bytes =
            self.download_device_bundle_bytes(expected_user_id, expected_device_id)?;

        let bundle = DevicePublicBundle::from_bytes(&bundle_bytes)?;

        bundle.verify_expected(ExpectedDeviceIdentity::new(
            expected_user_id,
            expected_device_id,
        ))?;

        Ok(bundle)
    }

    /// Downloads, parses, and verifies a device bundle according to the supplied E2EE policy.
    ///
    /// Production policy rejects legacy/non-canonical bundle bytes and requires
    /// expected user/device identity verification.
    pub fn download_verified_device_bundle_with_policy(
        &self,
        policy: E2eePolicy,
        expected_user_id: &str,
        expected_device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bundle_bytes =
            self.download_device_bundle_bytes(expected_user_id, expected_device_id)?;

        DevicePublicBundle::parse_downloaded_bundle_with_policy(
            policy,
            &bundle_bytes,
            expected_user_id,
            expected_device_id,
        )
    }

    pub fn upload_pq_epoch_prekeys(
        &mut self,
        user_id: &str,
        device_id: &str,
        prekeys: Vec<PQEpochPreKeyPublic>,
    ) -> Result<()> {
        let key = DeviceKey::new(user_id, device_id);

        let queue = self.pq_epoch_prekeys.entry(key).or_default();

        for prekey in prekeys {
            queue.push_back(prekey);
        }

        Ok(())
    }

    /// Claim PQ epoch public prekeys atomically.
    ///
    /// A production server must ensure:
    ///
    /// - a prekey is issued to only one claimant
    /// - the prekey is removed from the pool after a successful claim
    ///
    /// This prototype models the behavior with pop_front().
    pub fn claim_pq_epoch_prekeys(
        &mut self,
        user_id: &str,
        device_id: &str,
        count: usize,
    ) -> Result<Vec<PQEpochPreKeyPublic>> {
        let key = DeviceKey::new(user_id, device_id);

        let queue = self.pq_epoch_prekeys.get_mut(&key).ok_or_else(|| {
            anyhow!(
                "PQ epoch prekey pool not found for {} {}",
                user_id,
                device_id
            )
        })?;

        if queue.len() < count {
            bail!(
                "Not enough PQ epoch prekeys for {} {}. requested={}, available={}",
                user_id,
                device_id,
                count,
                queue.len()
            );
        }

        let mut claimed = Vec::new();

        for _ in 0..count {
            let prekey = queue
                .pop_front()
                .ok_or_else(|| anyhow!("PQ prekey queue unexpectedly empty"))?;

            claimed.push(prekey);
        }

        Ok(claimed)
    }

    pub fn pq_prekey_count(&self, user_id: &str, device_id: &str) -> usize {
        let key = DeviceKey::new(user_id, device_id);

        self.pq_epoch_prekeys
            .get(&key)
            .map(|queue| queue.len())
            .unwrap_or(0)
    }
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

    #[test]
    fn production_policy_rejects_legacy_device_bundle() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = InMemoryPublicKeyDirectory::new();
        server.publish_device_bundle_legacy(&bundle).unwrap();

        let result = server.download_verified_device_bundle_with_policy(
            E2eePolicy::production(),
            "@bob:example.org",
            "BOB_PHONE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_canonical_device_bundle() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = InMemoryPublicKeyDirectory::new();
        server.publish_device_bundle(&bundle).unwrap();

        let downloaded = server
            .download_verified_device_bundle_with_policy(
                E2eePolicy::production(),
                "@bob:example.org",
                "BOB_PHONE",
            )
            .unwrap();

        downloaded
            .verify_expected(ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"))
            .unwrap();
    }

    #[test]
    fn legacy_migration_policy_accepts_legacy_device_bundle() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = InMemoryPublicKeyDirectory::new();
        server.publish_device_bundle_legacy(&bundle).unwrap();

        let downloaded = server
            .download_verified_device_bundle_with_policy(
                E2eePolicy::legacy_migration(),
                "@bob:example.org",
                "BOB_PHONE",
            )
            .unwrap();

        downloaded
            .verify_expected(ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"))
            .unwrap();
    }

    #[test]
    fn production_policy_rejects_wrong_identity_even_with_canonical_bundle() {
        let bob_bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = InMemoryPublicKeyDirectory::new();

        // Simulate malicious/corrupt key server:
        // store Bob's valid canonical bundle under Alice's lookup key.
        server.device_bundles.insert(
            DeviceKey::new("@alice:example.org", "ALICE_PHONE"),
            bob_bundle.to_canonical_frame_bytes().unwrap(),
        );

        let result = server.download_verified_device_bundle_with_policy(
            E2eePolicy::production(),
            "@alice:example.org",
            "ALICE_PHONE",
        );

        assert!(result.is_err());
    }
}
