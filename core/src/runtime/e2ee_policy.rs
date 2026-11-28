use anyhow::{bail, Result};

use crate::protocol_frame::{CipherSuite, FRAME_MAGIC};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2eeProfile {
    LegacyMigration,
    Production,
}

#[derive(Debug, Clone, Copy)]
pub struct E2eePolicy {
    pub profile: E2eeProfile,

    /// Legacy migration/test-support may allow legacy payloads.
    /// Production should reject non-canonical frames.
    pub allow_legacy_frames: bool,

    /// Production should require post-quantum capable protocol paths.
    pub require_post_quantum: bool,

    /// Downloaded bundles must be verified against externally expected
    /// user_id/device_id, not only against embedded bundle fields.
    pub require_expected_identity_verification: bool,

    /// Identity changes must fail closed in production.
    pub fail_on_identity_change: bool,

    /// Missing PQ prekeys must not silently downgrade to classical-only mode.
    pub fail_on_missing_pq_prekey: bool,

    /// Room-key distribution must use PQ-protected one-to-one transport.
    pub require_pq_room_key_transport: bool,
}

impl E2eePolicy {
    pub const fn production() -> Self {
        Self {
            profile: E2eeProfile::Production,
            allow_legacy_frames: false,
            require_post_quantum: true,
            require_expected_identity_verification: true,
            fail_on_identity_change: true,
            fail_on_missing_pq_prekey: true,
            require_pq_room_key_transport: true,
        }
    }

    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub const fn legacy_migration() -> Self {
        Self {
            profile: E2eeProfile::LegacyMigration,
            allow_legacy_frames: true,
            require_post_quantum: true,
            require_expected_identity_verification: false,
            fail_on_identity_change: true,
            fail_on_missing_pq_prekey: false,
            require_pq_room_key_transport: false,
        }
    }

    pub fn is_production(self) -> bool {
        matches!(self.profile, E2eeProfile::Production)
    }

    pub fn ensure_canonical_frame(self, input: &[u8], context: &str) -> Result<()> {
        if !self.allow_legacy_frames && !input.starts_with(&FRAME_MAGIC) {
            bail!(
                "{} rejected: production policy requires canonical MPQFRAME input",
                context
            );
        }

        Ok(())
    }

    pub fn ensure_cipher_suite(self, suite: CipherSuite, context: &str) -> Result<()> {
        if self.require_post_quantum
            && suite != CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
        {
            bail!(
                "{} rejected: production policy requires the ML-KEM/X25519/XChaCha20/HKDF/Ed25519/ML-DSA cipher suite",
                context
            );
        }

        Ok(())
    }

    pub fn ensure_pq_prekey_available<T>(self, prekey: Option<T>, context: &str) -> Result<T> {
        match prekey {
            Some(value) => Ok(value),
            None if self.fail_on_missing_pq_prekey => {
                bail!(
                    "{} rejected: production policy requires PQ prekey and forbids downgrade",
                    context
                )
            }
            None => bail!("{} failed: PQ prekey unavailable", context),
        }
    }

    pub fn ensure_identity_change_allowed(
        self,
        identity_changed: bool,
        context: &str,
    ) -> Result<()> {
        if identity_changed && self.fail_on_identity_change {
            bail!(
                "{} rejected: production policy fails closed on identity change",
                context
            );
        }

        Ok(())
    }

    pub fn ensure_pq_room_key_transport(self, is_pq_protected: bool) -> Result<()> {
        if self.require_pq_room_key_transport && !is_pq_protected {
            bail!(
                "room-key distribution rejected: production policy requires PQ-protected transport"
            );
        }

        Ok(())
    }
}

impl Default for E2eePolicy {
    fn default() -> Self {
        Self::production()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_policy_rejects_legacy_input() {
        let policy = E2eePolicy::production();

        let legacy_bytes = vec![1, 2, 3, 4];

        let result = policy.ensure_canonical_frame(&legacy_bytes, "HybridEnvelope");

        assert!(result.is_err());
    }

    #[test]
    fn legacy_migration_policy_allows_legacy_input() {
        let policy = E2eePolicy::legacy_migration();

        let legacy_bytes = vec![1, 2, 3, 4];

        let result = policy.ensure_canonical_frame(&legacy_bytes, "HybridEnvelope");

        assert!(result.is_ok());
    }

    #[test]
    fn production_policy_accepts_canonical_prefix() {
        let policy = E2eePolicy::production();

        let canonical_like = b"MPQFRAMEpayload";

        let result = policy.ensure_canonical_frame(canonical_like, "HybridEnvelope");

        assert!(result.is_ok());
    }

    #[test]
    fn production_policy_rejects_missing_pq_prekey() {
        let policy = E2eePolicy::production();

        let result = policy.ensure_pq_prekey_available::<Vec<u8>>(None, "claim_pq_epoch_prekey");

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_available_pq_prekey() {
        let policy = E2eePolicy::production();

        let result =
            policy.ensure_pq_prekey_available(Some(vec![1, 2, 3]), "claim_pq_epoch_prekey");

        assert!(result.is_ok());
    }

    #[test]
    fn production_policy_rejects_non_pq_room_key_transport() {
        let policy = E2eePolicy::production();

        let result = policy.ensure_pq_room_key_transport(false);

        assert!(result.is_err());
    }

    #[test]
    fn legacy_migration_policy_allows_non_pq_room_key_transport() {
        let policy = E2eePolicy::legacy_migration();

        let result = policy.ensure_pq_room_key_transport(false);

        assert!(result.is_ok());
    }

    #[test]
    fn production_policy_rejects_identity_change() {
        let policy = E2eePolicy::production();

        let result = policy.ensure_identity_change_allowed(true, "trust_store");

        assert!(result.is_err());
    }
}
