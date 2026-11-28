//! Phase 8 identity-verification interface.
//!
//! This module defines the E2EE-side contract for higher-assurance device
//! identity verification. It intentionally does **not** implement a production
//! key-transparency backend, cross-signing authority, auditor, monitor, or
//! gossip protocol. Those are system/backend/app responsibilities.
//!
//! E2EE core is responsible for fail-closed evaluation of caller-supplied
//! evidence: expected identity, bundle signatures, safety-number evidence,
//! cross-signing verification results, and key-transparency verification
//! results. Production clients can use this module to avoid silently
//! downgrading from verified/transparent identities back to TOFU.

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::trust_store::VerificationState;

const PHASE8_MLDSA_IDENTITY_PUBLIC_KEY_HASH_DOMAIN: &[u8] =
    b"safe-e2ee-core-phase8-mldsa-identity-public-key-hash-v1";

/// The minimum identity-verification evidence a production flow requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityVerificationRequirement {
    /// TOFU is allowed. This is useful for low-friction onboarding but does not
    /// prove that a server has not substituted keys.
    AllowTofu,

    /// Require user-visible safety-number verification or stronger evidence.
    RequireSafetyNumberOrStronger,

    /// Require cryptographic cross-signing or key-transparency evidence.
    RequireCrossSigningOrKeyTransparency,

    /// Require key-transparency evidence specifically.
    RequireKeyTransparency,
}

/// Ordered assurance level for a device identity decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityAssuranceLevel {
    Untrusted = 0,
    TofuOnly = 1,
    SafetyNumber = 2,
    CrossSigning = 3,
    KeyTransparency = 4,
}

/// High-level verification status returned to app/product code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceIdentityVerificationStatus {
    TofuOnly,
    VerifiedBySafetyNumber,
    VerifiedByCrossSigning,
    VerifiedByKeyTransparency,
}

/// Stable fingerprint of a device public bundle.
///
/// This is public state derived from public identity keys. It is suitable for
/// comparing proof subjects, logging audit metadata, and building safety UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentityFingerprint {
    pub ed25519_key: String,
    pub mldsa_key_hash: String,
}

/// Safety-number evidence supplied by app/UI code.
///
/// E2EE core does not perform the human ceremony. It only compares the value
/// the product says the user verified with the expected value derived from the
/// participating device identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyNumberEvidence<'a> {
    pub presented: &'a str,
    pub expected: &'a str,
}

/// Result of an app/system cross-signing verification operation.
///
/// The app/system may implement account-level signing, QR verification, or a
/// Matrix-style cross-signing graph. E2EE core only checks that the verified
/// subject and identity fingerprint match the bundle being evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossSigningVerification {
    pub subject_user_id: String,
    pub subject_device_id: String,
    pub fingerprint: DeviceIdentityFingerprint,
    pub signer_user_id: String,
    pub signer_device_id: String,
    pub signature_chain_id: String,
    pub verified: bool,
}

/// Freshness/validity status for a key-transparency proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTransparencyFreshness {
    Fresh,
    Stale,
    Unknown,
}

/// Result of a system/backend key-transparency proof verification.
///
/// This object represents a proof that has already been checked against a log
/// by app/system code. E2EE core still validates that it is fresh, inclusion and
/// consistency were verified, and the proof subject/fingerprint match the
/// bundle being evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTransparencyVerification {
    pub subject_user_id: String,
    pub subject_device_id: String,
    pub fingerprint: DeviceIdentityFingerprint,
    pub log_id: String,
    pub tree_size: u64,
    pub root_hash_hex: String,
    pub inclusion_proof_verified: bool,
    pub consistency_proof_verified: bool,
    pub freshness: KeyTransparencyFreshness,
}

/// App/system-provided cross-signing verifier.
///
/// Implementations live outside this E2EE core. Test implementations may be
/// in-memory, but production implementations should verify a real
/// cross-signing chain or user verification ceremony.
pub trait CrossSigningVerifier {
    fn verify_cross_signing(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<CrossSigningVerification>;
}

/// App/system-provided key-transparency verifier.
///
/// Implementations live outside this E2EE core. A production implementation is
/// expected to verify log inclusion, log consistency, freshness, and subject
/// binding before returning `KeyTransparencyVerification`.
pub trait KeyTransparencyVerifier {
    fn verify_key_transparency(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
        bundle: &DevicePublicBundle,
    ) -> Result<KeyTransparencyVerification>;
}

/// Evidence bundle supplied by the app/system to E2EE core.
///
/// Each field is optional because different product flows may require different
/// minimum assurance. The requirement passed to
/// `evaluate_device_identity_evidence` decides which missing evidence becomes a
/// fail-closed error.
pub struct DeviceIdentityEvidence<'a> {
    pub safety_number: Option<SafetyNumberEvidence<'a>>,
    pub cross_signing: Option<&'a dyn CrossSigningVerifier>,
    pub key_transparency: Option<&'a dyn KeyTransparencyVerifier>,
    pub existing_trust_state: Option<VerificationState>,
}

impl<'a> DeviceIdentityEvidence<'a> {
    pub fn none() -> Self {
        Self {
            safety_number: None,
            cross_signing: None,
            key_transparency: None,
            existing_trust_state: None,
        }
    }

    pub fn with_existing_trust_state(mut self, state: VerificationState) -> Self {
        self.existing_trust_state = Some(state);
        self
    }

    pub fn with_safety_number(mut self, presented: &'a str, expected: &'a str) -> Self {
        self.safety_number = Some(SafetyNumberEvidence {
            presented,
            expected,
        });
        self
    }

    pub fn with_cross_signing(mut self, verifier: &'a dyn CrossSigningVerifier) -> Self {
        self.cross_signing = Some(verifier);
        self
    }

    pub fn with_key_transparency(mut self, verifier: &'a dyn KeyTransparencyVerifier) -> Self {
        self.key_transparency = Some(verifier);
        self
    }
}

impl<'a> Default for DeviceIdentityEvidence<'a> {
    fn default() -> Self {
        Self::none()
    }
}

/// Final E2EE decision after evaluating device identity evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentityVerificationDecision {
    pub user_id: String,
    pub device_id: String,
    pub status: DeviceIdentityVerificationStatus,
    pub assurance: IdentityAssuranceLevel,
    pub fingerprint: DeviceIdentityFingerprint,
    pub evidence_source: String,
    /// True when the evidence is strong enough to promote a device to
    /// `VerificationState::Verified` in a client-side trust store.
    pub can_promote_to_verified: bool,
    /// True when evidence is stronger than TOFU and therefore suitable for
    /// production identity-verification UX. This does not mean a backend KT log
    /// exists unless `status == VerifiedByKeyTransparency`.
    pub production_ready_identity_evidence: bool,
}

/// Public helper for proof implementations and tests.
pub fn device_identity_fingerprint(bundle: &DevicePublicBundle) -> DeviceIdentityFingerprint {
    DeviceIdentityFingerprint {
        ed25519_key: bundle.ed25519_key.to_base64(),
        mldsa_key_hash: mldsa_identity_public_key_hash(&bundle.mldsa_identity_public_key_bytes),
    }
}

/// Evaluate caller-supplied identity evidence for a downloaded public bundle.
///
/// SERVER boundary: the server may return a public device bundle and optional
/// proof material.
///
/// CLIENT E2EE boundary: this function verifies the bundle against the caller's
/// expected user/device identity, checks evidence subject/fingerprint binding,
/// rejects stale/invalid KT evidence, and rejects verification downgrades.
pub fn evaluate_device_identity_evidence(
    expected: ExpectedDeviceIdentity<'_>,
    bundle: &DevicePublicBundle,
    requirement: IdentityVerificationRequirement,
    evidence: DeviceIdentityEvidence<'_>,
) -> Result<DeviceIdentityVerificationDecision> {
    bundle.verify_expected(expected)?;

    reject_terminal_or_downgraded_trust_state(evidence.existing_trust_state)?;

    let fingerprint = device_identity_fingerprint(bundle);
    let mut assurance = IdentityAssuranceLevel::TofuOnly;
    let mut status = DeviceIdentityVerificationStatus::TofuOnly;
    let mut evidence_source = "tofu-only".to_owned();

    if let Some(safety_number) = evidence.safety_number {
        if safety_number.presented != safety_number.expected {
            bail!("safety-number evidence mismatch");
        }

        assurance = IdentityAssuranceLevel::SafetyNumber;
        status = DeviceIdentityVerificationStatus::VerifiedBySafetyNumber;
        evidence_source = "safety-number".to_owned();
    }

    if let Some(cross_signing) = evidence.cross_signing {
        let verification = cross_signing.verify_cross_signing(expected, bundle)?;
        validate_cross_signing_verification(expected, &fingerprint, &verification)?;

        if assurance < IdentityAssuranceLevel::CrossSigning {
            assurance = IdentityAssuranceLevel::CrossSigning;
            status = DeviceIdentityVerificationStatus::VerifiedByCrossSigning;
            evidence_source = format!(
                "cross-signing:{}:{}",
                verification.signer_user_id, verification.signature_chain_id
            );
        }
    }

    if let Some(key_transparency) = evidence.key_transparency {
        let verification = key_transparency.verify_key_transparency(expected, bundle)?;
        validate_key_transparency_verification(expected, &fingerprint, &verification)?;

        assurance = IdentityAssuranceLevel::KeyTransparency;
        status = DeviceIdentityVerificationStatus::VerifiedByKeyTransparency;
        evidence_source = format!(
            "key-transparency:{}:{}",
            verification.log_id, verification.tree_size
        );
    }

    ensure_requirement_satisfied(requirement, assurance)?;

    if matches!(
        evidence.existing_trust_state,
        Some(VerificationState::Verified)
    ) && assurance == IdentityAssuranceLevel::TofuOnly
    {
        bail!(
            "identity evidence downgrade rejected: existing verified device only has TOFU evidence"
        );
    }

    Ok(DeviceIdentityVerificationDecision {
        user_id: expected.user_id.to_owned(),
        device_id: expected.device_id.to_owned(),
        status,
        assurance,
        fingerprint,
        evidence_source,
        can_promote_to_verified: assurance >= IdentityAssuranceLevel::SafetyNumber,
        production_ready_identity_evidence: assurance >= IdentityAssuranceLevel::SafetyNumber,
    })
}

fn reject_terminal_or_downgraded_trust_state(state: Option<VerificationState>) -> Result<()> {
    match state {
        Some(state) if state.is_terminal_negative() => {
            bail!(
                "identity evidence rejected: device is in terminal trust state {}",
                state.as_str()
            );
        }
        Some(VerificationState::Verified) => {
            // The caller may still provide safety/cross-signing/KT evidence and
            // pass; the actual downgrade check happens after we know assurance.
            Ok(())
        }
        _ => Ok(()),
    }
}

fn ensure_requirement_satisfied(
    requirement: IdentityVerificationRequirement,
    assurance: IdentityAssuranceLevel,
) -> Result<()> {
    let required = match requirement {
        IdentityVerificationRequirement::AllowTofu => IdentityAssuranceLevel::TofuOnly,
        IdentityVerificationRequirement::RequireSafetyNumberOrStronger => {
            IdentityAssuranceLevel::SafetyNumber
        }
        IdentityVerificationRequirement::RequireCrossSigningOrKeyTransparency => {
            IdentityAssuranceLevel::CrossSigning
        }
        IdentityVerificationRequirement::RequireKeyTransparency => {
            IdentityAssuranceLevel::KeyTransparency
        }
    };

    if assurance < required {
        bail!(
            "identity evidence requirement not met: required {:?}, got {:?}",
            required,
            assurance,
        );
    }

    Ok(())
}

fn validate_cross_signing_verification(
    expected: ExpectedDeviceIdentity<'_>,
    expected_fingerprint: &DeviceIdentityFingerprint,
    verification: &CrossSigningVerification,
) -> Result<()> {
    if !verification.verified {
        bail!("cross-signing proof was not verified by the caller");
    }

    validate_subject_binding(
        expected,
        expected_fingerprint,
        &verification.subject_user_id,
        &verification.subject_device_id,
        &verification.fingerprint,
        "cross-signing",
    )
}

fn validate_key_transparency_verification(
    expected: ExpectedDeviceIdentity<'_>,
    expected_fingerprint: &DeviceIdentityFingerprint,
    verification: &KeyTransparencyVerification,
) -> Result<()> {
    if !verification.inclusion_proof_verified {
        bail!("key-transparency inclusion proof was not verified");
    }

    if !verification.consistency_proof_verified {
        bail!("key-transparency consistency proof was not verified");
    }

    if verification.tree_size == 0 {
        bail!("key-transparency proof has empty tree size");
    }

    if verification.root_hash_hex.is_empty() {
        bail!("key-transparency proof has empty root hash");
    }

    match verification.freshness {
        KeyTransparencyFreshness::Fresh => {}
        KeyTransparencyFreshness::Stale => bail!("key-transparency proof is stale"),
        KeyTransparencyFreshness::Unknown => bail!("key-transparency proof freshness is unknown"),
    }

    validate_subject_binding(
        expected,
        expected_fingerprint,
        &verification.subject_user_id,
        &verification.subject_device_id,
        &verification.fingerprint,
        "key-transparency",
    )
}

fn validate_subject_binding(
    expected: ExpectedDeviceIdentity<'_>,
    expected_fingerprint: &DeviceIdentityFingerprint,
    subject_user_id: &str,
    subject_device_id: &str,
    fingerprint: &DeviceIdentityFingerprint,
    proof_kind: &str,
) -> Result<()> {
    if subject_user_id != expected.user_id || subject_device_id != expected.device_id {
        bail!(
            "{} proof subject mismatch: expected {} {}, got {} {}",
            proof_kind,
            expected.user_id,
            expected.device_id,
            subject_user_id,
            subject_device_id,
        );
    }

    if fingerprint != expected_fingerprint {
        bail!(
            "{} proof fingerprint does not match bundle identity",
            proof_kind
        );
    }

    Ok(())
}

fn mldsa_identity_public_key_hash(public_key_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PHASE8_MLDSA_IDENTITY_PUBLIC_KEY_HASH_DOMAIN);
    hasher.update(public_key_bytes);
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
