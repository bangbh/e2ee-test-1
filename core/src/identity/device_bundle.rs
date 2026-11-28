#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;

use anyhow::{anyhow, bail, Result};

use pqcrypto_mlkem::mlkem768;

use vodozemac::{olm::Account, Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

use crate::e2ee_policy::E2eePolicy;
use crate::mldsa_identity::{verify_detached as verify_mldsa_detached, MLDSAIdentityKeyPair};
use crate::protocol_encoding::{
    append_bytes as enc_append_bytes, append_string, append_u8, Decoder, ProtocolEncodingError,
};
#[cfg(any(test, not(feature = "production")))]
use crate::protocol_frame::FRAME_MAGIC;
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};
use crate::signed_pq_key::SignedPQPublicKey;

const DEVICE_BUNDLE_SIGNING_DOMAIN: &[u8] =
    b"matrix-vodozemac-dual-signed-device-public-bundle-mlkem768-v2";

const DEVICE_BUNDLE_VERSION: u8 = 2;

#[derive(Debug, Clone)]
pub struct DevicePublicBundle {
    pub user_id: String,
    pub device_id: String,

    pub curve25519_key: Curve25519PublicKey,
    pub ed25519_key: Ed25519PublicKey,
    pub mldsa_identity_public_key_bytes: Vec<u8>,

    pub one_time_key: Curve25519PublicKey,

    pub signed_pq_key_bundle_bytes: Vec<u8>,

    pub bundle_ed25519_signature: Ed25519Signature,
    pub bundle_mldsa_signature_bytes: Vec<u8>,
}

/// Caller-supplied expected identity for a downloaded device bundle.
///
/// The values in this struct must come from the application routing,
/// conversation, or device-list context, not from the bundle itself.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedDeviceIdentity<'a> {
    pub user_id: &'a str,
    pub device_id: &'a str,
}

impl<'a> ExpectedDeviceIdentity<'a> {
    pub fn new(user_id: &'a str, device_id: &'a str) -> Self {
        Self { user_id, device_id }
    }
}

impl DevicePublicBundle {
    pub fn create(
        user_id: &str,
        device_id: &str,
        account: &Account,
        mldsa_identity: &MLDSAIdentityKeyPair,
        one_time_key: Curve25519PublicKey,
        pq_public_key: &mlkem768::PublicKey,
    ) -> Result<Self> {
        let curve25519_key = account.curve25519_key();
        let ed25519_key = account.ed25519_key();
        let mldsa_identity_public_key_bytes = mldsa_identity.public_key_bytes();

        let signed_pq_key =
            SignedPQPublicKey::sign_mlkem768(account, mldsa_identity, device_id, pq_public_key);

        // The signed PQ key remains stored inside the bundle in the legacy payload form.
        // The canonical Frame is added around DevicePublicBundle.
        let signed_pq_key_bundle_bytes = signed_pq_key.to_bytes()?;

        let signing_payload = build_device_bundle_signing_payload(
            user_id,
            device_id,
            &curve25519_key,
            &ed25519_key,
            &mldsa_identity_public_key_bytes,
            &one_time_key,
            &signed_pq_key_bundle_bytes,
        );

        let bundle_ed25519_signature = account.sign(&signing_payload);
        let bundle_mldsa_signature_bytes = mldsa_identity.sign(&signing_payload);

        Ok(Self {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),

            curve25519_key,
            ed25519_key,
            mldsa_identity_public_key_bytes,

            one_time_key,

            signed_pq_key_bundle_bytes,

            bundle_ed25519_signature,
            bundle_mldsa_signature_bytes,
        })
    }

    pub fn verify(&self, expected_user_id: &str, expected_device_id: &str) -> Result<()> {
        if self.user_id != expected_user_id {
            bail!(
                "User id mismatch. expected={}, got={}",
                expected_user_id,
                self.user_id
            );
        }

        if self.device_id != expected_device_id {
            bail!(
                "Device id mismatch. expected={}, got={}",
                expected_device_id,
                self.device_id
            );
        }

        let signing_payload = build_device_bundle_signing_payload(
            &self.user_id,
            &self.device_id,
            &self.curve25519_key,
            &self.ed25519_key,
            &self.mldsa_identity_public_key_bytes,
            &self.one_time_key,
            &self.signed_pq_key_bundle_bytes,
        );

        self.ed25519_key
            .verify(&signing_payload, &self.bundle_ed25519_signature)
            .map_err(|e| {
                anyhow!("Device public bundle Ed25519 signature verification failed: {e}")
            })?;

        verify_mldsa_detached(
            &self.mldsa_identity_public_key_bytes,
            &signing_payload,
            &self.bundle_mldsa_signature_bytes,
        )?;

        // signed_pq_key_bundle_bytes is an embedded DevicePublicBundle payload.
        // The outer DevicePublicBundle is canonical MPQFRAME in production.
        let signed_pq_key = SignedPQPublicKey::from_legacy_bytes(&self.signed_pq_key_bundle_bytes)?;

        signed_pq_key.verify(
            &self.device_id,
            self.ed25519_key,
            &self.mldsa_identity_public_key_bytes,
        )?;

        Ok(())
    }

    /// Verifies this bundle against caller-supplied expected identity.
    ///
    /// This is the safe API for downloaded bundles. The expected user/device
    /// identifiers must come from the caller's routing, device-list, or
    /// conversation context, not from fields embedded inside the bundle itself.
    pub fn verify_expected(&self, expected: ExpectedDeviceIdentity<'_>) -> Result<()> {
        self.verify(expected.user_id, expected.device_id)
    }

    pub fn verify_with_trusted_identity(
        &self,
        expected_user_id: &str,
        expected_device_id: &str,
        trusted_ed25519_key: Ed25519PublicKey,
        trusted_mldsa_public_key_bytes: &[u8],
    ) -> Result<()> {
        if self.ed25519_key != trusted_ed25519_key {
            bail!("Device Ed25519 identity key does not match trusted key");
        }

        if self.mldsa_identity_public_key_bytes != trusted_mldsa_public_key_bytes {
            bail!("Device ML-DSA identity key does not match trusted key");
        }

        self.verify(expected_user_id, expected_device_id)?;

        Ok(())
    }

    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(
        note = "Phase 1: use verified_pq_public_key_for with ExpectedDeviceIdentity in production"
    )]
    pub fn verified_pq_public_key(&self) -> Result<mlkem768::PublicKey> {
        self.verify(&self.user_id, &self.device_id)?;

        // signed_pq_key_bundle_bytes is an embedded DevicePublicBundle payload.
        // The outer DevicePublicBundle is canonical MPQFRAME in production.
        let signed_pq_key = SignedPQPublicKey::from_legacy_bytes(&self.signed_pq_key_bundle_bytes)?;

        signed_pq_key.to_mlkem768_public_key()
    }

    /// Verifies the bundle against caller-supplied expected identity and then
    /// extracts the verified ML-KEM-768 public key.
    ///
    /// Production session setup should use this method instead of
    /// `verified_pq_public_key()`, because this method prevents a malicious
    /// or inconsistent key server from substituting a valid bundle belonging
    /// to a different user/device.
    pub fn verified_pq_public_key_for(
        &self,
        expected: ExpectedDeviceIdentity<'_>,
    ) -> Result<mlkem768::PublicKey> {
        self.verify_expected(expected)?;

        // signed_pq_key_bundle_bytes is an embedded DevicePublicBundle payload.
        // The outer DevicePublicBundle is canonical MPQFRAME in production.
        let signed_pq_key = SignedPQPublicKey::from_legacy_bytes(&self.signed_pq_key_bundle_bytes)?;

        signed_pq_key.to_mlkem768_public_key()
    }

    /// Legacy/current v2 payload format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let curve_key_b64 = self.curve25519_key.to_base64();
        let ed_key_b64 = self.ed25519_key.to_base64();
        let one_time_key_b64 = self.one_time_key.to_base64();

        let mut output = Vec::new();

        append_u8(&mut output, DEVICE_BUNDLE_VERSION);

        append_string(&mut output, &self.user_id)
            .map_err(|err| encoding_err("Failed to encode user_id", err))?;

        append_string(&mut output, &self.device_id)
            .map_err(|err| encoding_err("Failed to encode device_id", err))?;

        append_string(&mut output, &curve_key_b64)
            .map_err(|err| encoding_err("Failed to encode Curve25519 key", err))?;

        append_string(&mut output, &ed_key_b64)
            .map_err(|err| encoding_err("Failed to encode Ed25519 key", err))?;

        enc_append_bytes(&mut output, &self.mldsa_identity_public_key_bytes)
            .map_err(|err| encoding_err("Failed to encode ML-DSA identity public key", err))?;

        append_string(&mut output, &one_time_key_b64)
            .map_err(|err| encoding_err("Failed to encode one-time Curve25519 key", err))?;

        enc_append_bytes(&mut output, &self.signed_pq_key_bundle_bytes)
            .map_err(|err| encoding_err("Failed to encode signed PQ key bundle", err))?;

        output.extend_from_slice(&self.bundle_ed25519_signature.to_bytes());

        enc_append_bytes(&mut output, &self.bundle_mldsa_signature_bytes)
            .map_err(|err| encoding_err("Failed to encode bundle ML-DSA signature", err))?;

        Ok(output)
    }

    /// Production-strict public parser.
    ///
    /// The default parser accepts canonical MPQFRAME bytes only. Legacy payload
    /// parsing is available only through the explicit migration parser.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_canonical_frame_bytes(input)
    }

    /// Explicit legacy/current parser.
    ///
    /// Use this function only when the input is known to be a legacy payload without the global Frame.
    pub(crate) fn from_legacy_bytes(input: &[u8]) -> Result<Self> {
        let mut decoder = Decoder::new(input);

        let version = decoder
            .read_u8()
            .map_err(|err| encoding_err("Device bundle missing version", err))?;

        if version != DEVICE_BUNDLE_VERSION {
            bail!("Unsupported device bundle version: {}", version);
        }

        let user_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read user_id", err))?;

        let device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read device_id", err))?;

        let curve_key_b64 = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read Curve25519 key", err))?;

        let ed_key_b64 = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read Ed25519 key", err))?;

        let mldsa_identity_public_key_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read ML-DSA identity public key", err))?;

        let one_time_key_b64 = decoder
            .read_string()
            .map_err(|err| encoding_err("Failed to read one-time Curve25519 key", err))?;

        let signed_pq_key_bundle_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read signed PQ key bundle", err))?;

        let bundle_ed25519_signature_bytes = decoder.read_fixed::<64>().map_err(|err| {
            encoding_err(
                "Device bundle truncated while reading Ed25519 signature",
                err,
            )
        })?;

        let bundle_ed25519_signature =
            Ed25519Signature::from_slice(&bundle_ed25519_signature_bytes)
                .map_err(|e| anyhow!("Invalid bundle Ed25519 signature: {e}"))?;

        let bundle_mldsa_signature_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("Failed to read bundle ML-DSA signature", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("Device bundle length mismatch", err))?;

        let curve25519_key = Curve25519PublicKey::from_base64(&curve_key_b64)
            .map_err(|e| anyhow!("Invalid Curve25519 public key: {e}"))?;

        let ed25519_key = Ed25519PublicKey::from_base64(&ed_key_b64)
            .map_err(|e| anyhow!("Invalid Ed25519 public key: {e}"))?;

        let one_time_key = Curve25519PublicKey::from_base64(&one_time_key_b64)
            .map_err(|e| anyhow!("Invalid one-time Curve25519 key: {e}"))?;

        Ok(Self {
            user_id,
            device_id,

            curve25519_key,
            ed25519_key,
            mldsa_identity_public_key_bytes,

            one_time_key,

            signed_pq_key_bundle_bytes,

            bundle_ed25519_signature,
            bundle_mldsa_signature_bytes,
        })
    }

    /// Create the canonical global Frame for DevicePublicBundle v2.
    pub fn to_canonical_frame(&self) -> Result<Frame> {
        let payload = self.to_bytes()?;

        Ok(Frame::canonical(
            ProtocolVersion::V2,
            FrameType::DevicePublicBundle,
            payload,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V2,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::DevicePublicBundle,
        )?;

        Self::from_legacy_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        let frame = Frame::from_bytes(input)?;

        Self::from_canonical_frame(&frame)
    }

    /// Compatibility helper:
    ///
    /// - If the input is a new canonical Frame, parse it as a Frame.
    /// - If the input is a legacy/current v2 payload, parse it with `from_legacy_bytes`.
    #[cfg(any(test, not(feature = "production")))]
    #[deprecated(
        note = "Phase 1: production must use from_canonical_frame_bytes or parse_downloaded_bundle_with_policy"
    )]
    pub fn from_canonical_or_legacy_bytes(input: &[u8]) -> Result<Self> {
        if input.starts_with(&FRAME_MAGIC) {
            Self::from_canonical_frame_bytes(input)
        } else {
            Self::from_legacy_bytes(input)
        }
    }

    /// Parses a downloaded device bundle according to the supplied E2EE policy
    /// and verifies it against caller-supplied expected identity.
    ///
    /// Production policy rejects legacy/non-canonical bundle bytes and only
    /// accepts canonical MPQFRAME input.
    #[allow(deprecated)]
    pub fn parse_downloaded_bundle_with_policy(
        policy: E2eePolicy,
        bundle_bytes: &[u8],
        expected_user_id: &str,
        expected_device_id: &str,
    ) -> Result<Self> {
        policy.ensure_canonical_frame(bundle_bytes, "DevicePublicBundle")?;

        let bundle = if policy.allow_legacy_frames {
            #[cfg(any(test, not(feature = "production")))]
            {
                Self::from_canonical_or_legacy_bytes(bundle_bytes)?
            }
            #[cfg(all(feature = "production", not(test)))]
            {
                anyhow::bail!(
                    "DevicePublicBundle rejected: legacy parsing is not compiled in production"
                );
            }
        } else {
            Self::from_canonical_frame_bytes(bundle_bytes)?
        };

        bundle.verify_expected(ExpectedDeviceIdentity::new(
            expected_user_id,
            expected_device_id,
        ))?;

        Ok(bundle)
    }
}

fn build_device_bundle_signing_payload(
    user_id: &str,
    device_id: &str,
    curve25519_key: &Curve25519PublicKey,
    ed25519_key: &Ed25519PublicKey,
    mldsa_identity_public_key_bytes: &[u8],
    one_time_key: &Curve25519PublicKey,
    signed_pq_key_bundle_bytes: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::new();

    payload.extend_from_slice(DEVICE_BUNDLE_SIGNING_DOMAIN);

    append_string(&mut payload, user_id).expect("user_id length fits u32");
    append_string(&mut payload, device_id).expect("device_id length fits u32");
    append_string(&mut payload, &curve25519_key.to_base64()).expect("curve key length fits u32");
    append_string(&mut payload, &ed25519_key.to_base64()).expect("ed key length fits u32");

    enc_append_bytes(&mut payload, mldsa_identity_public_key_bytes)
        .expect("ML-DSA key length fits u32");

    append_string(&mut payload, &one_time_key.to_base64()).expect("one-time key length fits u32");

    enc_append_bytes(&mut payload, signed_pq_key_bundle_bytes)
        .expect("signed pq key bundle length fits u32");

    payload
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow!("{}: {:?}", context, err)
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub(crate) struct FakeKeyServer {
    bundles: HashMap<(String, String), Vec<u8>>,
}

#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code)]
impl FakeKeyServer {
    pub fn new() -> Self {
        Self {
            bundles: HashMap::new(),
        }
    }

    /// Production default publish: canonical MPQFRAME bytes only.
    pub fn publish_device_bundle(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        self.publish_device_bundle_canonical(bundle)
    }

    /// Explicit legacy/migration publish helper.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    pub fn publish_device_bundle_legacy(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        let key = (bundle.user_id.clone(), bundle.device_id.clone());

        let bundle_bytes = bundle.to_bytes()?;

        self.bundles.insert(key, bundle_bytes);

        Ok(())
    }

    /// Publish using the new canonical Frame.
    pub fn publish_device_bundle_canonical(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        let key = (bundle.user_id.clone(), bundle.device_id.clone());

        let bundle_bytes = bundle.to_canonical_frame_bytes()?;

        self.bundles.insert(key, bundle_bytes);

        Ok(())
    }

    pub fn download_device_bundle_bytes(&self, user_id: &str, device_id: &str) -> Result<Vec<u8>> {
        self.bundles
            .get(&(user_id.to_owned(), device_id.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow!("Device bundle not found: {} {}", user_id, device_id))
    }

    pub fn download_device_bundle(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bytes = self.download_device_bundle_bytes(user_id, device_id)?;

        DevicePublicBundle::from_bytes(&bytes)
    }

    /// Explicit legacy/migration download helper.
    #[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
    #[allow(deprecated)]
    pub fn download_device_bundle_legacy_migration(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bytes = self.download_device_bundle_bytes(user_id, device_id)?;

        DevicePublicBundle::from_canonical_or_legacy_bytes(&bytes)
    }

    /// Downloads and verifies a device bundle against the caller-supplied
    /// expected user/device identity.
    ///
    /// This helper prevents accepting a valid but wrong bundle returned under
    /// the requested lookup key.
    pub fn download_verified_device_bundle(
        &self,
        expected_user_id: &str,
        expected_device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bytes = self.download_device_bundle_bytes(expected_user_id, expected_device_id)?;

        let bundle = DevicePublicBundle::from_bytes(&bytes)?;

        bundle.verify_expected(ExpectedDeviceIdentity::new(
            expected_user_id,
            expected_device_id,
        ))?;

        Ok(bundle)
    }

    /// Downloads, parses, and verifies a bundle according to the supplied E2EE policy.
    ///
    /// Production policy rejects legacy/non-canonical bundle bytes and requires
    /// expected user/device identity verification.
    pub fn download_verified_device_bundle_with_policy(
        &self,
        policy: E2eePolicy,
        expected_user_id: &str,
        expected_device_id: &str,
    ) -> Result<DevicePublicBundle> {
        let bytes = self.download_device_bundle_bytes(expected_user_id, expected_device_id)?;

        DevicePublicBundle::parse_downloaded_bundle_with_policy(
            policy,
            &bytes,
            expected_user_id,
            expected_device_id,
        )
    }

    pub fn list_device_ids(&self, user_id: &str) -> Vec<String> {
        let mut device_ids: Vec<String> = self
            .bundles
            .keys()
            .filter(|(stored_user_id, _)| stored_user_id == user_id)
            .map(|(_, device_id)| device_id.clone())
            .collect();

        device_ids.sort();

        device_ids
    }

    pub fn download_user_device_bundles(&self, user_id: &str) -> Result<Vec<DevicePublicBundle>> {
        let mut bundles = Vec::new();

        for device_id in self.list_device_ids(user_id) {
            let bundle = self.download_device_bundle(user_id, &device_id)?;
            bundles.push(bundle);
        }

        Ok(bundles)
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    fn sample_device_bundle() -> DevicePublicBundle {
        let account = Account::new();
        let one_time_account = Account::new();
        let one_time_key = one_time_account.curve25519_key();

        let mldsa_identity = MLDSAIdentityKeyPair::new();
        let (pq_public_key, _pq_secret_key) = mlkem768::keypair();

        DevicePublicBundle::create(
            "@alice:example.org",
            "ALICE_DEVICE",
            &account,
            &mldsa_identity,
            one_time_key,
            &pq_public_key,
        )
        .unwrap()
    }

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

    fn assert_same_device_bundle(left: &DevicePublicBundle, right: &DevicePublicBundle) {
        assert_eq!(left.user_id, right.user_id);
        assert_eq!(left.device_id, right.device_id);
        assert_eq!(left.curve25519_key, right.curve25519_key);
        assert_eq!(left.ed25519_key, right.ed25519_key);
        assert_eq!(
            left.mldsa_identity_public_key_bytes,
            right.mldsa_identity_public_key_bytes
        );
        assert_eq!(left.one_time_key, right.one_time_key);
        assert_eq!(
            left.signed_pq_key_bundle_bytes,
            right.signed_pq_key_bundle_bytes
        );
        assert_eq!(
            left.bundle_ed25519_signature.to_bytes(),
            right.bundle_ed25519_signature.to_bytes()
        );
        assert_eq!(
            left.bundle_mldsa_signature_bytes,
            right.bundle_mldsa_signature_bytes
        );
    }

    #[test]
    fn device_public_bundle_roundtrip_legacy_payload() {
        let bundle = sample_device_bundle();

        let encoded = bundle.to_bytes().unwrap();
        let decoded = DevicePublicBundle::from_legacy_bytes(&encoded).unwrap();

        assert_same_device_bundle(&decoded, &bundle);
    }

    #[test]
    fn device_public_bundle_canonical_frame_roundtrip() {
        let bundle = sample_device_bundle();

        let encoded = bundle.to_canonical_frame_bytes().unwrap();
        let decoded = DevicePublicBundle::from_canonical_frame_bytes(&encoded).unwrap();

        assert_same_device_bundle(&decoded, &bundle);
    }

    #[test]
    fn device_public_bundle_from_bytes_accepts_canonical_frame() {
        let bundle = sample_device_bundle();

        let canonical = bundle.to_canonical_frame_bytes().unwrap();
        let decoded = DevicePublicBundle::from_bytes(&canonical).unwrap();

        assert_same_device_bundle(&decoded, &bundle);
    }

    #[test]
    fn device_public_bundle_from_bytes_rejects_legacy_payload() {
        let bundle = sample_device_bundle();

        let legacy = bundle.to_bytes().unwrap();

        assert!(DevicePublicBundle::from_bytes(&legacy).is_err());
    }

    #[test]
    fn device_public_bundle_canonical_frame_has_expected_header() {
        let bundle = sample_device_bundle();

        let encoded = bundle.to_canonical_frame_bytes().unwrap();
        let frame = Frame::from_bytes(&encoded).unwrap();

        assert_eq!(frame.protocol_version, ProtocolVersion::V2);
        assert_eq!(
            frame.cipher_suite,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44
        );
        assert_eq!(frame.frame_type, FrameType::DevicePublicBundle);

        let payload = bundle.to_bytes().unwrap();

        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn device_public_bundle_from_canonical_or_legacy_accepts_legacy() {
        let bundle = sample_device_bundle();

        let legacy = bundle.to_bytes().unwrap();
        let decoded = DevicePublicBundle::from_canonical_or_legacy_bytes(&legacy).unwrap();

        assert_same_device_bundle(&decoded, &bundle);
    }

    #[test]
    fn device_public_bundle_from_canonical_or_legacy_accepts_canonical() {
        let bundle = sample_device_bundle();

        let canonical = bundle.to_canonical_frame_bytes().unwrap();
        let decoded = DevicePublicBundle::from_canonical_or_legacy_bytes(&canonical).unwrap();

        assert_same_device_bundle(&decoded, &bundle);
    }

    #[test]
    fn device_public_bundle_verifies_after_canonical_roundtrip() {
        let bundle = sample_device_bundle();

        let canonical = bundle.to_canonical_frame_bytes().unwrap();
        let decoded = DevicePublicBundle::from_canonical_frame_bytes(&canonical).unwrap();

        decoded
            .verify("@alice:example.org", "ALICE_DEVICE")
            .unwrap();
    }

    #[test]
    fn canonical_parser_rejects_legacy_payload() {
        let bundle = sample_device_bundle();

        let legacy = bundle.to_bytes().unwrap();

        assert!(DevicePublicBundle::from_canonical_frame_bytes(&legacy).is_err());
    }

    #[test]
    fn explicit_legacy_parser_rejects_canonical_frame() {
        let bundle = sample_device_bundle();

        let canonical = bundle.to_canonical_frame_bytes().unwrap();

        assert!(DevicePublicBundle::from_legacy_bytes(&canonical).is_err());
    }

    #[test]
    fn fake_key_server_accepts_legacy_and_canonical_bundles() {
        let legacy_bundle = sample_device_bundle();
        let canonical_bundle = sample_device_bundle();

        let mut legacy_server = FakeKeyServer::new();
        let mut canonical_server = FakeKeyServer::new();

        legacy_server
            .publish_device_bundle_legacy(&legacy_bundle)
            .unwrap();

        canonical_server
            .publish_device_bundle_canonical(&canonical_bundle)
            .unwrap();

        let legacy_downloaded = legacy_server
            .download_device_bundle_legacy_migration(
                &legacy_bundle.user_id,
                &legacy_bundle.device_id,
            )
            .unwrap();

        let canonical_downloaded = canonical_server
            .download_device_bundle(&canonical_bundle.user_id, &canonical_bundle.device_id)
            .unwrap();

        assert_same_device_bundle(&legacy_downloaded, &legacy_bundle);
        assert_same_device_bundle(&canonical_downloaded, &canonical_bundle);
    }

    #[test]
    fn reject_bad_version() {
        let bundle = sample_device_bundle();
        let mut encoded = bundle.to_bytes().unwrap();

        encoded[0] = 99;

        assert!(DevicePublicBundle::from_legacy_bytes(&encoded).is_err());
    }

    #[test]
    fn bundle_verify_expected_rejects_wrong_user_id() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = bundle.verify_expected(ExpectedDeviceIdentity::new(
            "@alice:example.org",
            "BOB_PHONE",
        ));

        assert!(result.is_err());
    }

    #[test]
    fn bundle_verify_expected_rejects_wrong_device_id() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = bundle.verify_expected(ExpectedDeviceIdentity::new(
            "@bob:example.org",
            "ALICE_PHONE",
        ));

        assert!(result.is_err());
    }

    #[test]
    fn self_consistency_verification_is_not_enough_for_downloaded_bundles() {
        let bob_bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        // This passes because Bob's bundle is internally valid.
        bob_bundle
            .verify(&bob_bundle.user_id, &bob_bundle.device_id)
            .unwrap();

        // But this must fail when the caller expected Alice.
        assert!(bob_bundle
            .verify_expected(ExpectedDeviceIdentity::new(
                "@alice:example.org",
                "ALICE_PHONE",
            ))
            .is_err());
    }

    #[test]
    fn verified_download_rejects_bundle_stored_under_wrong_key() {
        let alice_bundle = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob_bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = FakeKeyServer::new();

        // Simulate malicious/corrupt key server:
        // store Bob's valid bundle under Alice's lookup key.
        server.bundles.insert(
            ("@alice:example.org".to_owned(), "ALICE_PHONE".to_owned()),
            bob_bundle.to_canonical_frame_bytes().unwrap(),
        );

        let result = server.download_verified_device_bundle("@alice:example.org", "ALICE_PHONE");

        assert!(result.is_err());

        // Sanity check: Alice's own valid bundle verifies against Alice's expected identity.
        alice_bundle
            .verify_expected(ExpectedDeviceIdentity::new(
                "@alice:example.org",
                "ALICE_PHONE",
            ))
            .unwrap();
    }

    #[test]
    fn production_policy_rejects_legacy_device_bundle_from_public_key_directory() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = FakeKeyServer::new();

        // Legacy publish: no MPQFRAME wrapper.
        server.publish_device_bundle_legacy(&bundle).unwrap();

        let result = server.download_verified_device_bundle_with_policy(
            E2eePolicy::production(),
            "@bob:example.org",
            "BOB_PHONE",
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_policy_accepts_canonical_device_bundle_from_public_key_directory() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = FakeKeyServer::new();

        server.publish_device_bundle_canonical(&bundle).unwrap();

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
    fn test_support_policy_accepts_legacy_device_bundle_from_public_key_directory() {
        let bundle = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let mut server = FakeKeyServer::new();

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

        let mut server = FakeKeyServer::new();

        // Store Bob's valid canonical bundle under Alice's lookup key.
        server.bundles.insert(
            ("@alice:example.org".to_owned(), "ALICE_PHONE".to_owned()),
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
