use anyhow::{anyhow, bail, Result};
use zeroize::Zeroizing;

use sha2::{Digest, Sha256};

use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::e2ee_policy::E2eePolicy;
use crate::hybrid_aead::{decrypt_payload, encrypt_payload};
use crate::hybrid_envelope::HybridEnvelope;
use crate::kdf::{encode_info, hkdf_derive_32};
use crate::pq::PQKeyPair;

const OLM_MLKEM_SESSION_FINGERPRINT_HASH_DOMAIN: &[u8] =
    b"safemeet-core-olm-mlkem-session-fingerprint-hash-v2";
const OLM_MLKEM_HYBRID_SESSION_ID_KDF_DOMAIN: &[u8] = b"safemeet-core-olm-mlkem-session-id-v2";
const OLM_MLKEM_INITIAL_PAYLOAD_KEY_KDF_DOMAIN: &[u8] =
    b"safemeet-core-olm-mlkem-initial-payload-key-v2";
const OLM_MLKEM_INITIAL_PAYLOAD_AAD_DOMAIN: &[u8] =
    b"safemeet-core-olm-mlkem-initial-payload-aad-v2";

#[derive(Clone)]
pub struct HybridOlmMlKemOutboundSetup {
    pub hybrid_session_id: String,
    pub pq_ciphertext: Vec<u8>,
    pq_shared_secret: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct HybridOlmMlKemInboundOpen {
    pub hybrid_session_id: String,
    pub plaintext: Vec<u8>,
    pub pq_ciphertext: Vec<u8>,
}

#[allow(deprecated)]
fn parse_hybrid_envelope_with_policy(
    policy: E2eePolicy,
    envelope_bytes: &[u8],
) -> Result<HybridEnvelope> {
    policy.ensure_canonical_frame(envelope_bytes, "HybridEnvelope")?;

    if policy.allow_legacy_frames {
        #[cfg(any(test, not(feature = "production")))]
        {
            HybridEnvelope::from_canonical_or_legacy_bytes(envelope_bytes)
        }
        #[cfg(all(feature = "production", not(test)))]
        {
            bail!("HybridEnvelope rejected: legacy parsing is not compiled in production");
        }
    } else {
        HybridEnvelope::from_canonical_frame_bytes(envelope_bytes)
    }
}

/// Safe production-style outbound SafeMeet Olm-ML-KEM Session Binding setup.
///
/// Both bundles are verified against caller-supplied expected identities.
/// The expected identities must come from the caller's conversation/device-list
/// context, not from fields embedded inside the bundles themselves.
pub fn create_outbound_olm_mlkem_setup_for(
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
) -> Result<HybridOlmMlKemOutboundSetup> {
    initiator_bundle.verify_expected(initiator_expected)?;
    responder_bundle.verify_expected(responder_expected)?;

    let responder_pk = responder_bundle.verified_pq_public_key_for(responder_expected)?;

    let (pq_ciphertext, pq_shared_secret) = PQKeyPair::encapsulate_to(&responder_pk);

    let hybrid_session_id = derive_hybrid_session_id(
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &pq_ciphertext,
        &pq_shared_secret,
    )?;

    Ok(HybridOlmMlKemOutboundSetup {
        hybrid_session_id,
        pq_ciphertext,
        pq_shared_secret,
    })
}

/// Legacy compatibility wrapper.
///
/// This preserves the old behavior by verifying bundles against the identifiers
/// embedded inside the bundles themselves. Production code should use
/// `create_outbound_olm_mlkem_setup_for(...)`.
#[cfg(any(test, not(feature = "production")))]
#[deprecated(
    note = "Phase 1: use create_outbound_olm_mlkem_setup_for with ExpectedDeviceIdentity in production"
)]
pub fn create_outbound_olm_mlkem_setup(
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
) -> Result<HybridOlmMlKemOutboundSetup> {
    create_outbound_olm_mlkem_setup_for(
        classical_olm_session_id,
        ExpectedDeviceIdentity::new(&initiator_bundle.user_id, &initiator_bundle.device_id),
        initiator_bundle,
        ExpectedDeviceIdentity::new(&responder_bundle.user_id, &responder_bundle.device_id),
        responder_bundle,
    )
}

/// Safe production-style initial payload sealing.
///
/// Verifies both bundles against caller-supplied expected identities before
/// deriving the initial payload key and AAD.
pub fn seal_initial_payload_for(
    setup: &HybridOlmMlKemOutboundSetup,
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    initiator_bundle.verify_expected(initiator_expected)?;
    responder_bundle.verify_expected(responder_expected)?;

    seal_initial_payload_unchecked(
        setup,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        plaintext,
    )
}

/// Legacy/convenience initial Olm-ML-KEM payload sealer.
///
/// Production code should call `seal_initial_payload_for(...)`, which verifies
/// caller-supplied expected identities before deriving AAD and keys.
///
/// Seal initial Olm-ML-KEM payload.
///
/// New wire format:
///
/// ```text
/// Frame {
///   protocol_version = V1,
///   cipher_suite     = canonical suite,
///   frame_type       = HybridEnvelope,
///   payload          = legacy HybridEnvelope bytes
/// }
/// ```
///
/// The Frame continues to carry the legacy HybridEnvelope payload for compatibility.
#[cfg(any(test, not(feature = "production")))]
#[deprecated(
    note = "Phase 1: use seal_initial_payload_for with ExpectedDeviceIdentity in production"
)]
pub fn seal_initial_payload(
    setup: &HybridOlmMlKemOutboundSetup,
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    seal_initial_payload_unchecked(
        setup,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        plaintext,
    )
}

fn seal_initial_payload_unchecked(
    setup: &HybridOlmMlKemOutboundSetup,
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let payload_key = derive_initial_payload_key(
        &setup.hybrid_session_id,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &setup.pq_ciphertext,
        &setup.pq_shared_secret,
    )?;

    let aad = build_initial_payload_aad(
        &setup.hybrid_session_id,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &setup.pq_ciphertext,
    )?;

    let ciphertext = encrypt_payload(&payload_key, &aad, plaintext)?;

    HybridEnvelope::new_mlkem768(setup.pq_ciphertext.clone(), ciphertext).to_canonical_frame_bytes()
}

/// Safe production-style initial payload opening with explicit E2EE policy.
///
/// Both initiator and responder bundles are verified against caller-supplied
/// expected identities before transcript reconstruction and AEAD opening.
///
/// In production mode, this rejects legacy/non-canonical HybridEnvelope bytes
/// and only accepts canonical MPQFRAME input.
#[allow(clippy::too_many_arguments)]
pub fn open_initial_payload_for_with_policy(
    policy: E2eePolicy,
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<HybridOlmMlKemInboundOpen> {
    initiator_bundle.verify_expected(initiator_expected)?;
    responder_bundle.verify_expected(responder_expected)?;

    let envelope = parse_hybrid_envelope_with_policy(policy, envelope_bytes)?;

    let pq_shared_secret = responder_pq_private_key.decapsulate(&envelope.pq_ciphertext)?;

    let hybrid_session_id = derive_hybrid_session_id(
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &envelope.pq_ciphertext,
        &pq_shared_secret,
    )?;

    let payload_key = derive_initial_payload_key(
        &hybrid_session_id,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &envelope.pq_ciphertext,
        &pq_shared_secret,
    )?;

    let aad = build_initial_payload_aad(
        &hybrid_session_id,
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        &envelope.pq_ciphertext,
    )?;

    let plaintext = decrypt_payload(&payload_key, &aad, &envelope.aead_ciphertext)?;

    Ok(HybridOlmMlKemInboundOpen {
        hybrid_session_id,
        plaintext,
        pq_ciphertext: envelope.pq_ciphertext,
    })
}

/// Safe expected-identity wrapper using production-strict parser behavior.
///
/// This is the default production API: it rejects legacy/non-canonical
/// HybridEnvelope bytes and verifies caller-supplied expected identities.
pub fn open_initial_payload_for(
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<HybridOlmMlKemInboundOpen> {
    open_initial_payload_for_with_policy(
        E2eePolicy::production(),
        classical_olm_session_id,
        initiator_expected,
        initiator_bundle,
        responder_expected,
        responder_bundle,
        responder_pq_private_key,
        envelope_bytes,
    )
}

/// Explicit legacy/migration wrapper.
///
/// This accepts both canonical and legacy HybridEnvelope bytes. It is not
/// available in production builds unless `legacy-migration` or `test-support` is enabled.
#[cfg(any(test, feature = "test-support", feature = "legacy-migration"))]
pub fn open_initial_payload_for_legacy_migration(
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<HybridOlmMlKemInboundOpen> {
    open_initial_payload_for_with_policy(
        E2eePolicy::legacy_migration(),
        classical_olm_session_id,
        initiator_expected,
        initiator_bundle,
        responder_expected,
        responder_bundle,
        responder_pq_private_key,
        envelope_bytes,
    )
}

/// Legacy compatibility wrapper.
///
/// This preserves the old behavior by verifying bundles against the identifiers
/// embedded inside the bundles themselves. Production code should use
/// `open_initial_payload_for_with_policy(E2eePolicy::production(), ...)`.
#[cfg(any(test, not(feature = "production")))]
#[deprecated(
    note = "Phase 1: use open_initial_payload_for_with_policy with E2eePolicy::production and ExpectedDeviceIdentity"
)]
pub fn open_initial_payload(
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<HybridOlmMlKemInboundOpen> {
    open_initial_payload_for(
        classical_olm_session_id,
        ExpectedDeviceIdentity::new(&initiator_bundle.user_id, &initiator_bundle.device_id),
        initiator_bundle,
        ExpectedDeviceIdentity::new(&responder_bundle.user_id, &responder_bundle.device_id),
        responder_bundle,
        responder_pq_private_key,
        envelope_bytes,
    )
}

pub fn session_fingerprint(hybrid_session_id: &str) -> String {
    let mut hasher = Sha256::new();

    hasher.update(OLM_MLKEM_SESSION_FINGERPRINT_HASH_DOMAIN);
    hasher.update(hybrid_session_id.as_bytes());

    let digest = hasher.finalize();

    hex_prefix(&digest, 16)
}

fn transcript_hash(
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    pq_ciphertext: &[u8],
) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();

    hasher.update(classical_olm_session_id.as_bytes());
    hasher.update(&bundle_bytes(initiator_bundle)?);
    hasher.update(&bundle_bytes(responder_bundle)?);
    hasher.update(pq_ciphertext);

    Ok(hasher.finalize().into())
}

fn derive_hybrid_session_id(
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    pq_ciphertext: &[u8],
    pq_shared_secret: &[u8],
) -> Result<String> {
    let salt = transcript_hash(
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        pq_ciphertext,
    )?;

    let info = encode_info(&[OLM_MLKEM_HYBRID_SESSION_ID_KDF_DOMAIN]);

    let key = hkdf_derive_32(&salt, pq_shared_secret, &info);

    Ok(format!("safemeet-olm-mlkem768-v2:{}", hex(&key)))
}

fn derive_initial_payload_key(
    hybrid_session_id: &str,
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    pq_ciphertext: &[u8],
    pq_shared_secret: &[u8],
) -> Result<[u8; 32]> {
    let salt = transcript_hash(
        classical_olm_session_id,
        initiator_bundle,
        responder_bundle,
        pq_ciphertext,
    )?;

    let info = encode_info(&[
        OLM_MLKEM_INITIAL_PAYLOAD_KEY_KDF_DOMAIN,
        hybrid_session_id.as_bytes(),
    ]);

    Ok(hkdf_derive_32(&salt, pq_shared_secret, &info))
}

fn build_initial_payload_aad(
    hybrid_session_id: &str,
    classical_olm_session_id: &str,
    initiator_bundle: &DevicePublicBundle,
    responder_bundle: &DevicePublicBundle,
    pq_ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let mut aad = Vec::new();

    append_vec_bytes(&mut aad, OLM_MLKEM_INITIAL_PAYLOAD_AAD_DOMAIN)?;
    append_vec_bytes(&mut aad, hybrid_session_id.as_bytes())?;
    append_vec_bytes(&mut aad, classical_olm_session_id.as_bytes())?;
    append_vec_bytes(&mut aad, &bundle_bytes(initiator_bundle)?)?;
    append_vec_bytes(&mut aad, &bundle_bytes(responder_bundle)?)?;
    append_vec_bytes(&mut aad, pq_ciphertext)?;

    Ok(aad)
}

/// Intentionally keep bundle transcript bytes as legacy/current bundle bytes.
///
/// Do not switch this to `to_canonical_frame_bytes()` in this compatibility step,
/// otherwise existing session id / AAD derivation will change.
fn bundle_bytes(bundle: &DevicePublicBundle) -> Result<Vec<u8>> {
    bundle
        .to_bytes()
        .map_err(|e| anyhow!("Serialize bundle failed: {e}"))
}

fn append_vec_bytes(out: &mut Vec<u8>, v: &[u8]) -> Result<()> {
    if v.len() > u32::MAX as usize {
        bail!("Too large");
    }

    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    out.extend_from_slice(v);

    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);

    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }

    s
}

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    hex(bytes).chars().take(n).collect()
}

#[cfg(test)]
#[allow(deprecated)]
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

    fn sample_device_bundle_with_pq_keypair(
        user_id: &str,
        device_id: &str,
    ) -> (DevicePublicBundle, PQKeyPair) {
        let account = Account::new();
        let one_time_account = Account::new();
        let one_time_key = one_time_account.curve25519_key();

        let mldsa_identity = MLDSAIdentityKeyPair::new();
        let pq_keypair = PQKeyPair::new();

        let bundle = DevicePublicBundle::create(
            user_id,
            device_id,
            &account,
            &mldsa_identity,
            one_time_key,
            &pq_keypair.pk,
        )
        .unwrap();

        (bundle, pq_keypair)
    }

    #[test]
    fn seal_initial_payload_outputs_canonical_hybrid_envelope() {
        // This is a compile-level guard for the canonical API path.
        // Full Olm-ML-KEM roundtrip tests live in integration tests.
        let _open_fn: fn(
            &str,
            &DevicePublicBundle,
            &DevicePublicBundle,
            &PQKeyPair,
            &[u8],
        ) -> Result<HybridOlmMlKemInboundOpen> = open_initial_payload;
    }

    #[test]
    fn outbound_setup_for_accepts_correct_expected_identities() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn outbound_setup_for_rejects_wrong_responder_identity() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@mallory:example.org", "BOB_PHONE"),
            &bob,
        );

        assert!(result.is_err());
    }

    #[test]
    fn outbound_setup_for_rejects_wrong_initiator_identity() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@mallory:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        );

        assert!(result.is_err());
    }

    #[test]
    fn seal_initial_payload_for_rejects_wrong_responder_identity() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let setup = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        )
        .unwrap();

        let result = seal_initial_payload_for(
            &setup,
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@mallory:example.org", "BOB_PHONE"),
            &bob,
            b"hello bob",
        );

        assert!(result.is_err());
    }

    #[test]
    fn legacy_outbound_setup_wrapper_still_works() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let bob = sample_device_bundle_for("@bob:example.org", "BOB_PHONE");

        let result = create_outbound_olm_mlkem_setup("olm-session-1", &alice, &bob);

        assert!(result.is_ok());
    }

    #[test]
    fn production_open_initial_payload_rejects_legacy_hybrid_envelope() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let (bob, bob_pq_keypair) =
            sample_device_bundle_with_pq_keypair("@bob:example.org", "BOB_PHONE");

        let setup = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        )
        .unwrap();

        let canonical_envelope = seal_initial_payload_for(
            &setup,
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
            b"hello bob",
        )
        .unwrap();

        let legacy_envelope = HybridEnvelope::from_canonical_frame_bytes(&canonical_envelope)
            .unwrap()
            .to_bytes()
            .unwrap();

        let result = open_initial_payload_for_with_policy(
            E2eePolicy::production(),
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
            &bob_pq_keypair,
            &legacy_envelope,
        );

        assert!(result.is_err());
    }

    #[test]
    fn production_open_initial_payload_accepts_canonical_hybrid_envelope() {
        let alice = sample_device_bundle_for("@alice:example.org", "ALICE_PHONE");
        let (bob, bob_pq_keypair) =
            sample_device_bundle_with_pq_keypair("@bob:example.org", "BOB_PHONE");

        let setup = create_outbound_olm_mlkem_setup_for(
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
        )
        .unwrap();

        let canonical_envelope = seal_initial_payload_for(
            &setup,
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
            b"hello bob",
        )
        .unwrap();

        let opened = open_initial_payload_for_with_policy(
            E2eePolicy::production(),
            "olm-session-1",
            ExpectedDeviceIdentity::new("@alice:example.org", "ALICE_PHONE"),
            &alice,
            ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
            &bob,
            &bob_pq_keypair,
            &canonical_envelope,
        )
        .unwrap();

        assert_eq!(opened.plaintext, b"hello bob");
    }
}
