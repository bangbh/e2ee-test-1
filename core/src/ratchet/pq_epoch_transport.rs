#![cfg(feature = "mlkem-pqcrypto")]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{anyhow, bail, Result};
use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as PQPublicKeyTrait;
use vodozemac::{olm::Account, Ed25519PublicKey, Ed25519Signature};
use zeroize::Zeroizing;

use crate::general_sparse_pq::PQEpochPreKeyPublic;
use crate::mldsa_identity::{verify_detached as verify_mldsa_detached, MLDSAIdentityKeyPair};
use crate::pq::PQKeyPair;
use crate::protocol_encoding::{
    append_bytes, append_string, append_u32_le, append_u64_le, append_u8, Decoder,
    ProtocolEncodingError,
};
use crate::protocol_frame::{CipherSuite, Frame, FrameType, ProtocolVersion};

pub const PQ_EPOCH_KEY_BATCH_VERSION: u8 = 1;
pub const PQ_EPOCH_KEY_BATCH_SUITE_MLKEM768: u8 = 1;
pub const MAX_PQ_EPOCH_KEYS_PER_BATCH: usize = 256;
pub const MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS: usize = 256;
pub const DEFAULT_MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS: usize = MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS;
pub const MAX_PQ_EPOCH_BATCH_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
pub const PQ_EPOCH_BATCH_CLOCK_SKEW_SECS: u64 = 5 * 60;

const PQ_EPOCH_KEY_BATCH_SIGNING_DOMAIN: &[u8] = b"matrix-vodozemac-pq-epoch-key-batch-mlkem768-v1";
const MAX_PQ_EPOCH_BATCH_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedPQEpochBatchIdentity<'a> {
    pub user_id: &'a str,
    pub device_id: &'a str,
}

impl<'a> ExpectedPQEpochBatchIdentity<'a> {
    pub fn new(user_id: &'a str, device_id: &'a str) -> Self {
        Self { user_id, device_id }
    }
}

#[derive(Debug, Clone)]
pub struct SignedPQEpochKeyBatch {
    pub user_id: String,
    pub device_id: String,
    pub generation: u64,
    pub created_at_unix_secs: u64,
    pub expires_at_unix_secs: u64,
    pub signer_ed25519_key: Ed25519PublicKey,
    pub signer_mldsa_public_key_bytes: Vec<u8>,
    pub prekeys: Vec<PQEpochPreKeyPublic>,
    pub ed25519_signature: Ed25519Signature,
    pub mldsa_signature_bytes: Vec<u8>,
}

impl SignedPQEpochKeyBatch {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        account: &Account,
        mldsa_identity: &MLDSAIdentityKeyPair,
        user_id: &str,
        device_id: &str,
        generation: u64,
        created_at_unix_secs: u64,
        expires_at_unix_secs: u64,
        prekeys: Vec<PQEpochPreKeyPublic>,
    ) -> Result<Self> {
        validate_batch_metadata(
            generation,
            created_at_unix_secs,
            expires_at_unix_secs,
            &prekeys,
        )?;

        let signer_ed25519_key = account.ed25519_key();
        let signer_mldsa_public_key_bytes = mldsa_identity.public_key_bytes();

        let signing_payload = build_signing_payload(
            user_id,
            device_id,
            generation,
            created_at_unix_secs,
            expires_at_unix_secs,
            signer_ed25519_key,
            &signer_mldsa_public_key_bytes,
            &prekeys,
        )?;

        let ed25519_signature = account.sign(&signing_payload);
        let mldsa_signature_bytes = mldsa_identity.sign(&signing_payload);

        Ok(Self {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            generation,
            created_at_unix_secs,
            expires_at_unix_secs,
            signer_ed25519_key,
            signer_mldsa_public_key_bytes,
            prekeys,
            ed25519_signature,
            mldsa_signature_bytes,
        })
    }

    pub fn verify(
        &self,
        expected: ExpectedPQEpochBatchIdentity<'_>,
        trusted_ed25519_key: Ed25519PublicKey,
        trusted_mldsa_public_key_bytes: &[u8],
        now_unix_secs: u64,
        minimum_generation: u64,
    ) -> Result<()> {
        if self.user_id != expected.user_id {
            bail!(
                "PQ epoch batch user mismatch: expected={}, got={}",
                expected.user_id,
                self.user_id
            );
        }

        if self.device_id != expected.device_id {
            bail!(
                "PQ epoch batch device mismatch: expected={}, got={}",
                expected.device_id,
                self.device_id
            );
        }

        if self.signer_ed25519_key != trusted_ed25519_key {
            bail!("PQ epoch batch Ed25519 signer mismatch");
        }

        if self.signer_mldsa_public_key_bytes != trusted_mldsa_public_key_bytes {
            bail!("PQ epoch batch ML-DSA signer mismatch");
        }

        if self.generation < minimum_generation {
            bail!(
                "PQ epoch batch generation rollback: minimum={}, got={}",
                minimum_generation,
                self.generation
            );
        }

        validate_batch_metadata(
            self.generation,
            self.created_at_unix_secs,
            self.expires_at_unix_secs,
            &self.prekeys,
        )?;

        let latest_acceptable_creation = now_unix_secs
            .checked_add(PQ_EPOCH_BATCH_CLOCK_SKEW_SECS)
            .ok_or_else(|| anyhow!("PQ epoch batch clock overflow"))?;

        if self.created_at_unix_secs > latest_acceptable_creation {
            bail!("PQ epoch batch is not valid yet");
        }

        if now_unix_secs > self.expires_at_unix_secs {
            bail!("PQ epoch batch has expired");
        }

        let signing_payload = build_signing_payload(
            &self.user_id,
            &self.device_id,
            self.generation,
            self.created_at_unix_secs,
            self.expires_at_unix_secs,
            self.signer_ed25519_key,
            &self.signer_mldsa_public_key_bytes,
            &self.prekeys,
        )?;

        self.signer_ed25519_key
            .verify(&signing_payload, &self.ed25519_signature)
            .map_err(|e| anyhow!("PQ epoch batch Ed25519 verification failed: {e}"))?;

        verify_mldsa_detached(
            &self.signer_mldsa_public_key_bytes,
            &signing_payload,
            &self.mldsa_signature_bytes,
        )?;

        Ok(())
    }

    pub fn verified_prekeys(
        &self,
        expected: ExpectedPQEpochBatchIdentity<'_>,
        trusted_ed25519_key: Ed25519PublicKey,
        trusted_mldsa_public_key_bytes: &[u8],
        now_unix_secs: u64,
        minimum_generation: u64,
    ) -> Result<Vec<PQEpochPreKeyPublic>> {
        self.verify(
            expected,
            trusted_ed25519_key,
            trusted_mldsa_public_key_bytes,
            now_unix_secs,
            minimum_generation,
        )?;

        Ok(self.prekeys.clone())
    }

    /// Encodes the versioned payload carried by the canonical frame.
    pub fn to_payload_bytes(&self) -> Result<Vec<u8>> {
        validate_batch_metadata(
            self.generation,
            self.created_at_unix_secs,
            self.expires_at_unix_secs,
            &self.prekeys,
        )?;

        let mut output = Vec::new();
        append_u8(&mut output, PQ_EPOCH_KEY_BATCH_VERSION);
        append_u8(&mut output, PQ_EPOCH_KEY_BATCH_SUITE_MLKEM768);
        append_string(&mut output, &self.user_id)
            .map_err(|err| encoding_err("failed to encode PQ epoch batch user_id", err))?;
        append_string(&mut output, &self.device_id)
            .map_err(|err| encoding_err("failed to encode PQ epoch batch device_id", err))?;
        append_u64_le(&mut output, self.generation);
        append_u64_le(&mut output, self.created_at_unix_secs);
        append_u64_le(&mut output, self.expires_at_unix_secs);
        output.extend_from_slice(self.signer_ed25519_key.as_bytes());
        append_bytes(&mut output, &self.signer_mldsa_public_key_bytes)
            .map_err(|err| encoding_err("failed to encode PQ epoch batch ML-DSA key", err))?;
        append_prekeys(&mut output, &self.prekeys)?;
        output.extend_from_slice(&self.ed25519_signature.to_bytes());
        append_bytes(&mut output, &self.mldsa_signature_bytes)
            .map_err(|err| encoding_err("failed to encode PQ epoch batch ML-DSA signature", err))?;

        if output.len() > MAX_PQ_EPOCH_BATCH_BYTES {
            bail!("PQ epoch batch payload exceeds maximum size");
        }

        Ok(output)
    }

    pub fn from_payload_bytes(input: &[u8]) -> Result<Self> {
        if input.len() > MAX_PQ_EPOCH_BATCH_BYTES {
            bail!("PQ epoch batch payload exceeds maximum size");
        }

        let mut decoder = Decoder::new(input);

        let version = decoder
            .read_u8()
            .map_err(|err| encoding_err("PQ epoch batch missing version", err))?;
        if version != PQ_EPOCH_KEY_BATCH_VERSION {
            bail!("Unsupported PQ epoch batch version: {}", version);
        }

        let suite = decoder
            .read_u8()
            .map_err(|err| encoding_err("PQ epoch batch missing suite", err))?;
        if suite != PQ_EPOCH_KEY_BATCH_SUITE_MLKEM768 {
            bail!("Unsupported PQ epoch batch suite: {}", suite);
        }

        let user_id = decoder
            .read_string()
            .map_err(|err| encoding_err("failed to decode PQ epoch batch user_id", err))?;
        let device_id = decoder
            .read_string()
            .map_err(|err| encoding_err("failed to decode PQ epoch batch device_id", err))?;
        let generation = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("PQ epoch batch missing generation", err))?;
        let created_at_unix_secs = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("PQ epoch batch missing created_at", err))?;
        let expires_at_unix_secs = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("PQ epoch batch missing expires_at", err))?;

        let ed25519_key_bytes = decoder
            .read_fixed::<32>()
            .map_err(|err| encoding_err("PQ epoch batch missing Ed25519 key", err))?;
        let signer_ed25519_key = Ed25519PublicKey::from_slice(&ed25519_key_bytes)
            .map_err(|e| anyhow!("invalid PQ epoch batch Ed25519 key: {e}"))?;

        let signer_mldsa_public_key_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("failed to decode PQ epoch batch ML-DSA key", err))?;

        let prekeys = read_prekeys(&mut decoder)?;

        let ed25519_signature_bytes = decoder
            .read_fixed::<64>()
            .map_err(|err| encoding_err("PQ epoch batch missing Ed25519 signature", err))?;
        let ed25519_signature = Ed25519Signature::from_slice(&ed25519_signature_bytes)
            .map_err(|e| anyhow!("invalid PQ epoch batch Ed25519 signature: {e}"))?;

        let mldsa_signature_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("failed to decode PQ epoch batch ML-DSA signature", err))?;

        decoder
            .ensure_finished()
            .map_err(|err| encoding_err("PQ epoch batch has trailing bytes", err))?;

        validate_batch_metadata(
            generation,
            created_at_unix_secs,
            expires_at_unix_secs,
            &prekeys,
        )?;

        Ok(Self {
            user_id,
            device_id,
            generation,
            created_at_unix_secs,
            expires_at_unix_secs,
            signer_ed25519_key,
            signer_mldsa_public_key_bytes,
            prekeys,
            ed25519_signature,
            mldsa_signature_bytes,
        })
    }

    pub fn to_canonical_frame(&self) -> Result<Frame> {
        Ok(Frame::canonical(
            ProtocolVersion::V2,
            FrameType::PQEpochKeyBatch,
            self.to_payload_bytes()?,
        ))
    }

    pub fn to_canonical_frame_bytes(&self) -> Result<Vec<u8>> {
        self.to_canonical_frame()?.to_bytes()
    }

    pub fn from_canonical_frame(frame: &Frame) -> Result<Self> {
        frame.expect_header(
            ProtocolVersion::V2,
            CipherSuite::MlKem768X25519XChaCha20Poly1305HkdfSha256Ed25519Mldsa44,
            FrameType::PQEpochKeyBatch,
        )?;

        Self::from_payload_bytes(&frame.payload)
    }

    pub fn from_canonical_frame_bytes(input: &[u8]) -> Result<Self> {
        if input.len() > MAX_PQ_EPOCH_BATCH_BYTES + 20 {
            bail!("PQ epoch batch frame exceeds maximum size");
        }

        let frame = Frame::from_bytes(input)?;
        Self::from_canonical_frame(&frame)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PQEpochKeyLifecycleStatus {
    Active,
    Consumed,
    Retired,
    Unknown,
}

struct ManagedPQEpochPrivateKey {
    generation: u64,
    not_before_unix_secs: u64,
    expires_at_unix_secs: u64,
    keypair: PQKeyPair,
}

impl fmt::Debug for ManagedPQEpochPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedPQEpochPrivateKey")
            .field("generation", &self.generation)
            .field("not_before_unix_secs", &self.not_before_unix_secs)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("keypair", &"<redacted>")
            .finish()
    }
}

/// Local lifecycle owner for one-time ML-KEM epoch private keys.
///
/// The store keeps active private keys in memory, rejects key-id reuse, enforces
/// validity windows before decapsulation, and removes keys only on explicit
/// commit. Temporary shared-secret byte copies use `Zeroizing<Vec<u8>>`.
/// The destruction behavior of the opaque upstream ML-KEM secret-key allocation
/// depends on the guarantees of `pqcrypto-mlkem` and has not been independently
/// verified by this crate. Callers should persist secret bytes only via the host
/// `E2eeSecretStore` boundary.
pub struct PQEpochPrivateKeyStore {
    current_generation: u64,
    next_key_id: u64,
    max_active_keys: usize,
    active: BTreeMap<u64, ManagedPQEpochPrivateKey>,
    consumed: BTreeSet<u64>,
    retired: BTreeSet<u64>,
}

impl fmt::Debug for PQEpochPrivateKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PQEpochPrivateKeyStore")
            .field("current_generation", &self.current_generation)
            .field("next_key_id", &self.next_key_id)
            .field("max_active_keys", &self.max_active_keys)
            .field("active_keys", &self.active.len())
            .field("consumed_keys", &self.consumed.len())
            .field("retired_keys", &self.retired.len())
            .finish()
    }
}

impl Default for PQEpochPrivateKeyStore {
    fn default() -> Self {
        Self::new(1)
    }
}

impl PQEpochPrivateKeyStore {
    pub fn new(next_key_id: u64) -> Self {
        Self {
            current_generation: 0,
            next_key_id,
            max_active_keys: DEFAULT_MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS,
            active: BTreeMap::new(),
            consumed: BTreeSet::new(),
            retired: BTreeSet::new(),
        }
    }

    pub fn new_with_max_active_keys(next_key_id: u64, max_active_keys: usize) -> Result<Self> {
        if max_active_keys == 0 {
            bail!("PQ epoch private-key retention bound must be non-zero");
        }
        if max_active_keys > MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS {
            bail!(
                "PQ epoch private-key retention bound exceeds hard maximum: requested={}, maximum={}",
                max_active_keys,
                MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS
            );
        }

        Ok(Self {
            current_generation: 0,
            next_key_id,
            max_active_keys,
            active: BTreeMap::new(),
            consumed: BTreeSet::new(),
            retired: BTreeSet::new(),
        })
    }

    #[cfg(any(test, not(feature = "production")))]
    pub fn from_legacy(private_keys: std::collections::HashMap<u64, PQKeyPair>) -> Self {
        let next_key_id = private_keys
            .keys()
            .copied()
            .max()
            .and_then(|value| value.checked_add(1))
            .unwrap_or(u64::MAX);

        let active: BTreeMap<u64, ManagedPQEpochPrivateKey> = private_keys
            .into_iter()
            .map(|(key_id, keypair)| {
                (
                    key_id,
                    ManagedPQEpochPrivateKey {
                        generation: 0,
                        not_before_unix_secs: 0,
                        expires_at_unix_secs: u64::MAX,
                        keypair,
                    },
                )
            })
            .collect();

        Self {
            current_generation: 0,
            next_key_id,
            max_active_keys: DEFAULT_MAX_RETAINED_PQ_EPOCH_PRIVATE_KEYS.max(active.len()),
            active,
            consumed: BTreeSet::new(),
            retired: BTreeSet::new(),
        }
    }

    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    pub fn next_key_id(&self) -> u64 {
        self.next_key_id
    }

    pub fn max_active_keys(&self) -> usize {
        self.max_active_keys
    }

    pub fn available_capacity(&self) -> usize {
        self.max_active_keys.saturating_sub(self.active.len())
    }

    pub fn needs_replenishment(&self, low_watermark: usize) -> bool {
        self.active.len() <= low_watermark
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn consumed_count(&self) -> usize {
        self.consumed.len()
    }

    pub fn retired_count(&self) -> usize {
        self.retired.len()
    }

    pub fn status(&self, key_id: u64) -> PQEpochKeyLifecycleStatus {
        if self.active.contains_key(&key_id) {
            PQEpochKeyLifecycleStatus::Active
        } else if self.consumed.contains(&key_id) {
            PQEpochKeyLifecycleStatus::Consumed
        } else if self.retired.contains(&key_id) {
            PQEpochKeyLifecycleStatus::Retired
        } else {
            PQEpochKeyLifecycleStatus::Unknown
        }
    }

    pub fn generate_batch(
        &mut self,
        generation: u64,
        count: usize,
        not_before_unix_secs: u64,
        expires_at_unix_secs: u64,
    ) -> Result<Vec<PQEpochPreKeyPublic>> {
        if generation <= self.current_generation {
            bail!(
                "PQ epoch key generation must advance: current={}, requested={}",
                self.current_generation,
                generation
            );
        }

        if count == 0 || count > MAX_PQ_EPOCH_KEYS_PER_BATCH {
            bail!(
                "PQ epoch key batch count must be between 1 and {}",
                MAX_PQ_EPOCH_KEYS_PER_BATCH
            );
        }

        let requested_total = self
            .active
            .len()
            .checked_add(count)
            .ok_or_else(|| anyhow!("PQ epoch private-key retention count overflow"))?;
        if requested_total > self.max_active_keys {
            bail!(
                "PQ epoch private-key retention bound exceeded: active={}, requested={}, max={}",
                self.active.len(),
                count,
                self.max_active_keys
            );
        }

        validate_lifetime(not_before_unix_secs, expires_at_unix_secs)?;

        let count_u64 = u64::try_from(count).map_err(|_| anyhow!("PQ epoch key count overflow"))?;
        let final_key_id = self
            .next_key_id
            .checked_add(count_u64 - 1)
            .ok_or_else(|| anyhow!("PQ epoch key id overflow"))?;
        let next_key_id = final_key_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("PQ epoch key id overflow"))?;

        for offset in 0..count_u64 {
            let key_id = self.next_key_id + offset;
            if self.status(key_id) != PQEpochKeyLifecycleStatus::Unknown {
                bail!("PQ epoch key id reuse rejected: {}", key_id);
            }
        }

        let mut public_keys = Vec::with_capacity(count);

        for offset in 0..count_u64 {
            let key_id = self.next_key_id + offset;
            let keypair = PQKeyPair::new();
            public_keys.push(PQEpochPreKeyPublic {
                key_id,
                public_key_bytes: keypair.public_key_bytes(),
            });

            self.active.insert(
                key_id,
                ManagedPQEpochPrivateKey {
                    generation,
                    not_before_unix_secs,
                    expires_at_unix_secs,
                    keypair,
                },
            );
        }

        self.current_generation = generation;
        self.next_key_id = next_key_id;

        Ok(public_keys)
    }

    pub fn public_keys_for_generation(&self, generation: u64) -> Vec<PQEpochPreKeyPublic> {
        self.active
            .iter()
            .filter(|(_, record)| record.generation == generation)
            .map(|(key_id, record)| PQEpochPreKeyPublic {
                key_id: *key_id,
                public_key_bytes: record.keypair.public_key_bytes(),
            })
            .collect()
    }

    pub fn decapsulate_at(
        &self,
        key_id: u64,
        ciphertext: &[u8],
        now_unix_secs: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let record = self
            .active
            .get(&key_id)
            .ok_or_else(|| match self.status(key_id) {
                PQEpochKeyLifecycleStatus::Consumed => {
                    anyhow!("PQ epoch private key was already consumed: {}", key_id)
                }
                PQEpochKeyLifecycleStatus::Retired => {
                    anyhow!("PQ epoch private key is retired: {}", key_id)
                }
                _ => anyhow!("Missing PQ epoch private key: {}", key_id),
            })?;

        if now_unix_secs < record.not_before_unix_secs {
            bail!("PQ epoch private key is not active yet");
        }

        if now_unix_secs > record.expires_at_unix_secs {
            bail!("PQ epoch private key has expired");
        }

        record.keypair.decapsulate(ciphertext)
    }

    pub fn validate_consume(&self, key_id: u64) -> Result<()> {
        if self.active.contains_key(&key_id) {
            Ok(())
        } else {
            bail!("PQ epoch private key cannot be consumed: {}", key_id)
        }
    }

    pub fn commit_consume(&mut self, key_id: u64) -> Result<()> {
        self.active
            .remove(&key_id)
            .ok_or_else(|| anyhow!("PQ epoch private key cannot be consumed: {}", key_id))?;
        self.consumed.insert(key_id);
        Ok(())
    }

    pub fn retire_key(&mut self, key_id: u64) -> Result<()> {
        self.active
            .remove(&key_id)
            .ok_or_else(|| anyhow!("PQ epoch private key cannot be retired: {}", key_id))?;
        self.retired.insert(key_id);
        Ok(())
    }

    pub fn retire_expired(&mut self, now_unix_secs: u64) -> usize {
        let expired_ids: Vec<u64> = self
            .active
            .iter()
            .filter(|(_, record)| now_unix_secs > record.expires_at_unix_secs)
            .map(|(key_id, _)| *key_id)
            .collect();

        for key_id in &expired_ids {
            if self.active.remove(key_id).is_some() {
                self.retired.insert(*key_id);
            }
        }

        expired_ids.len()
    }

    pub fn retire_before_generation(&mut self, minimum_generation: u64) -> usize {
        let retired_ids: Vec<u64> = self
            .active
            .iter()
            .filter(|(_, record)| record.generation < minimum_generation)
            .map(|(key_id, _)| *key_id)
            .collect();

        for key_id in &retired_ids {
            if self.active.remove(key_id).is_some() {
                self.retired.insert(*key_id);
            }
        }

        retired_ids.len()
    }
}

fn validate_batch_metadata(
    generation: u64,
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    prekeys: &[PQEpochPreKeyPublic],
) -> Result<()> {
    if generation == 0 {
        bail!("PQ epoch batch generation zero is reserved for legacy state");
    }

    validate_lifetime(created_at_unix_secs, expires_at_unix_secs)?;

    if prekeys.is_empty() || prekeys.len() > MAX_PQ_EPOCH_KEYS_PER_BATCH {
        bail!(
            "PQ epoch batch key count must be between 1 and {}",
            MAX_PQ_EPOCH_KEYS_PER_BATCH
        );
    }

    let mut previous_key_id = None;

    for prekey in prekeys {
        if let Some(previous) = previous_key_id {
            if prekey.key_id <= previous {
                bail!("PQ epoch key ids must be strictly increasing and unique");
            }
        }

        <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(&prekey.public_key_bytes)
            .map_err(|_| anyhow!("invalid ML-KEM-768 PQ epoch public key"))?;

        previous_key_id = Some(prekey.key_id);
    }

    Ok(())
}

fn validate_lifetime(not_before: u64, expires_at: u64) -> Result<()> {
    if expires_at <= not_before {
        bail!("PQ epoch key validity window is empty or reversed");
    }

    let lifetime = expires_at - not_before;
    if lifetime > MAX_PQ_EPOCH_BATCH_LIFETIME_SECS {
        bail!("PQ epoch key validity window exceeds maximum lifetime");
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_signing_payload(
    user_id: &str,
    device_id: &str,
    generation: u64,
    created_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    signer_ed25519_key: Ed25519PublicKey,
    signer_mldsa_public_key_bytes: &[u8],
    prekeys: &[PQEpochPreKeyPublic],
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    append_bytes(&mut output, PQ_EPOCH_KEY_BATCH_SIGNING_DOMAIN)
        .map_err(|err| encoding_err("failed to encode PQ epoch signing domain", err))?;
    append_u8(&mut output, PQ_EPOCH_KEY_BATCH_VERSION);
    append_u8(&mut output, PQ_EPOCH_KEY_BATCH_SUITE_MLKEM768);
    append_string(&mut output, user_id)
        .map_err(|err| encoding_err("failed to encode PQ epoch signing user_id", err))?;
    append_string(&mut output, device_id)
        .map_err(|err| encoding_err("failed to encode PQ epoch signing device_id", err))?;
    append_u64_le(&mut output, generation);
    append_u64_le(&mut output, created_at_unix_secs);
    append_u64_le(&mut output, expires_at_unix_secs);
    output.extend_from_slice(signer_ed25519_key.as_bytes());
    append_bytes(&mut output, signer_mldsa_public_key_bytes)
        .map_err(|err| encoding_err("failed to encode PQ epoch signing ML-DSA key", err))?;
    append_prekeys(&mut output, prekeys)?;
    Ok(output)
}

fn append_prekeys(output: &mut Vec<u8>, prekeys: &[PQEpochPreKeyPublic]) -> Result<()> {
    let count =
        u32::try_from(prekeys.len()).map_err(|_| anyhow!("PQ epoch key count exceeds u32"))?;
    append_u32_le(output, count);

    for prekey in prekeys {
        append_u64_le(output, prekey.key_id);
        append_bytes(output, &prekey.public_key_bytes)
            .map_err(|err| encoding_err("failed to encode PQ epoch public key", err))?;
    }

    Ok(())
}

fn read_prekeys(decoder: &mut Decoder<'_>) -> Result<Vec<PQEpochPreKeyPublic>> {
    let count = decoder
        .read_u32_le()
        .map_err(|err| encoding_err("PQ epoch batch missing key count", err))?
        as usize;

    if count == 0 || count > MAX_PQ_EPOCH_KEYS_PER_BATCH {
        bail!("PQ epoch batch key count is outside allowed bounds");
    }

    let mut prekeys = Vec::with_capacity(count);

    for _ in 0..count {
        let key_id = decoder
            .read_u64_le()
            .map_err(|err| encoding_err("PQ epoch batch missing key id", err))?;
        let public_key_bytes = decoder
            .read_bytes()
            .map_err(|err| encoding_err("PQ epoch batch missing public key", err))?;
        prekeys.push(PQEpochPreKeyPublic {
            key_id,
            public_key_bytes,
        });
    }

    Ok(prekeys)
}

fn encoding_err(context: &str, err: ProtocolEncodingError) -> anyhow::Error {
    anyhow!("{}: {:?}", context, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_store_consumes_once_and_retires_expired() -> Result<()> {
        let mut store = PQEpochPrivateKeyStore::new(10);
        let public = store.generate_batch(1, 2, 100, 200)?;

        assert_eq!(public.len(), 2);
        assert_eq!(store.status(10), PQEpochKeyLifecycleStatus::Active);

        let receiver_pk =
            <mlkem768::PublicKey as PQPublicKeyTrait>::from_bytes(&public[0].public_key_bytes)
                .map_err(|_| anyhow!("invalid generated key"))?;
        let (ciphertext, sender_secret) = PQKeyPair::encapsulate_to(&receiver_pk);
        let receiver_secret = store.decapsulate_at(10, &ciphertext, 150)?;
        assert_eq!(sender_secret.as_slice(), receiver_secret.as_slice());

        store.commit_consume(10)?;
        assert_eq!(store.status(10), PQEpochKeyLifecycleStatus::Consumed);
        assert!(store.decapsulate_at(10, &ciphertext, 150).is_err());

        assert_eq!(store.retire_expired(201), 1);
        assert_eq!(store.status(11), PQEpochKeyLifecycleStatus::Retired);

        Ok(())
    }

    #[test]
    fn private_key_store_enforces_global_retention_bound() -> Result<()> {
        let mut store = PQEpochPrivateKeyStore::new_with_max_active_keys(50, 3)?;
        store.generate_batch(1, 2, 100, 200)?;
        assert_eq!(store.available_capacity(), 1);
        assert!(store.generate_batch(2, 2, 100, 200).is_err());

        store.retire_before_generation(2);
        assert_eq!(store.active_count(), 0);
        store.generate_batch(2, 3, 100, 200)?;
        assert_eq!(store.active_count(), 3);
        assert!(store.needs_replenishment(3));

        Ok(())
    }

    #[test]
    fn signed_batch_roundtrip_and_verify() -> Result<()> {
        let account = Account::new();
        let mldsa = MLDSAIdentityKeyPair::new();
        let mut store = PQEpochPrivateKeyStore::new(1000);
        let prekeys = store.generate_batch(1, 3, 1_000, 2_000)?;

        let batch = SignedPQEpochKeyBatch::sign(
            &account,
            &mldsa,
            "@alice:example.org",
            "ALICE",
            1,
            1_000,
            2_000,
            prekeys,
        )?;

        let encoded = batch.to_canonical_frame_bytes()?;
        let decoded = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&encoded)?;
        decoded.verify(
            ExpectedPQEpochBatchIdentity::new("@alice:example.org", "ALICE"),
            account.ed25519_key(),
            &mldsa.public_key_bytes(),
            1_500,
            1,
        )?;

        Ok(())
    }
}
