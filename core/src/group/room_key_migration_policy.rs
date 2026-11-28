//! Room-key recipient planning and share enforcement during a classical -> PQ migration.
//!
//! [`authorize_room_key_share`] decides which recipient devices may receive a room key and over
//! which channel, for a given share path, and returns non-forgeable [`ShareAuthorization`]s.
//! [`seal_authorized_room_key_share`] is the enforcement point: it seals a room key for exactly
//! one authorized (user, device, session, channel) and refuses anything else. Under the
//! production `E2eePolicy`, `require_pq_room_key_transport` additionally rejects every classical
//! transport, so classical shares exist only in an explicit migration profile and only through
//! this gate. The core exposes no other forwarding or key-request sender, and it rejects forwarded
//! room keys on receipt (`reject_forwarded_room_key_unsupported`).
//!
//! Threat addressed: the homeserver controls the device list. During a migration, a policy that
//! falls back to classical Olm for users "without PQ devices" can be downgraded by a server that
//! hides a user's PQ devices. `StickyPq` closes this: once a user's PQ capability commitment has
//! been verified and pinned, that user never receives a classical share again, whatever device
//! list the server returns.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use vodozemac::{Ed25519PublicKey, Ed25519Signature};

use crate::mldsa_identity::verify_detached;

/// Domain separator for user-level PQ capability commitments.
pub const PQ_CAPABILITY_COMMITMENT_DOMAIN: &[u8] = b"safe-e2ee/user-pq-capability-commitment/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomKeyMigrationPolicy {
    /// Production default: PQ devices only; legacy devices never receive room keys.
    StrictPq,
    /// Classical share to a legacy device only when its user shows no PQ device.
    /// Vulnerable to device-hiding by the homeserver; kept for evaluation and comparison.
    UserFallback,
    /// `UserFallback`, except that pinned PQ-capable users never receive classical shares.
    StickyPq,
}

impl Default for RoomKeyMigrationPolicy {
    fn default() -> Self {
        RoomKeyMigrationPolicy::StrictPq
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCapability {
    Pq,
    LegacyClassical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientDevice {
    pub user_id: String,
    pub device_id: String,
    pub capability: DeviceCapability,
    /// Device is signed by the user's self-signing (cross-signing) key.
    pub cross_signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationAlert {
    /// A pinned PQ-capable user is presented without any PQ device: possible downgrade.
    PqCapabilityWithdrawn { user_id: String },
    /// A commitment for a pinned user arrived with a different PQ identity key.
    CommitmentKeyChanged { user_id: String },
    /// A device without cross-signature was ignored.
    UnsignedDeviceIgnored { user_id: String, device_id: String },
    /// A pinned room member was returned with no device at all (whole-device hiding).
    PinnedMemberWithoutDevices { user_id: String },
    /// A device of a user who is not a member of the authenticated room state was ignored.
    NonMemberDeviceIgnored { user_id: String, device_id: String },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RoomKeyRecipientPlan {
    pub pq: Vec<(String, String)>,
    pub classical: Vec<(String, String)>,
    pub withheld: Vec<(String, String)>,
    pub alerts: Vec<MigrationAlert>,
}

/// Per-user pin state. Every change increments `version`; a reset leaves a tombstone instead of
/// deleting the entry, so that an older pin arriving from another own device cannot resurrect it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinState {
    Pinned(Vec<u8>),
    Reset {
        withdrawn_key: Vec<u8>,
        reason: ResetReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    /// Signed by the user's trusted master key ([`pq_capability_reset_message`]).
    UserSigned,
    /// Identity change verified through the trust store ([`verify_identity_change`]).
    IdentityChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinEntry {
    pub version: u64,
    pub state: PinState,
    /// Highest epoch of a master-signed floor claim ever accepted for this user. Carried across
    /// pin, reset and re-pin, and merged by maximum, so an old claim can never be accepted again
    /// after any number of pin-reset-repin cycles.
    pub claim_epoch_seen: Option<u64>,
}

/// The sender's record of a user's cross-signing master key: learned on first use or from an
/// out-of-band verified device, and changed only by [`PqCapabilityPins::apply_identity_change`].
/// Every master-signed input (floor claims, resets, commitments) is checked against this record,
/// never against a key supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterRecord {
    pub version: u64,
    pub key: [u8; 32],
    pub verified: bool,
}

/// A conflict found while merging two pin stores: same version, different content. The merge
/// keeps a deterministic winner so that all devices converge, and reports the conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinConflict {
    pub user_id: String,
    pub version: u64,
}

/// Pinned user-level PQ identities with versioned entries and reset tombstones.
#[derive(Debug, Default, Clone)]
pub struct PqCapabilityPins {
    entries: BTreeMap<String, PinEntry>,
    masters: BTreeMap<String, MasterRecord>,
}

fn entry_bytes(e: &PinEntry) -> Vec<u8> {
    let mut m = state_bytes(e);
    match e.claim_epoch_seen {
        None => m.push(0),
        Some(x) => {
            m.push(1);
            m.extend_from_slice(&x.to_le_bytes());
        }
    }
    m
}

/// Version and state, without the claim epoch: the deterministic tie-break of [`merge_from`]
/// uses only these, and the epoch is merged separately by maximum.
fn state_bytes(e: &PinEntry) -> Vec<u8> {
    let mut m = e.version.to_le_bytes().to_vec();
    match &e.state {
        PinState::Pinned(k) => {
            m.push(1);
            m.extend_from_slice(&(k.len() as u64).to_le_bytes());
            m.extend_from_slice(k);
        }
        PinState::Reset {
            withdrawn_key,
            reason,
        } => {
            m.push(2);
            m.push(match reason {
                ResetReason::UserSigned => 1,
                ResetReason::IdentityChange => 2,
            });
            m.extend_from_slice(&(withdrawn_key.len() as u64).to_le_bytes());
            m.extend_from_slice(withdrawn_key);
        }
    }
    m
}

impl PqCapabilityPins {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pinned(&self, user_id: &str) -> bool {
        matches!(
            self.entries.get(user_id),
            Some(PinEntry {
                state: PinState::Pinned(_),
                ..
            })
        )
    }

    /// Number of currently pinned users (tombstones excluded).
    pub fn len(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, PinState::Pinned(_)))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn entry(&self, user_id: &str) -> Option<&PinEntry> {
        self.entries.get(user_id)
    }

    pub fn pinned_key(&self, user_id: &str) -> Option<&[u8]> {
        match self.entries.get(user_id) {
            Some(PinEntry {
                state: PinState::Pinned(k),
                ..
            }) => Some(k.as_slice()),
            _ => None,
        }
    }

    /// Pin a user after the caller has verified the bound commitment ([`verify_bound_commitment`]).
    /// A different key for a pinned user is rejected (identity change, fail closed). After a reset,
    /// the withdrawn key cannot be pinned again (replay of the old commitment); a new key can.
    pub fn pin_verified(&mut self, user_id: &str, mldsa_public_key: &[u8]) -> Result<()> {
        if user_id.is_empty() || mldsa_public_key.is_empty() {
            bail!("PQ capability pin rejected: empty user or key");
        }
        match self.entries.get(user_id) {
            None => {
                self.entries.insert(
                    user_id.into(),
                    PinEntry {
                        version: 1,
                        state: PinState::Pinned(mldsa_public_key.to_vec()),
                        claim_epoch_seen: None,
                    },
                );
                Ok(())
            }
            Some(PinEntry {
                state: PinState::Pinned(k),
                ..
            }) if k.as_slice() == mldsa_public_key => Ok(()),
            Some(PinEntry {
                state: PinState::Pinned(_),
                ..
            }) => {
                bail!(
                    "PQ capability pin rejected: commitment key changed for {}",
                    user_id
                )
            }
            Some(PinEntry {
                version,
                state: PinState::Reset { withdrawn_key, .. },
                claim_epoch_seen,
            }) => {
                if withdrawn_key.as_slice() == mldsa_public_key {
                    bail!("PQ capability pin rejected: {} withdrew this key", user_id);
                }
                let v = version + 1;
                let seen = *claim_epoch_seen;
                self.entries.insert(
                    user_id.into(),
                    PinEntry {
                        version: v,
                        state: PinState::Pinned(mldsa_public_key.to_vec()),
                        claim_epoch_seen: seen,
                    },
                );
                Ok(())
            }
        }
    }

    /// Account-level PQ floor learned from a device of `user_id` that the trust store holds as a
    /// verified SafeMeet (PQ) device: its recorded ML-DSA key must equal `device_mldsa_public_key`
    /// and its trust state must allow room keys under `trust_policy`. No extra data is published.
    /// The floor is a marker, not a key: if the user is already pinned, nothing changes.
    pub fn pin_floor_from_trusted_pq_device(
        &mut self,
        trust: &crate::trust_store::TrustStore,
        trust_policy: crate::trust_store::RoomKeySharingPolicy,
        user_id: &str,
        device_id: &str,
        device_mldsa_public_key: &[u8],
    ) -> Result<()> {
        let expected = crate::device_bundle::ExpectedDeviceIdentity::new(user_id, device_id);
        trust.ensure_device_keys_match(expected, None, Some(device_mldsa_public_key))?;
        trust.ensure_expected_device_can_receive_room_key_with_policy(expected, trust_policy)?;
        let mut evidence = b"device:".to_vec();
        evidence.extend_from_slice(device_id.as_bytes());
        evidence.push(0);
        evidence.extend_from_slice(device_mldsa_public_key);
        self.pin_floor_marker(user_id, &evidence)
    }

    /// Account-level PQ floor learned from a short capability claim ([`pq_floor_claim_message`];
    /// 64-byte signature) signed by the master key this store holds for `user_id`
    /// ([`Self::trusted_master`]); `claimed_master` must equal it. Claims are accepted only with
    /// an epoch above every epoch ever accepted for the user, across any number of
    /// pin-reset-repin cycles; a re-upgrade publishes a claim with a new epoch.
    pub fn pin_floor_from_master_claim(
        &mut self,
        user_id: &str,
        epoch: u64,
        claimed_master: &Ed25519PublicKey,
        master_signature: &Ed25519Signature,
    ) -> Result<()> {
        let trusted = self.trusted_master(user_id).ok_or_else(|| {
            anyhow!(
                "PQ floor claim rejected: no trusted master key for {}",
                user_id
            )
        })?;
        if &trusted != claimed_master {
            bail!(
                "PQ floor claim rejected: not signed by the trusted master key of {}",
                user_id
            );
        }
        trusted
            .verify(&pq_floor_claim_message(user_id, epoch), master_signature)
            .map_err(|e| anyhow!("PQ floor claim rejected: master signature: {}", e))?;
        let seen = self.entries.get(user_id).and_then(|e| e.claim_epoch_seen);
        let pinned = self.is_pinned(user_id);
        if !pinned && seen.is_some_and(|s| epoch <= s) {
            bail!(
                "PQ floor claim rejected: epoch {} is not newer than {} already accepted for {}",
                epoch,
                seen.unwrap_or_default(),
                user_id
            );
        }
        if !pinned {
            let mut evidence = b"claim:".to_vec();
            evidence.extend_from_slice(&epoch.to_le_bytes());
            self.pin_floor_marker(user_id, &evidence)?;
        }
        if let Some(e) = self.entries.get_mut(user_id) {
            e.claim_epoch_seen = Some(e.claim_epoch_seen.map_or(epoch, |s| s.max(epoch)));
        }
        Ok(())
    }

    /// The master key this store trusts for `user_id`, if any.
    pub fn trusted_master(&self, user_id: &str) -> Option<Ed25519PublicKey> {
        self.masters
            .get(user_id)
            .and_then(|r| Ed25519PublicKey::from_slice(&r.key).ok())
    }

    pub fn master_record(&self, user_id: &str) -> Option<&MasterRecord> {
        self.masters.get(user_id)
    }

    /// Record a user's master key on first use (trust on first use, as for cross-signing
    /// identities in Matrix). A different key for a user already recorded is refused: changing it
    /// requires [`Self::verify_identity_change`].
    pub fn pin_master_first_use(&mut self, user_id: &str, master: &Ed25519PublicKey) -> Result<()> {
        match self.masters.get(user_id) {
            None => {
                self.masters.insert(
                    user_id.into(),
                    MasterRecord {
                        version: 1,
                        key: master.as_bytes().to_owned(),
                        verified: false,
                    },
                );
                Ok(())
            }
            Some(r) if &r.key == master.as_bytes() => Ok(()),
            Some(_) => bail!(
                "master key of {} changed: accept it only through a verified identity change",
                user_id
            ),
        }
    }

    /// Record a user's master key as verified: an out-of-band verified device of the user
    /// (trust store state `Verified`, recorded Ed25519 key) must have signed
    /// [`master_attestation_message`] for this key. A different key than one already recorded is
    /// refused, as in [`Self::pin_master_first_use`].
    #[allow(clippy::too_many_arguments)]
    pub fn pin_master_verified(
        &mut self,
        trust: &crate::trust_store::TrustStore,
        user_id: &str,
        verified_device_id: &str,
        device_ed25519: &Ed25519PublicKey,
        master: &Ed25519PublicKey,
        device_signature: &Ed25519Signature,
    ) -> Result<()> {
        ensure_verified_device(trust, user_id, verified_device_id, device_ed25519)?;
        device_ed25519
            .verify(
                &master_attestation_message(
                    user_id,
                    verified_device_id,
                    &device_ed25519.to_base64(),
                    &master.to_base64(),
                ),
                device_signature,
            )
            .map_err(|e| anyhow!("master attestation rejected: {}", e))?;
        match self.masters.get(user_id) {
            Some(r) if &r.key != master.as_bytes() => bail!(
                "master key of {} changed: accept it only through a verified identity change",
                user_id
            ),
            Some(r) if r.verified => Ok(()),
            other => {
                let version = other.map_or(1, |r| r.version + 1);
                self.masters.insert(
                    user_id.into(),
                    MasterRecord {
                        version,
                        key: master.as_bytes().to_owned(),
                        verified: true,
                    },
                );
                Ok(())
            }
        }
    }

    /// Pin from an ML-DSA commitment bound to the master key this store holds for the user.
    pub fn pin_from_bound_commitment(
        &mut self,
        user_id: &str,
        mldsa_public_key: &[u8],
        pq_signature: &[u8],
        claimed_master: &Ed25519PublicKey,
        master_signature: &Ed25519Signature,
    ) -> Result<()> {
        let trusted = self.trusted_master(user_id);
        verify_bound_commitment(
            user_id,
            mldsa_public_key,
            pq_signature,
            claimed_master,
            master_signature,
            trusted.as_ref(),
        )?;
        self.pin_verified(user_id, mldsa_public_key)
    }

    /// Store a floor entry whose value names the evidence it was learned from. Re-pinning after a
    /// reset is refused only for the same evidence (a replay); new evidence pins again.
    fn pin_floor_marker(&mut self, user_id: &str, evidence: &[u8]) -> Result<()> {
        match self.entries.get(user_id) {
            Some(PinEntry {
                state: PinState::Pinned(_),
                ..
            }) => Ok(()),
            _ => {
                let mut v = PQ_FLOOR_MARKER.to_vec();
                v.extend_from_slice(evidence);
                self.pin_verified(user_id, &v)
            }
        }
    }

    /// Reset authorized by the user: a signature by the master key the caller trusts for this
    /// user over [`pq_capability_reset_message`], which names the pinned key AND its version, so an
    /// old reset cannot be replayed against a later pin.
    pub fn reset_user_signed(
        &mut self,
        user_id: &str,
        reset_signature: &Ed25519Signature,
    ) -> Result<()> {
        let trusted = self.trusted_master(user_id).ok_or_else(|| {
            anyhow!(
                "PQ capability reset rejected: no trusted master key for {}",
                user_id
            )
        })?;
        let (version, key, seen) = match self.entries.get(user_id) {
            Some(PinEntry {
                version,
                state: PinState::Pinned(k),
                claim_epoch_seen,
            }) => (*version, k.clone(), *claim_epoch_seen),
            _ => bail!("PQ capability reset rejected: {} is not pinned", user_id),
        };
        let msg = pq_capability_reset_message(user_id, &key, version);
        trusted
            .verify(&msg, reset_signature)
            .map_err(|e| anyhow!("PQ capability reset rejected: master signature: {}", e))?;
        self.entries.insert(
            user_id.into(),
            PinEntry {
                version: version + 1,
                state: PinState::Reset {
                    withdrawn_key: key,
                    reason: ResetReason::UserSigned,
                },
                claim_epoch_seen: seen,
            },
        );
        Ok(())
    }

    /// Authorize a change of `user_id`'s master key. Requires the master key this store holds
    /// for the user (the old one), an out-of-band verified device of the user (trust store state
    /// `Verified`, recorded Ed25519 key) that signed the transition old -> new
    /// ([`identity_change_message`]), and the new master's signature over the same message
    /// (proof of possession). The authorization records the versions of the master record and of
    /// the pin entry it was issued against; [`Self::apply_identity_change`] consumes it and
    /// refuses it if either has changed since, so it cannot be applied twice or to a newer state.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_identity_change(
        &self,
        trust: &crate::trust_store::TrustStore,
        user_id: &str,
        verified_device_id: &str,
        device_ed25519: &Ed25519PublicKey,
        new_master: &Ed25519PublicKey,
        device_signature: &Ed25519Signature,
        new_master_signature: &Ed25519Signature,
    ) -> Result<VerifiedIdentityChange> {
        let old = self.masters.get(user_id).ok_or_else(|| {
            anyhow!(
                "identity change rejected: no trusted master key recorded for {}",
                user_id
            )
        })?;
        let old_key = Ed25519PublicKey::from_slice(&old.key)
            .map_err(|e| anyhow!("identity change rejected: stored master: {}", e))?;
        if &old_key == new_master {
            bail!("identity change rejected: master key unchanged");
        }
        ensure_verified_device(trust, user_id, verified_device_id, device_ed25519)?;
        let msg = identity_change_message(
            user_id,
            verified_device_id,
            &device_ed25519.to_base64(),
            &old_key.to_base64(),
            &new_master.to_base64(),
        );
        device_ed25519.verify(&msg, device_signature).map_err(|e| {
            anyhow!(
                "identity change rejected: verified device did not authorize it: {}",
                e
            )
        })?;
        new_master.verify(&msg, new_master_signature).map_err(|e| {
            anyhow!(
                "identity change rejected: new master proof of possession: {}",
                e
            )
        })?;
        Ok(VerifiedIdentityChange {
            user_id: user_id.into(),
            new_master: *new_master,
            master_version: old.version,
            pin_version: self.entries.get(user_id).map(|e| e.version),
        })
    }

    /// Apply an identity change authorized by [`Self::verify_identity_change`] on this state: the
    /// new master replaces the old one, and a pinned floor is reset (a tombstone, so that the user
    /// re-establishes it). The authorization is consumed, and refused if the master record or the
    /// pin entry changed after it was issued.
    pub fn apply_identity_change(&mut self, change: VerifiedIdentityChange) -> Result<()> {
        let cur_master = self.masters.get(&change.user_id).map(|r| r.version);
        let cur_pin = self.entries.get(&change.user_id).map(|e| e.version);
        if cur_master != Some(change.master_version) || cur_pin != change.pin_version {
            bail!(
                "identity change rejected: authorization for {} is stale (state changed since it was verified)",
                change.user_id
            );
        }
        self.masters.insert(
            change.user_id.clone(),
            MasterRecord {
                version: change.master_version + 1,
                key: change.new_master.as_bytes().to_owned(),
                verified: true,
            },
        );
        if let Some(PinEntry {
            version,
            state: PinState::Pinned(k),
            claim_epoch_seen,
        }) = self.entries.get(&change.user_id)
        {
            let e = PinEntry {
                version: version + 1,
                state: PinState::Reset {
                    withdrawn_key: k.clone(),
                    reason: ResetReason::IdentityChange,
                },
                claim_epoch_seen: *claim_epoch_seen,
            };
            self.entries.insert(change.user_id.clone(), e);
        }
        Ok(())
    }

    /// Merge another own device's pins. Per user, the higher version wins; equal versions with
    /// different content are resolved deterministically (larger encoding wins) and reported.
    /// The merge is commutative, associative and idempotent, so devices converge whatever the
    /// order in which they synchronize, and a tombstone is never overridden by an older pin.
    pub fn merge_from(&mut self, other: &PqCapabilityPins) -> Vec<PinConflict> {
        let mut conflicts = Vec::new();
        for (u, inc) in &other.entries {
            let merged = match self.entries.get(u) {
                None => inc.clone(),
                Some(cur) => {
                    let epoch = match (cur.claim_epoch_seen, inc.claim_epoch_seen) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                    let mut win = if inc.version > cur.version {
                        inc.clone()
                    } else if inc.version == cur.version && state_bytes(inc) != state_bytes(cur) {
                        conflicts.push(PinConflict {
                            user_id: u.clone(),
                            version: inc.version,
                        });
                        if state_bytes(inc) > state_bytes(cur) {
                            inc.clone()
                        } else {
                            cur.clone()
                        }
                    } else {
                        cur.clone()
                    };
                    win.claim_epoch_seen = epoch;
                    win
                }
            };
            self.entries.insert(u.clone(), merged);
        }
        for (u, inc) in &other.masters {
            let take = match self.masters.get(u) {
                None => true,
                Some(cur) if inc.version > cur.version => true,
                Some(cur) if inc.version == cur.version && inc != cur => {
                    conflicts.push(PinConflict {
                        user_id: u.clone(),
                        version: inc.version,
                    });
                    (inc.key, inc.verified) > (cur.key, cur.verified)
                }
                _ => false,
            };
            if take {
                self.masters.insert(u.clone(), inc.clone());
            }
        }
        conflicts
    }
}

/// Marker stored for an account-level PQ floor that was not learned from a user-level ML-DSA key.
pub const PQ_FLOOR_MARKER: &[u8] = b"safe-e2ee/pq-floor/v1";

/// Message a user's master key signs to declare an account-level PQ floor at `epoch`.
pub fn pq_floor_claim_message(user_id: &str, epoch: u64) -> Vec<u8> {
    let mut m = b"safe-e2ee/user-pq-floor-claim/v1".to_vec();
    m.extend_from_slice(&(user_id.len() as u32).to_le_bytes());
    m.extend_from_slice(user_id.as_bytes());
    m.extend_from_slice(&epoch.to_le_bytes());
    m
}

/// Domain separator for user-signed PQ capability resets.
pub const PQ_CAPABILITY_RESET_DOMAIN: &[u8] = b"safe-e2ee/user-pq-capability-reset/v2";

/// Message a user's master key signs to withdraw the pinned PQ key at a given pin version.
pub fn pq_capability_reset_message(
    user_id: &str,
    pinned_mldsa_public_key: &[u8],
    pin_version: u64,
) -> Vec<u8> {
    let mut m = PQ_CAPABILITY_RESET_DOMAIN.to_vec();
    m.extend_from_slice(&(user_id.len() as u32).to_le_bytes());
    m.extend_from_slice(user_id.as_bytes());
    m.extend_from_slice(&(pinned_mldsa_public_key.len() as u32).to_le_bytes());
    m.extend_from_slice(pinned_mldsa_public_key);
    m.extend_from_slice(&pin_version.to_le_bytes());
    m
}

/// Proof that a user's new master key was verified. Only [`verify_identity_change`] creates it.
#[derive(Debug)]
pub struct VerifiedIdentityChange {
    user_id: String,
    new_master: Ed25519PublicKey,
    master_version: u64,
    pin_version: Option<u64>,
}

impl VerifiedIdentityChange {
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
    pub fn new_master(&self) -> &Ed25519PublicKey {
        &self.new_master
    }
}

/// Message by which a new master key cross-signs one of the user's devices.
pub fn identity_change_message(
    user_id: &str,
    device_id: &str,
    device_ed25519_base64: &str,
    old_master_base64: &str,
    new_master_base64: &str,
) -> Vec<u8> {
    let mut m = b"safe-e2ee/identity-change/v2".to_vec();
    for f in [
        user_id,
        device_id,
        device_ed25519_base64,
        old_master_base64,
        new_master_base64,
    ] {
        m.extend_from_slice(&(f.len() as u32).to_le_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m
}

/// The device must be recorded in the trust store with exactly this Ed25519 key, in state
/// `Verified` (an out-of-band safety-number match), not merely pinned on first use.
fn ensure_verified_device(
    trust: &crate::trust_store::TrustStore,
    user_id: &str,
    device_id: &str,
    device_ed25519: &Ed25519PublicKey,
) -> Result<()> {
    use crate::device_bundle::ExpectedDeviceIdentity;
    use crate::trust_store::VerificationState;
    let state = trust.ensure_device_keys_match(
        ExpectedDeviceIdentity::new(user_id, device_id),
        Some(&device_ed25519.to_base64()),
        None,
    )?;
    if state != VerificationState::Verified {
        bail!(
            "device {} {} is not verified out of band",
            user_id,
            device_id
        );
    }
    Ok(())
}

/// Message by which an out-of-band verified device vouches for its user's master key.
pub fn master_attestation_message(
    user_id: &str,
    device_id: &str,
    device_ed25519_base64: &str,
    master_base64: &str,
) -> Vec<u8> {
    let mut m = b"safe-e2ee/master-attestation/v1".to_vec();
    for f in [user_id, device_id, device_ed25519_base64, master_base64] {
        m.extend_from_slice(&(f.len() as u32).to_le_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m
}

/// Canonical message signed by a user's ML-DSA identity to commit to PQ capability.
pub fn pq_capability_commitment_message(user_id: &str, mldsa_public_key: &[u8]) -> Vec<u8> {
    let mut m = PQ_CAPABILITY_COMMITMENT_DOMAIN.to_vec();
    m.extend_from_slice(&(user_id.len() as u32).to_le_bytes());
    m.extend_from_slice(user_id.as_bytes());
    m.extend_from_slice(&(mldsa_public_key.len() as u32).to_le_bytes());
    m.extend_from_slice(mldsa_public_key);
    m
}

/// Verify a user-level PQ capability commitment and bind it to the user's identity.
///
/// Both checks are required:
/// * proof of possession: `pq_signature` by the committed ML-DSA key, and
/// * identity binding: `master_signature` by the user's classical master (cross-signing) key,
///   which must equal the key the caller already trusts for `user_id` (TOFU-pinned or verified).
///
/// Authentication only has to hold when the commitment is checked; a harvest-now-decrypt-later
/// adversary breaks classical confidentiality later, not today's signatures.
pub fn verify_bound_commitment(
    user_id: &str,
    mldsa_public_key: &[u8],
    pq_signature: &[u8],
    claimed_master: &Ed25519PublicKey,
    master_signature: &Ed25519Signature,
    trusted_master: Option<&Ed25519PublicKey>,
) -> Result<()> {
    let msg = pq_capability_commitment_message(user_id, mldsa_public_key);
    verify_detached(mldsa_public_key, &msg, pq_signature)?;
    let trusted = trusted_master.ok_or_else(|| {
        anyhow!(
            "PQ capability commitment rejected: no trusted master key for {}",
            user_id
        )
    })?;
    if trusted != claimed_master {
        bail!(
            "PQ capability commitment rejected: not signed by the trusted master key of {}",
            user_id
        );
    }
    trusted
        .verify(&msg, master_signature)
        .map_err(|e| anyhow!("PQ capability commitment rejected: master signature: {}", e))
}

/// Decide room-key recipients without a membership reference (kept for comparison).
/// A pinned user whose devices are all hidden raises no alert here; use
/// [`plan_room_key_recipients_for_members`] in integrations.
pub fn plan_room_key_recipients(
    policy: RoomKeyMigrationPolicy,
    devices: &[RecipientDevice],
    pins: &PqCapabilityPins,
) -> RoomKeyRecipientPlan {
    plan_inner(policy, devices, pins)
}

/// Decide room-key recipients against the member list of the authenticated room state
/// (`VerifiedRoomState` in this crate), not against the users that happen to appear in the
/// server's device list. Devices of non-members are ignored; a pinned member returned with no
/// device at all raises [`MigrationAlert::PinnedMemberWithoutDevices`].
pub fn plan_room_key_recipients_for_members(
    policy: RoomKeyMigrationPolicy,
    members: &[String],
    devices: &[RecipientDevice],
    pins: &PqCapabilityPins,
) -> RoomKeyRecipientPlan {
    let mut member_devices = Vec::with_capacity(devices.len());
    let mut ignored = Vec::new();
    for d in devices {
        if members.iter().any(|m| m == &d.user_id) {
            member_devices.push(d.clone());
        } else {
            ignored.push(d);
        }
    }
    let mut plan = plan_inner(policy, &member_devices, pins);
    for d in ignored {
        plan.alerts.push(MigrationAlert::NonMemberDeviceIgnored {
            user_id: d.user_id.clone(),
            device_id: d.device_id.clone(),
        });
        plan.withheld.push((d.user_id.clone(), d.device_id.clone()));
    }
    for m in members {
        let shown = member_devices
            .iter()
            .any(|d| &d.user_id == m && d.cross_signed);
        if !shown && pins.is_pinned(m) && policy == RoomKeyMigrationPolicy::StickyPq {
            plan.alerts
                .push(MigrationAlert::PinnedMemberWithoutDevices { user_id: m.clone() });
        }
    }
    plan
}

fn plan_inner(
    policy: RoomKeyMigrationPolicy,
    devices: &[RecipientDevice],
    pins: &PqCapabilityPins,
) -> RoomKeyRecipientPlan {
    let mut plan = RoomKeyRecipientPlan::default();
    let mut eligible: Vec<&RecipientDevice> = Vec::with_capacity(devices.len());
    for d in devices {
        if d.cross_signed {
            eligible.push(d);
        } else {
            plan.alerts.push(MigrationAlert::UnsignedDeviceIgnored {
                user_id: d.user_id.clone(),
                device_id: d.device_id.clone(),
            });
            plan.withheld.push((d.user_id.clone(), d.device_id.clone()));
        }
    }
    let mut users: Vec<&str> = eligible.iter().map(|d| d.user_id.as_str()).collect();
    users.sort_unstable();
    users.dedup();
    for user in users {
        let user_devices: Vec<&&RecipientDevice> =
            eligible.iter().filter(|d| d.user_id == user).collect();
        let has_pq = user_devices
            .iter()
            .any(|d| d.capability == DeviceCapability::Pq);
        let mut withdrawn = false;
        for d in user_devices {
            let id = (d.user_id.clone(), d.device_id.clone());
            match (policy, d.capability) {
                (_, DeviceCapability::Pq) => plan.pq.push(id),
                (RoomKeyMigrationPolicy::StrictPq, DeviceCapability::LegacyClassical) => {
                    plan.withheld.push(id)
                }
                (RoomKeyMigrationPolicy::UserFallback, DeviceCapability::LegacyClassical) => {
                    if has_pq {
                        plan.withheld.push(id)
                    } else {
                        plan.classical.push(id)
                    }
                }
                (RoomKeyMigrationPolicy::StickyPq, DeviceCapability::LegacyClassical) => {
                    if has_pq {
                        plan.withheld.push(id)
                    } else if pins.is_pinned(user) {
                        plan.withheld.push(id);
                        withdrawn = true;
                    } else {
                        plan.classical.push(id)
                    }
                }
            }
        }
        if withdrawn {
            plan.alerts.push(MigrationAlert::PqCapabilityWithdrawn {
                user_id: user.to_string(),
            });
        }
    }
    plan
}

/// Pin synchronization among one user's own devices.
///
/// The blob that travels through the homeserver is encrypted and authenticated with
/// XChaCha20-Poly1305 under a key shared only among the user's own devices. Import merges with
/// [`PqCapabilityPins::merge_from`]: per-user versions and tombstones make the result independent of
/// the order of synchronization, and an old blob (rollback) can neither remove a pin nor resurrect a
/// reset one. The blob carries the exporter's generation; a lower generation than already seen is
/// reported as stale but still merged, because with versioned entries it cannot do harm.
/// Pins and the highest generation form one local record (`to_local_record`).
///
/// Residual cases: a device attacked before newer pins reach it, and a device whose own local
/// storage is restored from an old state (it loses its own later pins until it syncs again).
#[derive(Clone, Debug, Default)]
pub struct PinSyncState {
    pub pins: PqCapabilityPins,
    max_seen_generation: u64,
}

const PIN_STORE_DOMAIN: &[u8] = b"safe-e2ee/pq-capability-pin-store/v4";

fn put_bytes(m: &mut Vec<u8>, b: &[u8]) {
    m.extend_from_slice(&(b.len() as u64).to_le_bytes());
    m.extend_from_slice(b);
}

fn encode_pins(pins: &PqCapabilityPins) -> Vec<u8> {
    let mut m = (pins.entries.len() as u64).to_le_bytes().to_vec();
    for (u, e) in &pins.entries {
        put_bytes(&mut m, u.as_bytes());
        put_bytes(&mut m, &entry_bytes(e));
    }
    m.extend_from_slice(&(pins.masters.len() as u64).to_le_bytes());
    for (u, r) in &pins.masters {
        put_bytes(&mut m, u.as_bytes());
        m.extend_from_slice(&r.version.to_le_bytes());
        m.extend_from_slice(&r.key);
        m.push(r.verified as u8);
    }
    m
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if b.len() < n {
        bail!("pin store truncated");
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Ok(h)
}
fn take_u64(b: &mut &[u8]) -> Result<u64> {
    let mut x = [0u8; 8];
    x.copy_from_slice(take(b, 8)?);
    Ok(u64::from_le_bytes(x))
}
fn take_bytes<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = take_u64(b)?;
    if n > (1 << 24) {
        bail!("pin store length out of range");
    }
    take(b, n as usize)
}

fn decode_entry(mut b: &[u8]) -> Result<PinEntry> {
    let version = take_u64(&mut b)?;
    let tag = take(&mut b, 1)?[0];
    let state = match tag {
        1 => PinState::Pinned(take_bytes(&mut b)?.to_vec()),
        2 => {
            let reason = match take(&mut b, 1)?[0] {
                1 => ResetReason::UserSigned,
                2 => ResetReason::IdentityChange,
                _ => bail!("bad reset reason"),
            };
            PinState::Reset {
                withdrawn_key: take_bytes(&mut b)?.to_vec(),
                reason,
            }
        }
        _ => bail!("bad pin entry tag"),
    };
    let claim_epoch_seen = match take(&mut b, 1)?[0] {
        0 => None,
        1 => Some(take_u64(&mut b)?),
        _ => bail!("bad claim epoch tag"),
    };
    if !b.is_empty() {
        bail!("pin entry has trailing bytes");
    }
    Ok(PinEntry {
        version,
        state,
        claim_epoch_seen,
    })
}

fn decode_pins(mut b: &[u8]) -> Result<PqCapabilityPins> {
    let n = take_u64(&mut b)?;
    if n > (1 << 20) {
        bail!("pin store too large");
    }
    let mut entries = BTreeMap::new();
    for _ in 0..n {
        let u = String::from_utf8(take_bytes(&mut b)?.to_vec())?;
        entries.insert(u, decode_entry(take_bytes(&mut b)?)?);
    }
    let nm = take_u64(&mut b)?;
    if nm > (1 << 20) {
        bail!("pin store too large");
    }
    let mut masters = BTreeMap::new();
    for _ in 0..nm {
        let u = String::from_utf8(take_bytes(&mut b)?.to_vec())?;
        let version = take_u64(&mut b)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(take(&mut b, 32)?);
        let verified = match take(&mut b, 1)?[0] {
            0 => false,
            1 => true,
            _ => bail!("bad master record flag"),
        };
        masters.insert(
            u,
            MasterRecord {
                version,
                key,
                verified,
            },
        );
    }
    if !b.is_empty() {
        bail!("pin store has trailing bytes");
    }
    Ok(PqCapabilityPins { entries, masters })
}

/// Encrypted pin store as stored on the homeserver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPinStore {
    pub generation: u64,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Result of importing a blob.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PinImport {
    /// The blob's generation was lower than one already seen (possible rollback by the server).
    pub stale: bool,
    pub conflicts: Vec<PinConflict>,
}

impl PinSyncState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn max_seen_generation(&self) -> u64 {
        self.max_seen_generation
    }

    /// Raise the generation marker with a value reported by another own device.
    pub fn observe_generation(&mut self, generation: u64) {
        self.max_seen_generation = self.max_seen_generation.max(generation);
    }

    pub fn export_encrypted(&mut self, key: &[u8; 32]) -> Result<EncryptedPinStore> {
        use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let generation = self
            .max_seen_generation
            .checked_add(1)
            .ok_or_else(|| anyhow!("generation overflow"))?;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(XChaCha20Poly1305::generate_nonce(&mut OsRng).as_slice());
        let mut aad = PIN_STORE_DOMAIN.to_vec();
        aad.extend_from_slice(&generation.to_le_bytes());
        let ct = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow!("bad pin store key"))?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &encode_pins(&self.pins),
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("pin store encryption failed"))?;
        self.max_seen_generation = generation;
        Ok(EncryptedPinStore {
            generation,
            nonce,
            ciphertext: ct,
        })
    }

    pub fn import_encrypted(
        &mut self,
        key: &[u8; 32],
        blob: &EncryptedPinStore,
    ) -> Result<PinImport> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let mut aad = PIN_STORE_DOMAIN.to_vec();
        aad.extend_from_slice(&blob.generation.to_le_bytes());
        let pt = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| anyhow!("bad pin store key"))?
            .decrypt(
                XNonce::from_slice(&blob.nonce),
                Payload {
                    msg: &blob.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("pin store authentication failed"))?;
        let incoming = decode_pins(&pt)?;
        let stale = blob.generation < self.max_seen_generation;
        let conflicts = self.pins.merge_from(&incoming);
        self.max_seen_generation = self.max_seen_generation.max(blob.generation);
        Ok(PinImport { stale, conflicts })
    }

    pub fn to_local_record(&self) -> Vec<u8> {
        let mut m = self.max_seen_generation.to_le_bytes().to_vec();
        m.extend_from_slice(&encode_pins(&self.pins));
        m
    }

    pub fn from_local_record(b: &[u8]) -> Result<Self> {
        if b.len() < 8 {
            bail!("pin record truncated");
        }
        let mut g = [0u8; 8];
        g.copy_from_slice(&b[..8]);
        Ok(Self {
            pins: decode_pins(&b[8..])?,
            max_seen_generation: u64::from_le_bytes(g),
        })
    }
}

/// The local sending device, bound to keys the trust store has recorded for it. Created only by
/// [`LocalSenderIdentity::prove`], which needs the device's own Olm account and ML-DSA identity.
#[derive(Debug)]
pub struct LocalSenderIdentity {
    user_id: String,
    device_id: String,
}

impl LocalSenderIdentity {
    /// The trust store must hold a record for the local device (pinned at setup) whose Ed25519 and
    /// ML-DSA keys equal the keys of `account` and `mldsa_identity`.
    pub fn prove(
        trust: &crate::trust_store::TrustStore,
        user_id: &str,
        device_id: &str,
        account: &vodozemac::olm::Account,
        mldsa_identity: &crate::mldsa_identity::MLDSAIdentityKeyPair,
    ) -> Result<Self> {
        trust.ensure_device_keys_match(
            crate::device_bundle::ExpectedDeviceIdentity::new(user_id, device_id),
            Some(&account.ed25519_key().to_base64()),
            Some(&mldsa_identity.public_key_bytes()),
        )?;
        Ok(Self {
            user_id: user_id.into(),
            device_id: device_id.into(),
        })
    }
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
}

/// A room-key request as sent by the requesting device, signed with its ML-DSA identity.
#[derive(Debug, Clone)]
pub struct KeyRequest {
    pub room_id: String,
    pub session_id: String,
    pub requester_user_id: String,
    pub requester_device_id: String,
    pub request_id: String,
    pub signature: Vec<u8>,
}

fn key_request_message(
    room: &str,
    session: &str,
    user: &str,
    device: &str,
    request_id: &str,
) -> Vec<u8> {
    let mut m = b"safe-e2ee/room-key-request/v1".to_vec();
    for f in [room, session, user, device, request_id] {
        m.extend_from_slice(&(f.len() as u32).to_le_bytes());
        m.extend_from_slice(f.as_bytes());
    }
    m
}

impl KeyRequest {
    pub fn sign(
        room_id: &str,
        session_id: &str,
        user_id: &str,
        device_id: &str,
        request_id: &str,
        mldsa_identity: &crate::mldsa_identity::MLDSAIdentityKeyPair,
    ) -> Self {
        let sig = mldsa_identity.sign(&key_request_message(
            room_id, session_id, user_id, device_id, request_id,
        ));
        Self {
            room_id: room_id.into(),
            session_id: session_id.into(),
            requester_user_id: user_id.into(),
            requester_device_id: device_id.into(),
            request_id: request_id.into(),
            signature: sig,
        }
    }
}

/// A key request whose signature was checked against the requesting device's ML-DSA key as
/// recorded in the trust store, and whose device may receive room keys under the trust policy.
#[derive(Debug)]
pub struct AuthenticatedKeyRequest {
    room_id: String,
    session_id: String,
    user_id: String,
    device_id: String,
}

pub fn authenticate_key_request(
    trust: &crate::trust_store::TrustStore,
    trust_policy: crate::trust_store::RoomKeySharingPolicy,
    request: &KeyRequest,
    requester_mldsa_public_key: &[u8],
) -> Result<AuthenticatedKeyRequest> {
    let expected = crate::device_bundle::ExpectedDeviceIdentity::new(
        &request.requester_user_id,
        &request.requester_device_id,
    );
    trust.ensure_device_keys_match(expected, None, Some(requester_mldsa_public_key))?;
    trust.ensure_expected_device_can_receive_room_key_with_policy(expected, trust_policy)?;
    let msg = key_request_message(
        &request.room_id,
        &request.session_id,
        &request.requester_user_id,
        &request.requester_device_id,
        &request.request_id,
    );
    verify_detached(requester_mldsa_public_key, &msg, &request.signature)
        .map_err(|e| anyhow!("key request rejected: signature: {}", e))?;
    Ok(AuthenticatedKeyRequest {
        room_id: request.room_id.clone(),
        session_id: request.session_id.clone(),
        user_id: request.requester_user_id.clone(),
        device_id: request.requester_device_id.clone(),
    })
}

/// The share path on which a room key leaves this device.
pub enum RoomKeySharePath<'a> {
    /// First distribution of a new session to the room.
    InitialDistribution,
    /// Re-share of an existing session, e.g. to a device that appeared later.
    Reshare,
    /// Forward to the local user's other devices; each must be eligible in the trust store.
    ForwardToOwnDevice {
        trust: &'a crate::trust_store::TrustStore,
        trust_policy: crate::trust_store::RoomKeySharingPolicy,
    },
    /// Answer to an authenticated key request.
    KeyRequestResponse(&'a AuthenticatedKeyRequest),
}

/// Channel a share is authorized for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareChannel {
    Pq,
    Classical,
}

/// Authorization to seal one room key, from one local sender, for one device over one channel.
/// It has private fields and no public constructor, is neither `Clone` nor `Copy`, and is consumed
/// when used, so a share can only follow a decision of [`authorize_room_key_share`].
///
/// ```compile_fail
/// use safe_e2ee_core::room_key_migration_policy::*;
/// let forged = ShareAuthorization { sender_user_id: "@alice".into(), sender_device_id: "A".into(),
///     user_id: "@bob".into(), device_id: "TABLET".into(), room_id: "!r".into(), session_id: "s".into(),
///     channel: ShareChannel::Classical };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ShareAuthorization {
    sender_user_id: String,
    sender_device_id: String,
    user_id: String,
    device_id: String,
    room_id: String,
    session_id: String,
    channel: ShareChannel,
}

impl ShareAuthorization {
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn channel(&self) -> ShareChannel {
        self.channel
    }
}

/// Result of [`authorize_room_key_share`].
#[derive(Debug, Default)]
pub struct AuthorizedShares {
    pub authorizations: Vec<ShareAuthorization>,
    pub withheld: Vec<(String, String)>,
    pub alerts: Vec<MigrationAlert>,
}

/// Decide, for one share path, which devices may receive `room_key`, and return one authorization
/// per permitted share. The room key must belong to the proven local sender. Every path uses the
/// same membership-checked plan; the path only narrows the recipients: a forward may go only to the
/// local user's other devices that the trust store allows, a key-request answer only to the device
/// that signed the authenticated request, for the session it asked for.
pub fn authorize_room_key_share(
    sender: &LocalSenderIdentity,
    path: &RoomKeySharePath<'_>,
    room_key: &crate::room_session::RoomKeyPayload,
    policy: RoomKeyMigrationPolicy,
    members: &[String],
    devices: &[RecipientDevice],
    pins: &PqCapabilityPins,
) -> Result<AuthorizedShares> {
    if room_key.sender_user_id != sender.user_id || room_key.sender_device_id != sender.device_id {
        bail!(
            "share rejected: room key belongs to {}/{}, not to the local sender",
            room_key.sender_user_id,
            room_key.sender_device_id
        );
    }
    let (scoped, scoped_members): (Vec<RecipientDevice>, Vec<String>) = match path {
        RoomKeySharePath::InitialDistribution | RoomKeySharePath::Reshare => {
            (devices.to_vec(), members.to_vec())
        }
        RoomKeySharePath::ForwardToOwnDevice {
            trust,
            trust_policy,
        } => {
            for d in devices {
                if d.user_id != sender.user_id {
                    bail!(
                        "forward rejected: {}/{} is not a device of {}",
                        d.user_id,
                        d.device_id,
                        sender.user_id
                    );
                }
                if d.device_id == sender.device_id {
                    bail!("forward rejected: target is the sending device");
                }
                trust.ensure_expected_device_can_receive_room_key_with_policy(
                    crate::device_bundle::ExpectedDeviceIdentity::new(&d.user_id, &d.device_id),
                    *trust_policy,
                )?;
            }
            (
                devices.to_vec(),
                members
                    .iter()
                    .filter(|m| **m == sender.user_id)
                    .cloned()
                    .collect(),
            )
        }
        RoomKeySharePath::KeyRequestResponse(req) => {
            if req.room_id != room_key.room_id || req.session_id != room_key.session_id {
                bail!("key request answer rejected: request is for another room session");
            }
            let v: Vec<RecipientDevice> = devices
                .iter()
                .filter(|d| d.user_id == req.user_id && d.device_id == req.device_id)
                .cloned()
                .collect();
            if v.len() != 1 || devices.len() != 1 {
                bail!("key request answer rejected: must name exactly the requesting device");
            }
            (
                v,
                members
                    .iter()
                    .filter(|m| **m == req.user_id)
                    .cloned()
                    .collect(),
            )
        }
    };
    let plan = plan_room_key_recipients_for_members(policy, &scoped_members, &scoped, pins);
    // The local user may legitimately have no other device; that is not a hidden-device signal.
    let alerts = plan.alerts.into_iter()
        .filter(|a| !matches!(a, MigrationAlert::PinnedMemberWithoutDevices { user_id } if *user_id == sender.user_id))
        .collect();
    let mut out = AuthorizedShares {
        withheld: plan.withheld,
        alerts,
        ..Default::default()
    };
    for (channel, list) in [
        (ShareChannel::Pq, plan.pq),
        (ShareChannel::Classical, plan.classical),
    ] {
        for (u, d) in list {
            out.authorizations.push(ShareAuthorization {
                sender_user_id: sender.user_id.clone(),
                sender_device_id: sender.device_id.clone(),
                user_id: u,
                device_id: d,
                room_id: room_key.room_id.clone(),
                session_id: room_key.session_id.clone(),
                channel,
            });
        }
    }
    Ok(out)
}

/// The enforcement point inside this library: seal `room_key` for the single device named by
/// `auth`. Refuses if sender, room/session, recipient or channel differ from the authorization.
/// A PQ authorization requires a transport that reports PQ protection (the adapter must report it
/// truthfully); a classical authorization is further subject to `policy`, and the production
/// policy rejects it. Code that drives its own transport outside this function is not covered.
pub fn seal_authorized_room_key_share<T: crate::room_key_distribution::OneToOneRoomKeyTransport>(
    auth: ShareAuthorization,
    policy: crate::e2ee_policy::E2eePolicy,
    transport: &mut T,
    room_key: &crate::room_session::RoomKeyPayload,
    recipient_user_id: &str,
    recipient_device_id: &str,
) -> Result<crate::room_key_distribution::EncryptedRoomKeyForDevice> {
    if auth.sender_user_id != room_key.sender_user_id
        || auth.sender_device_id != room_key.sender_device_id
    {
        bail!("share rejected: authorization is for another sender");
    }
    if auth.room_id != room_key.room_id || auth.session_id != room_key.session_id {
        bail!("share rejected: authorization is for another room session");
    }
    if auth.user_id != recipient_user_id || auth.device_id != recipient_device_id {
        bail!(
            "share rejected: authorization is for {}/{}, not {}/{}",
            auth.user_id,
            auth.device_id,
            recipient_user_id,
            recipient_device_id
        );
    }
    if auth.channel == ShareChannel::Pq && !transport.is_pq_protected() {
        bail!("share rejected: PQ authorization used with a classical transport");
    }
    crate::room_key_distribution::seal_room_key_for_device_with_policy(
        policy,
        transport,
        room_key,
        recipient_user_id,
        recipient_device_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(u: &str, d: &str, c: DeviceCapability) -> RecipientDevice {
        RecipientDevice {
            user_id: u.into(),
            device_id: d.into(),
            capability: c,
            cross_signed: true,
        }
    }

    #[test]
    fn default_is_strict() {
        assert_eq!(
            RoomKeyMigrationPolicy::default(),
            RoomKeyMigrationPolicy::StrictPq
        );
    }

    #[test]
    fn strict_never_plans_classical() {
        let devs = vec![
            dev("@a", "1", DeviceCapability::LegacyClassical),
            dev("@b", "1", DeviceCapability::Pq),
        ];
        let p = plan_room_key_recipients(
            RoomKeyMigrationPolicy::StrictPq,
            &devs,
            &PqCapabilityPins::new(),
        );
        assert!(p.classical.is_empty());
        assert_eq!(p.pq.len(), 1);
    }
}
