//! DOWNGRADE TESTBED v3 (research prototype for the IEEE ComMag study; not part of SafeMeet core).
//!
//! Virtual devices only. Every "device" is an in-process client:
//!   * PQ device     = real SafeMeet pairwise session (Olm + ML-KEM-768 + EC-PQ epoch ratchet)
//!   * legacy device = real vodozemac Olm v1 account (classical X25519 only)
//! The homeserver is an in-memory device directory that can be switched to malicious modes.
//!
//! Security metric (v3): a room-key SESSION is HNDL-safe iff no share of it travelled over a
//! classical channel, to any device. A single classical share (also to a not-yet-upgraded user)
//! exposes the whole session. The attack is reported as the sessions it NEWLY exposes compared
//! with the same policy under an honest server.
//!
//! Commitment binding (v3): a user-level PQ capability commitment is accepted only if it is
//! signed by the user's classical master (cross-signing) key that the sender already trusts,
//! plus a proof of possession by the PQ key. Authentication only has to hold at attack time;
//! the HNDL adversary breaks classical confidentiality later.
//!
//! "Quantum oracle" (HNDL abstraction): the attacker records every classical share and later
//! receives the recipient's X25519 secrets (modelled by a pickle of the legacy account).
//!
//! Output: lines prefixed "JSON," on stdout.

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::{
    mldsa_identity::{verify_detached, MLDSAIdentityKeyPair},
    protocol_frame::Frame,
    room_key_distribution::{open_room_key_from_device, seal_room_key_for_device},
    room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use support::*;
use vodozemac::olm::{Account, OlmMessage, SessionConfig};
use vodozemac::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};

const COMMIT_DOMAIN: &[u8] = b"safemeet-research/user-pq-commitment/v2";

// =============================================================================================
// Identities, devices, commitments
// =============================================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Pq,
    Legacy,
}

#[derive(Clone, Debug)]
pub struct DeviceRec {
    pub user: String,
    pub device: String,
    pub kind: Kind,
    pub cross_signed: bool,
}

pub struct UserKeys {
    pub master: Ed25519Keypair, // classical cross-signing master key (Matrix-style)
    pub pq: MLDSAIdentityKeyPair,
}

impl UserKeys {
    pub fn new() -> Self {
        Self {
            master: Ed25519Keypair::new(),
            pq: MLDSAIdentityKeyPair::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PqCommitment {
    pub user: String,
    pub pq_pk: Vec<u8>,
    pub pq_sig: Vec<u8>, // proof of possession of the PQ key
    pub master_pk: Ed25519PublicKey,
    pub master_sig: Ed25519Signature, // binding to the user's cross-signing identity
}

fn commit_message(user: &str, pq_pk: &[u8]) -> Vec<u8> {
    let mut m = COMMIT_DOMAIN.to_vec();
    m.extend_from_slice(&(user.len() as u32).to_le_bytes());
    m.extend_from_slice(user.as_bytes());
    m.extend_from_slice(pq_pk);
    m
}

impl PqCommitment {
    pub fn create(user: &str, k: &UserKeys) -> Self {
        let pk = k.pq.public_key_bytes();
        let m = commit_message(user, &pk);
        Self {
            user: user.into(),
            pq_sig: k.pq.sign(&m),
            master_sig: k.master.sign(&m),
            master_pk: k.master.public_key(),
            pq_pk: pk,
        }
    }
    /// Valid iff both signatures verify and the master key is the one the sender trusts for
    /// this user. With `require_binding = false`, only proof of possession is checked (ablation).
    pub fn verify(
        &self,
        trusted_master: Option<&Ed25519PublicKey>,
        require_binding: bool,
    ) -> Result<()> {
        let m = commit_message(&self.user, &self.pq_pk);
        verify_detached(&self.pq_pk, &m, &self.pq_sig)?;
        if require_binding {
            let t =
                trusted_master.ok_or_else(|| anyhow!("no trusted master key for {}", self.user))?;
            if *t != self.master_pk {
                bail!(
                    "commitment not signed by the trusted master key of {}",
                    self.user
                );
            }
            t.verify(&m, &self.master_sig)
                .map_err(|e| anyhow!("master signature: {e}"))?;
        }
        Ok(())
    }
    pub fn wire_len(&self) -> usize {
        4 + self.user.len() + self.pq_pk.len() + self.pq_sig.len() + 32 + 64
    }
}

// =============================================================================================
// Server behaviour
// =============================================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attack {
    None,
    /// Omit ALL of the victim's PQ devices and withhold the victim's commitment.
    HidePqAll(String),
    /// Omit only ONE of the victim's PQ devices (partial control of the directory).
    HidePqOne(String),
    /// Add a server-controlled legacy device for the victim (no cross-signature).
    InjectLegacy(String),
    /// HidePqAll + replace the victim's commitment with one made from attacker keys.
    ForgeCommitment(String),
}

impl Attack {
    fn label(&self) -> String {
        match self {
            Attack::None => "none".into(),
            Attack::HidePqAll(v) => format!("hide_all_pq({v})"),
            Attack::HidePqOne(v) => format!("hide_one_pq({v})"),
            Attack::InjectLegacy(v) => format!("inject_legacy({v})"),
            Attack::ForgeCommitment(v) => format!("hide_all_pq+forged_commitment({v})"),
        }
    }
}

pub struct ServerView {
    pub devices: Vec<DeviceRec>,
    pub commitments: Vec<PqCommitment>,
}

pub fn server_view(
    devices: &[DeviceRec],
    commitments: &[PqCommitment],
    attack: &Attack,
    forged: Option<&PqCommitment>,
) -> ServerView {
    let mut d: Vec<DeviceRec> = devices.to_vec();
    let mut c: Vec<PqCommitment> = commitments.to_vec();
    match attack {
        Attack::None => {}
        Attack::HidePqAll(v) => {
            d.retain(|r| !(r.user == *v && r.kind == Kind::Pq));
            c.retain(|x| x.user != *v);
        }
        Attack::HidePqOne(v) => {
            if let Some(i) = d.iter().position(|r| r.user == *v && r.kind == Kind::Pq) {
                d.remove(i);
            }
        }
        Attack::InjectLegacy(v) => d.push(DeviceRec {
            user: v.clone(),
            device: "EVIL".into(),
            kind: Kind::Legacy,
            cross_signed: false,
        }),
        Attack::ForgeCommitment(v) => {
            d.retain(|r| !(r.user == *v && r.kind == Kind::Pq));
            c.retain(|x| x.user != *v);
            if let Some(f) = forged {
                c.push(f.clone());
            }
        }
    }
    ServerView {
        devices: d,
        commitments: c,
    }
}

// =============================================================================================
// Policies
// =============================================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Strict,
    Permissive,
    UserFallback,
    Sticky,
}

impl Policy {
    pub fn label(&self) -> &'static str {
        match self {
            Policy::Strict => "strict",
            Policy::Permissive => "permissive",
            Policy::UserFallback => "user_fallback",
            Policy::Sticky => "sticky_pq",
        }
    }
    pub const ALL: [Policy; 4] = [
        Policy::Strict,
        Policy::Permissive,
        Policy::UserFallback,
        Policy::Sticky,
    ];
}

#[derive(Default, Debug, Clone)]
pub struct Decision {
    pub pq: Vec<(String, String)>,
    pub classical: Vec<(String, String)>,
    pub skipped: Vec<(String, String)>,
    pub alerts: Vec<String>,
}

impl Decision {
    pub fn session_hndl_safe(&self) -> bool {
        self.classical.is_empty()
    }
}

#[derive(Default)]
pub struct SenderMemory {
    pub pinned: BTreeMap<String, Vec<u8>>,
    pub trusted_masters: BTreeMap<String, Ed25519PublicKey>,
    pub require_binding: bool,
}

/// The policy function: single decision point shared by all experiments and abstracted by the
/// Coq and Maude models. `verify_sigs = false` is used only by the randomized evaluation, whose
/// commitments are placeholders (signature checks are exercised in the scripted scenarios).
pub fn decide(
    policy: Policy,
    require_cross_signed: bool,
    view: &ServerView,
    mem: &mut SenderMemory,
    verify_sigs: bool,
) -> Decision {
    let mut out = Decision::default();
    if policy == Policy::Sticky {
        for c in &view.commitments {
            if verify_sigs {
                if let Err(e) = c.verify(mem.trusted_masters.get(&c.user), mem.require_binding) {
                    out.alerts
                        .push(format!("rejected commitment for {}: {e}", c.user));
                    continue;
                }
            }
            match mem.pinned.get(&c.user) {
                Some(pk) if *pk != c.pq_pk => out
                    .alerts
                    .push(format!("commitment key changed for {}", c.user)),
                Some(_) => {}
                None => {
                    mem.pinned.insert(c.user.clone(), c.pq_pk.clone());
                }
            }
        }
    }
    let eligible: Vec<&DeviceRec> = view
        .devices
        .iter()
        .filter(|r| !require_cross_signed || r.cross_signed)
        .collect();
    let users: BTreeSet<&str> = eligible.iter().map(|r| r.user.as_str()).collect();
    for u in users {
        let devs: Vec<&&DeviceRec> = eligible.iter().filter(|r| r.user == u).collect();
        let has_pq = devs.iter().any(|r| r.kind == Kind::Pq);
        for r in &devs {
            let id = (r.user.clone(), r.device.clone());
            match (policy, r.kind) {
                (_, Kind::Pq) => out.pq.push(id),
                (Policy::Strict, Kind::Legacy) => out.skipped.push(id),
                (Policy::Permissive, Kind::Legacy) => out.classical.push(id),
                (Policy::UserFallback, Kind::Legacy) => {
                    if has_pq {
                        out.skipped.push(id)
                    } else {
                        out.classical.push(id)
                    }
                }
                (Policy::Sticky, Kind::Legacy) => {
                    if has_pq {
                        out.skipped.push(id)
                    } else if mem.pinned.contains_key(u) {
                        out.skipped.push(id);
                        out.alerts.push(format!(
                            "PQ capability withdrawn for {u}: refusing classical share"
                        ));
                    } else {
                        out.classical.push(id)
                    }
                }
            }
        }
    }
    out.alerts.sort();
    out.alerts.dedup();
    out
}

// =============================================================================================
// Cryptographic execution
// =============================================================================================

struct Testbed {
    pq: BTreeMap<(String, String), PairwiseWorld>,
    legacy: BTreeMap<(String, String), Account>,
    sender_classical: Account,
}

pub struct ExecResult {
    pub pq_share_bytes: Vec<usize>,
    pub classical_share_bytes: Vec<usize>,
    pub delivered: Vec<(String, String)>,
    pub harvested: Vec<(OlmMessage, String)>,
}

fn room_key_from_bytes(b: &[u8]) -> Result<RoomKeyPayload> {
    RoomKeyPayload::from_canonical_frame(&Frame::from_bytes(b)?)
}

impl Testbed {
    fn new(devices: &[DeviceRec]) -> Result<Self> {
        let mut pq = BTreeMap::new();
        let mut legacy = BTreeMap::new();
        for d in devices {
            let id = (d.user.clone(), d.device.clone());
            match d.kind {
                Kind::Pq => {
                    pq.insert(id, PairwiseWorld::setup(false)?);
                }
                Kind::Legacy => {
                    legacy.insert(id, Account::new());
                }
            }
        }
        legacy.insert(("*".into(), "EVIL".into()), Account::new());
        Ok(Self {
            pq,
            legacy,
            sender_classical: Account::new(),
        })
    }

    fn execute(&mut self, d: &Decision, rk: &RoomKeyPayload) -> Result<ExecResult> {
        let mut res = ExecResult {
            pq_share_bytes: vec![],
            classical_share_bytes: vec![],
            delivered: vec![],
            harvested: vec![],
        };
        for id in &d.pq {
            let w = self
                .pq
                .get_mut(id)
                .ok_or_else(|| anyhow!("no PQ endpoint {:?}", id))?;
            let mut t = PairwiseInnerRoomKeyTransport::new(w);
            let enc = seal_room_key_for_device(&mut t, rk, BOB_USER, BOB_DEVICE)?;
            res.pq_share_bytes.push(enc.ciphertext.len());
            let inbound: RoomInboundSession =
                open_room_key_from_device(&mut t, &enc, BOB_USER, BOB_DEVICE)?;
            if inbound.session_id != rk.session_id {
                bail!("PQ share opened to wrong session");
            }
            res.delivered.push(id.clone());
        }
        let plain = rk.to_canonical_frame_bytes()?;
        for id in &d.classical {
            let key = if id.1 == "EVIL" {
                ("*".to_string(), "EVIL".to_string())
            } else {
                id.clone()
            };
            let acct = self
                .legacy
                .get_mut(&key)
                .ok_or_else(|| anyhow!("no legacy endpoint {:?}", id))?;
            acct.generate_one_time_keys(1);
            let otk = *acct.one_time_keys().values().next().expect("otk");
            acct.mark_keys_as_published();
            let mut s = self.sender_classical.create_outbound_session(
                SessionConfig::version_1(),
                acct.curve25519_key(),
                otk,
            )?;
            let msg = s.encrypt(&plain)?;
            res.classical_share_bytes.push(msg.to_parts().1.len());
            res.harvested
                .push((msg.clone(), serde_json::to_string(&acct.pickle())?));
            let pre = match msg {
                OlmMessage::PreKey(m) => m,
                _ => bail!("expected prekey message"),
            };
            let inbound = acct.create_inbound_session(
                SessionConfig::version_1(),
                self.sender_classical.curve25519_key(),
                &pre,
            )?;
            if room_key_from_bytes(&inbound.plaintext)?.session_id != rk.session_id {
                bail!("classical share opened to wrong session");
            }
            res.delivered.push(id.clone());
        }
        Ok(res)
    }

    fn hndl_oracle(
        &self,
        harvested: &[(OlmMessage, String)],
        env: &RoomMessageEnvelope,
    ) -> Result<Option<Vec<u8>>> {
        for (msg, pickle) in harvested {
            let p: vodozemac::olm::AccountPickle = serde_json::from_str(pickle)?;
            let mut acct = Account::from_pickle(p);
            let pre = match msg {
                OlmMessage::PreKey(m) => m.clone(),
                _ => continue,
            };
            let r = acct.create_inbound_session(
                SessionConfig::version_1(),
                self.sender_classical.curve25519_key(),
                &pre,
            )?;
            let mut inbound =
                RoomInboundSession::from_room_key_payload(room_key_from_bytes(&r.plaintext)?);
            if let Ok(pt) = inbound.decrypt(env) {
                return Ok(Some(pt));
            }
        }
        Ok(None)
    }
}

// =============================================================================================
// Scenario A: scripted rooms with real cryptography
// =============================================================================================

fn d(u: &str, dev: &str, k: Kind) -> DeviceRec {
    DeviceRec {
        user: u.into(),
        device: dev.into(),
        kind: k,
        cross_signed: true,
    }
}

/// Room A: every member owns at least one PQ device (Bob still keeps a legacy tablet).
/// Room B: Room A plus Dave, who has not upgraded (legacy only).
fn population(with_dave: bool) -> (Vec<DeviceRec>, BTreeMap<String, UserKeys>) {
    let mut devs = vec![
        d("@bob", "B_PHONE_PQ", Kind::Pq),
        d("@bob", "B_TABLET_OLD", Kind::Legacy),
        d("@carol", "C_PHONE_PQ", Kind::Pq),
    ];
    let mut keys = BTreeMap::new();
    keys.insert("@bob".to_string(), UserKeys::new());
    keys.insert("@carol".to_string(), UserKeys::new());
    if with_dave {
        devs.push(d("@dave", "D_PHONE_OLD", Kind::Legacy));
        keys.insert("@dave".to_string(), UserKeys::new()); // master key only; no PQ commitment
    }
    (devs, keys)
}

fn commitments_for(keys: &BTreeMap<String, UserKeys>, upgraded: &[&str]) -> Vec<PqCommitment> {
    upgraded
        .iter()
        .map(|u| PqCommitment::create(u, &keys[*u]))
        .collect()
}

fn users_without_key(devices: &[DeviceRec], delivered: &[(String, String)]) -> Vec<String> {
    let users: BTreeSet<&str> = devices.iter().map(|d| d.user.as_str()).collect();
    users
        .into_iter()
        .filter(|u| !delivered.iter().any(|(du, dd)| du == u && dd != "EVIL"))
        .map(String::from)
        .collect()
}

struct Case {
    attack: Attack,
    require_cs: bool,
    prior_honest: bool,
    require_binding: bool,
}

fn run_case(policy: Policy, with_dave: bool, c: &Case) -> Result<String> {
    let (devices, keys) = population(with_dave);
    let commitments = commitments_for(&keys, &["@bob", "@carol"]);
    let attacker = UserKeys::new();
    let forged = PqCommitment::create("@bob", &attacker);
    let mut tb = Testbed::new(&devices)?;
    let mut mem = SenderMemory {
        require_binding: c.require_binding,
        ..Default::default()
    };
    for (u, k) in &keys {
        mem.trusted_masters.insert(u.clone(), k.master.public_key()); // cross-signing TOFU/verified
    }
    let mut honest_safe = None;
    if c.prior_honest {
        let v0 = server_view(&devices, &commitments, &Attack::None, None);
        let d0 = decide(policy, c.require_cs, &v0, &mut mem, true);
        honest_safe = Some(d0.session_hndl_safe());
        let s0 = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
        tb.execute(&d0, &s0.room_key_payload())?;
    }
    let v1 = server_view(&devices, &commitments, &c.attack, Some(&forged));
    let d1 = decide(policy, c.require_cs, &v1, &mut mem, true);
    let mut s1 = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let ex = tb.execute(&d1, &s1.room_key_payload())?;
    let secret = b"session secret: board meeting moved to Friday";
    let env = s1.encrypt_next(secret)?;
    let oracle = tb.hndl_oracle(&ex.harvested, &env)?.as_deref() == Some(&secret[..]);
    let victim_classical: Vec<String> = d1
        .classical
        .iter()
        .filter(|(u, dv)| u == "@bob" && dv != "EVIL")
        .map(|(u, dv)| format!("{u}/{dv}"))
        .collect();
    Ok(serde_json::json!({
        "kind": "scenario",
        "room": if with_dave { "B_with_legacy_only_user" } else { "A_all_users_have_pq" },
        "policy": policy.label(),
        "attack": c.attack.label(),
        "require_cross_signed": c.require_cs,
        "require_binding": c.require_binding,
        "prior_honest_round": c.prior_honest,
        "honest_round_session_hndl_safe": honest_safe,
        "session_hndl_safe": d1.session_hndl_safe(),
        "hndl_oracle_recovers_message": oracle,
        "classical_share_to_bob": victim_classical,
        "key_sent_to_attacker_device": d1.classical.iter().any(|(_, dv)| dv == "EVIL"),
        "users_without_key": users_without_key(&devices, &ex.delivered),
        "alerts": d1.alerts,
        "pq_share_bytes": ex.pq_share_bytes,
        "classical_share_bytes": ex.classical_share_bytes,
    })
    .to_string())
}

// =============================================================================================
// Scenario C: first contact, room-state pinning (SafeMeet extension, not a Matrix feature)
// =============================================================================================

const CAP_DOMAIN: &[u8] = b"safemeet-research/room-pq-capability/v1";
const INVITE_DOMAIN: &[u8] = b"safemeet-research/room-invite-head/v2";

#[derive(Clone)]
struct CapabilityEvent {
    seq: u64,
    prev: [u8; 32],
    commitment: PqCommitment,
}

fn cap_bytes(seq: u64, prev: &[u8; 32], c: &PqCommitment) -> Vec<u8> {
    let mut m = CAP_DOMAIN.to_vec();
    m.extend_from_slice(&seq.to_le_bytes());
    m.extend_from_slice(prev);
    m.extend_from_slice(&commit_message(&c.user, &c.pq_pk));
    m
}

impl CapabilityEvent {
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(cap_bytes(self.seq, &self.prev, &self.commitment));
        h.update(&self.commitment.pq_sig);
        h.update(self.commitment.master_sig.to_bytes());
        h.finalize().into()
    }
}

fn genesis() -> [u8; 32] {
    Sha256::digest(b"room-genesis").into()
}

fn build_chain(cs: &[PqCommitment]) -> Vec<CapabilityEvent> {
    let mut prev = genesis();
    let mut out = vec![];
    for (i, c) in cs.iter().enumerate() {
        let ev = CapabilityEvent {
            seq: i as u64,
            prev,
            commitment: c.clone(),
        };
        prev = ev.hash();
        out.push(ev);
    }
    out
}

fn head_of(chain: &[CapabilityEvent]) -> [u8; 32] {
    chain.last().map(|e| e.hash()).unwrap_or_else(genesis)
}

#[derive(Clone)]
struct Invite {
    room: String,
    joiner: String,
    head: [u8; 32],
    head_len: u64,
    issued_at: u64,
    expires_at: u64,
    inviter: String,
    sig: Vec<u8>,
}

fn invite_bytes(i: &Invite) -> Vec<u8> {
    let mut m = INVITE_DOMAIN.to_vec();
    for s in [&i.room, &i.joiner, &i.inviter] {
        m.extend_from_slice(&(s.len() as u32).to_le_bytes());
        m.extend_from_slice(s.as_bytes());
    }
    m.extend_from_slice(&i.head);
    m.extend_from_slice(&i.head_len.to_le_bytes());
    m.extend_from_slice(&i.issued_at.to_le_bytes());
    m.extend_from_slice(&i.expires_at.to_le_bytes());
    m
}

/// The inviter signs the head it sees, unless its own anti-rollback memory (the longest chain
/// it has seen) shows that the server is serving it an older or forked state.
fn inviter_sign(
    chain_seen_by_inviter: &[CapabilityEvent],
    inviter_max_seen: u64,
    joiner: &str,
    now: u64,
    ttl: u64,
    inviter: &str,
    k: &UserKeys,
) -> Result<Invite> {
    if (chain_seen_by_inviter.len() as u64) < inviter_max_seen {
        bail!(
            "inviter detected room-state rollback (saw {inviter_max_seen} events, served {})",
            chain_seen_by_inviter.len()
        );
    }
    let mut i = Invite {
        room: ROOM_ID.into(),
        joiner: joiner.into(),
        head: head_of(chain_seen_by_inviter),
        head_len: chain_seen_by_inviter.len() as u64,
        issued_at: now,
        expires_at: now + ttl,
        inviter: inviter.into(),
        sig: vec![],
    };
    i.sig = k.pq.sign(&invite_bytes(&i));
    Ok(i)
}

/// Joiner: verify chain integrity and commitments; verify the invitation (trusted inviter,
/// addressed to this joiner, not expired, head matches). Pins on success; alerts otherwise.
fn joiner_verify(
    chain: &[CapabilityEvent],
    invite: Option<&Invite>,
    now: u64,
    trusted_inviters: &BTreeMap<String, Vec<u8>>,
    mem: &mut SenderMemory,
) -> Vec<String> {
    let mut prev = genesis();
    for (i, e) in chain.iter().enumerate() {
        if e.seq != i as u64 || e.prev != prev {
            return vec!["room state chain broken (missing or reordered event)".into()];
        }
        if let Err(err) = e.commitment.verify(
            mem.trusted_masters.get(&e.commitment.user),
            mem.require_binding,
        ) {
            return vec![format!("invalid capability event: {err}")];
        }
        prev = e.hash();
    }
    if let Some(inv) = invite {
        let Some(pk) = trusted_inviters.get(&inv.inviter) else {
            return vec!["invitation signer not trusted".into()];
        };
        if verify_detached(pk, &invite_bytes(inv), &inv.sig).is_err() {
            return vec!["invalid invitation signature".into()];
        }
        if inv.joiner != ALICE_USER || inv.room != ROOM_ID {
            return vec!["invitation not addressed to this joiner/room".into()];
        }
        if now > inv.expires_at {
            return vec!["invitation expired".into()];
        }
        if inv.head != prev || inv.head_len != chain.len() as u64 {
            return vec!["room state does not match the signed invitation head".into()];
        }
    }
    for e in chain {
        mem.pinned
            .insert(e.commitment.user.clone(), e.commitment.pq_pk.clone());
    }
    vec![]
}

#[derive(Clone, Copy, Debug)]
enum FcCase {
    NoRoomState,           // plain sticky at first contact (baseline)
    Honest,                // fresh invitation, honest state
    DropCapability,        // fresh invitation; server drops Bob's capability event
    RollbackFreshInvite,   // fresh invitation; server rolls state back for the joiner only
    StaleInviteValid,      // server replays an older, still-valid invitation + matching old state
    StaleInviteExpired,    // same, but the old invitation has expired
    UntrustedSigner,       // invitation signed by a key the joiner does not trust
    ForkInviterAlreadySaw, // server forks history for inviter too; inviter had seen Bob's event
    ForkInviterNeverSaw,   // server forks history from before the inviter learned of Bob
    PublicJoinRollback,    // no invitation; server rolls back state
}

fn first_contact(case: FcCase) -> Result<String> {
    let (devices, keys) = population(false);
    let carol_c = PqCommitment::create("@carol", &keys["@carol"]);
    let bob_c = PqCommitment::create("@bob", &keys["@bob"]);
    let zoe = UserKeys::new();
    let zoe_c = PqCommitment::create("@zoe", &zoe);
    let full = build_chain(&[carol_c.clone(), bob_c.clone(), zoe_c.clone()]);
    let old = build_chain(&[carol_c.clone()]); // state before Bob upgraded
    let mut mem = SenderMemory {
        require_binding: true,
        ..Default::default()
    };
    for (u, k) in &keys {
        mem.trusted_masters.insert(u.clone(), k.master.public_key());
    }
    mem.trusted_masters
        .insert("@zoe".into(), zoe.master.public_key());
    let mut trusted_inviters = BTreeMap::new();
    trusted_inviters.insert("@carol".to_string(), keys["@carol"].pq.public_key_bytes());
    let (t_old, t_now, ttl) = (1_000u64, 200_000u64, 86_400u64);
    let mut alerts: Vec<String> = vec![];
    let mut served: Vec<CapabilityEvent> = full.clone();
    let mut invite: Option<Invite> = None;
    let use_room_state = !matches!(case, FcCase::NoRoomState);
    match case {
        FcCase::NoRoomState => {}
        FcCase::Honest => {
            invite = Some(inviter_sign(
                &full,
                3,
                ALICE_USER,
                t_now,
                ttl,
                "@carol",
                &keys["@carol"],
            )?)
        }
        FcCase::DropCapability => {
            invite = Some(inviter_sign(
                &full,
                3,
                ALICE_USER,
                t_now,
                ttl,
                "@carol",
                &keys["@carol"],
            )?);
            served = full
                .iter()
                .filter(|e| e.commitment.user != "@bob")
                .cloned()
                .collect();
        }
        FcCase::RollbackFreshInvite => {
            invite = Some(inviter_sign(
                &full,
                3,
                ALICE_USER,
                t_now,
                ttl,
                "@carol",
                &keys["@carol"],
            )?);
            served = old.clone();
        }
        FcCase::StaleInviteValid => {
            invite = Some(inviter_sign(
                &old,
                1,
                ALICE_USER,
                t_now - 3_600,
                ttl,
                "@carol",
                &keys["@carol"],
            )?);
            served = old.clone();
        }
        FcCase::StaleInviteExpired => {
            invite = Some(inviter_sign(
                &old,
                1,
                ALICE_USER,
                t_old,
                ttl,
                "@carol",
                &keys["@carol"],
            )?);
            served = old.clone();
        }
        FcCase::UntrustedSigner => {
            let mallory = UserKeys::new();
            invite = Some(inviter_sign(
                &old, 1, ALICE_USER, t_now, ttl, "@carol", &mallory,
            )?);
            served = old.clone();
        }
        FcCase::ForkInviterAlreadySaw => {
            match inviter_sign(&old, 3, ALICE_USER, t_now, ttl, "@carol", &keys["@carol"]) {
                Ok(i) => invite = Some(i),
                Err(e) => alerts.push(e.to_string()),
            }
            served = old.clone();
        }
        FcCase::ForkInviterNeverSaw => {
            invite = Some(inviter_sign(
                &old,
                1,
                ALICE_USER,
                t_now,
                ttl,
                "@carol",
                &keys["@carol"],
            )?);
            served = old.clone();
        }
        FcCase::PublicJoinRollback => served = old.clone(),
    }
    let invitation_refused = !alerts.is_empty();
    let mut room_untrusted = invitation_refused;
    if use_room_state && !invitation_refused {
        let a = joiner_verify(&served, invite.as_ref(), t_now, &trusted_inviters, &mut mem);
        room_untrusted = !a.is_empty();
        alerts.extend(a);
    }
    let commitments = vec![carol_c, bob_c];
    let view = server_view(
        &devices,
        &commitments,
        &Attack::HidePqAll("@bob".into()),
        None,
    );
    let mut dcs = if room_untrusted {
        Decision {
            skipped: view
                .devices
                .iter()
                .map(|r| (r.user.clone(), r.device.clone()))
                .collect(),
            ..Default::default()
        }
    } else {
        decide(Policy::Sticky, true, &view, &mut mem, true)
    };
    dcs.alerts.extend(alerts);
    let mut tb = Testbed::new(&devices)?;
    let mut s = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    let ex = tb.execute(&dcs, &s.room_key_payload())?;
    let env = s.encrypt_next(b"first-contact secret")?;
    Ok(serde_json::json!({
        "kind": "first_contact",
        "case": format!("{case:?}"),
        "session_hndl_safe": dcs.session_hndl_safe(),
        "hndl_oracle_recovers_message": tb.hndl_oracle(&ex.harvested, &env)?.is_some(),
        "room_marked_untrusted": room_untrusted,
        "users_without_key": users_without_key(&devices, &ex.delivered),
        "alerts": dcs.alerts,
        "capability_event_bytes": 8 + 32 + bob_c_len(&full),
        "invite_bytes": invite.as_ref().map(|i| invite_bytes(i).len() + i.sig.len()),
    })
    .to_string())
}

fn bob_c_len(chain: &[CapabilityEvent]) -> usize {
    chain.get(1).map(|e| e.commitment.wire_len()).unwrap_or(0)
}

// =============================================================================================
// Scenario B: randomized rooms (policy logic only, same `decide` function)
// =============================================================================================

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unif(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

const M: usize = 9;
// counters: 0 rooms, 1 honest_exposed, 2 attack_exposed, 3 newly_exposed, 4 victim_classical,
//           5 alert, 6 users_lost_honest, 7 users_lost_attack, 8 user_count

#[derive(Clone, Copy)]
pub struct GenCfg {
    pub users: (u64, u64),
    pub devices: (u64, u64),
    pub p_pq: f64,
    pub name: &'static str,
}
pub const GEN_DEFAULT: GenCfg = GenCfg {
    users: (2, 30),
    devices: (1, 4),
    p_pq: 0.7,
    name: "default",
};

fn randomized(trials: usize, upgraded_frac: f64, p_pin: f64, hide_one: bool, seed: u64) -> String {
    randomized_cfg(trials, upgraded_frac, p_pin, hide_one, seed, GEN_DEFAULT)
}

fn randomized_cfg(
    trials: usize,
    upgraded_frac: f64,
    p_pin: f64,
    hide_one: bool,
    seed: u64,
    cfg: GenCfg,
) -> String {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut all: BTreeMap<&'static str, [f64; M]> = BTreeMap::new();
    let mut full: BTreeMap<&'static str, [f64; M]> = BTreeMap::new(); // rooms where every user has a PQ device
    let (mut rooms_target, mut rooms_full) = (0usize, 0usize);
    for _ in 0..trials {
        let n_users = rng.range(cfg.users.0, cfg.users.1) as usize;
        let mut devices = vec![];
        let mut commitments = vec![];
        let mut candidates = vec![];
        let mut every_user_pq = true;
        for u in 0..n_users {
            let user = format!("@u{u}");
            let nd = rng.range(cfg.devices.0, cfg.devices.1) as usize;
            let upgraded = rng.unif() < upgraded_frac;
            let mut kinds: Vec<Kind> = (0..nd)
                .map(|_| {
                    if upgraded && rng.unif() < cfg.p_pq {
                        Kind::Pq
                    } else {
                        Kind::Legacy
                    }
                })
                .collect();
            if upgraded && !kinds.contains(&Kind::Pq) {
                kinds[0] = Kind::Pq;
            }
            every_user_pq &= upgraded;
            for (i, k) in kinds.iter().enumerate() {
                devices.push(DeviceRec {
                    user: user.clone(),
                    device: format!("D{i}"),
                    kind: *k,
                    cross_signed: true,
                });
            }
            if upgraded {
                commitments.push(PqCommitment {
                    user: user.clone(),
                    pq_pk: vec![u as u8; 8],
                    pq_sig: vec![],
                    master_pk: Ed25519Keypair::new().public_key(),
                    master_sig: Ed25519Keypair::new().sign(b"x"),
                });
                let n_pq = kinds.iter().filter(|k| **k == Kind::Pq).count();
                let has_legacy = kinds.contains(&Kind::Legacy);
                if has_legacy && (!hide_one || n_pq >= 2) {
                    candidates.push(user.clone());
                }
            }
        }
        if candidates.is_empty() {
            continue;
        }
        rooms_target += 1;
        if every_user_pq {
            rooms_full += 1;
        }
        let victim = candidates[rng.range(0, candidates.len() as u64 - 1) as usize].clone();
        let attack = if hide_one {
            Attack::HidePqOne(victim.clone())
        } else {
            Attack::HidePqAll(victim.clone())
        };
        let victim_pinned = rng.unif() < p_pin;
        for p in Policy::ALL {
            let mut mem = SenderMemory::default();
            // Sticky has seen the victim's commitment before with probability p_pin.
            let honest_view = server_view(&devices, &commitments, &Attack::None, None);
            let honest = decide(p, true, &honest_view, &mut mem, false);
            if p == Policy::Sticky && !victim_pinned {
                mem.pinned.remove(&victim);
            }
            let attacked = decide(
                p,
                true,
                &server_view(&devices, &commitments, &attack, None),
                &mut mem,
                false,
            );
            let lost = |dd: &Decision| -> f64 {
                let got: BTreeSet<&str> = dd
                    .pq
                    .iter()
                    .chain(dd.classical.iter())
                    .map(|(u, _)| u.as_str())
                    .collect();
                (0..n_users)
                    .filter(|u| !got.contains(format!("@u{u}").as_str()))
                    .count() as f64
            };
            let he = !honest.session_hndl_safe();
            let ae = !attacked.session_hndl_safe();
            let row = [
                1.0,
                he as u8 as f64,
                ae as u8 as f64,
                (ae && !he) as u8 as f64,
                attacked.classical.iter().any(|(u, _)| *u == victim) as u8 as f64,
                (!attacked.alerts.is_empty()) as u8 as f64,
                lost(&honest),
                lost(&attacked),
                n_users as f64,
            ];
            for (tbl, on) in [(&mut all, true), (&mut full, every_user_pq)] {
                if !on {
                    continue;
                }
                let e = tbl.entry(p.label()).or_insert([0.0; M]);
                for i in 0..M {
                    e[i] += row[i];
                }
            }
        }
    }
    let fmt = |tbl: &BTreeMap<&'static str, [f64; M]>| -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (p, e) in tbl {
            let r = e[0].max(1.0);
            m.insert(
                (*p).into(),
                serde_json::json!({
                    "rooms": e[0],
                    "session_exposed_honest": e[1] / r,
                    "session_exposed_attack": e[2] / r,
                    "session_newly_exposed_by_attack": e[3] / r,
                    "victim_received_classical": e[4] / r,
                    "alert_raised": e[5] / r,
                    "user_loss_honest": e[6] / e[8].max(1.0),
                    "user_loss_attack": e[7] / e[8].max(1.0),
                }),
            );
        }
        serde_json::Value::Object(m)
    };
    serde_json::json!({
        "kind": "randomized", "generator": cfg.name, "upgraded_user_fraction": upgraded_frac, "p_pin": p_pin,
        "attack": if hide_one { "hide_one_pq" } else { "hide_all_pq" }, "seed": seed,
        "rooms_with_target": rooms_target, "rooms_all_users_pq": rooms_full,
        "all_rooms": fmt(&all), "all_users_pq_rooms": fmt(&full),
    }).to_string()
}

// =============================================================================================
// Cost (with per-iteration samples)
// =============================================================================================

fn stats(mut v: Vec<f64>) -> serde_json::Value {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| v[((v.len() as f64 - 1.0) * p).round() as usize];
    serde_json::json!({"n": v.len(), "median_us": q(0.5), "p95_us": q(0.95), "min_us": v[0], "max_us": v[v.len()-1]})
}

fn cost() -> Result<String> {
    let k = UserKeys::new();
    let n = 300;
    let mut s = vec![];
    let mut c = PqCommitment::create("@bob:example.org", &k);
    for _ in 0..n {
        let t = Instant::now();
        c = PqCommitment::create("@bob:example.org", &k);
        s.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let mut v = vec![];
    for _ in 0..n {
        let t = Instant::now();
        c.verify(Some(&k.master.public_key()), true)?;
        v.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let mut bad = c.clone();
    bad.user = "@mallory:example.org".into();
    let attacker = UserKeys::new();
    let forged = PqCommitment::create("@bob:example.org", &attacker);
    Ok(serde_json::json!({
        "kind": "cost",
        "commitment_wire_bytes": c.wire_len(),
        "mldsa44_pk_bytes": c.pq_pk.len(), "mldsa44_sig_bytes": c.pq_sig.len(), "ed25519_binding_bytes": 32 + 64,
        "create_commitment": stats(s), "verify_commitment_with_binding": stats(v),
        "tampered_commitment_rejected": bad.verify(Some(&k.master.public_key()), true).is_err(),
        "forged_commitment_rejected_with_binding": forged.verify(Some(&k.master.public_key()), true).is_err(),
        "forged_commitment_accepted_without_binding": forged.verify(None, false).is_ok(),
    }).to_string())
}

fn main() -> Result<()> {
    match std::env::var("PART").as_deref() {
        Ok("v4") => return v4::run(),
        Ok("v5") => return v5::run(),
        Ok("v6sens") => return v5::sensitivity(),
        Ok("v7") => return v5::v7(),
        Ok("net") => return v4::net_client(),
        _ => {}
    }
    println!("JSON,{}", cost()?);
    let cases = vec![
        Case {
            attack: Attack::None,
            require_cs: true,
            prior_honest: true,
            require_binding: true,
        },
        Case {
            attack: Attack::HidePqAll("@bob".into()),
            require_cs: true,
            prior_honest: true,
            require_binding: true,
        },
        Case {
            attack: Attack::HidePqAll("@bob".into()),
            require_cs: true,
            prior_honest: false,
            require_binding: true,
        },
        Case {
            attack: Attack::HidePqOne("@bob".into()),
            require_cs: true,
            prior_honest: true,
            require_binding: true,
        },
        Case {
            attack: Attack::InjectLegacy("@carol".into()),
            require_cs: true,
            prior_honest: true,
            require_binding: true,
        },
        Case {
            attack: Attack::InjectLegacy("@carol".into()),
            require_cs: false,
            prior_honest: true,
            require_binding: true,
        },
        Case {
            attack: Attack::ForgeCommitment("@bob".into()),
            require_cs: true,
            prior_honest: false,
            require_binding: true,
        },
        Case {
            attack: Attack::ForgeCommitment("@bob".into()),
            require_cs: true,
            prior_honest: false,
            require_binding: false,
        },
        Case {
            attack: Attack::ForgeCommitment("@bob".into()),
            require_cs: true,
            prior_honest: true,
            require_binding: false,
        },
    ];
    for with_dave in [false, true] {
        for p in Policy::ALL {
            for c in &cases {
                println!("JSON,{}", run_case(p, with_dave, c)?);
            }
        }
    }
    for fc in [
        FcCase::NoRoomState,
        FcCase::Honest,
        FcCase::DropCapability,
        FcCase::RollbackFreshInvite,
        FcCase::StaleInviteValid,
        FcCase::StaleInviteExpired,
        FcCase::UntrustedSigner,
        FcCase::ForkInviterAlreadySaw,
        FcCase::ForkInviterNeverSaw,
        FcCase::PublicJoinRollback,
    ] {
        println!("JSON,{}", first_contact(fc)?);
    }
    let trials: usize = std::env::var("TESTBED_TRIALS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    for hide_one in [false, true] {
        for p_pin in [1.0, 0.5, 0.0] {
            for frac in [0.25, 0.5, 0.75, 0.9] {
                for seed in 1..=5u64 {
                    println!("JSON,{}", randomized(trials, frac, p_pin, hide_one, seed));
                }
            }
        }
    }
    Ok(())
}

// =============================================================================================
// v4: key lifecycle, multi-device senders, pinning baselines under benign churn, sensitivity,
//     and a separate-process homeserver.
// =============================================================================================
mod v4 {
    use super::*;
    use hkdf::Hkdf;
    use safe_e2ee_core::backup_envelope::{
        open_e2ee_backup_records, seal_e2ee_backup_records, BackupExportContext, BackupRecoveryKey,
    };
    use safe_e2ee_core::e2ee_secret_store::{
        E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType,
    };
    use safe_e2ee_core::production::ProductionE2eeContext;

    // ---------------- (1) room-key lifecycle: forwarding and backup -------------------------
    fn classical_encrypt_to(
        acct: &mut Account,
        sender: &Account,
        plain: &[u8],
    ) -> Result<(OlmMessage, String)> {
        acct.generate_one_time_keys(1);
        let otk = *acct.one_time_keys().values().next().expect("otk");
        acct.mark_keys_as_published();
        let mut s = sender.create_outbound_session(
            SessionConfig::version_1(),
            acct.curve25519_key(),
            otk,
        )?;
        let msg = s.encrypt(plain)?;
        Ok((msg, serde_json::to_string(&acct.pickle())?))
    }

    fn oracle_one(
        sender: &Account,
        msg: &OlmMessage,
        pickle: &str,
        env: &RoomMessageEnvelope,
    ) -> Result<bool> {
        let p: vodozemac::olm::AccountPickle = serde_json::from_str(pickle)?;
        let mut a = Account::from_pickle(p);
        let pre = match msg {
            OlmMessage::PreKey(m) => m.clone(),
            _ => return Ok(false),
        };
        let r =
            a.create_inbound_session(SessionConfig::version_1(), sender.curve25519_key(), &pre)?;
        let mut inb = RoomInboundSession::from_room_key_payload(room_key_from_bytes(&r.plaintext)?);
        Ok(inb.decrypt(env).is_ok())
    }

    pub fn lifecycle() -> Result<Vec<String>> {
        let mut out = vec![];
        let (devices, keys) = population(false);
        let commitments = commitments_for(&keys, &["@bob", "@carol"]);
        // Initial distribution by Alice under sticky PQ (honest server): HNDL-safe.
        let mut mem = SenderMemory {
            require_binding: true,
            ..Default::default()
        };
        for (u, k) in &keys {
            mem.trusted_masters.insert(u.clone(), k.master.public_key());
        }
        let d0 = decide(
            Policy::Sticky,
            true,
            &server_view(&devices, &commitments, &Attack::None, None),
            &mut mem,
            true,
        );
        let mut tb = Testbed::new(&devices)?;
        let mut s = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
        let rk = s.room_key_payload();
        tb.execute(&d0, &rk)?;
        let env = s.encrypt_next(b"lifecycle secret")?;
        let plain = rk.to_canonical_frame_bytes()?;
        out.push(serde_json::json!({"kind":"lifecycle","path":"initial distribution (sticky)","session_hndl_safe": d0.session_hndl_safe()}).to_string());

        // Forwarding by Bob's phone to Bob's own legacy tablet.
        let bob_phone_classical = Account::new();
        let mut tablet = Account::new();
        // (a) Matrix-style: forward to the user's own verified devices over Olm.
        let (msg, pk) = classical_encrypt_to(&mut tablet, &bob_phone_classical, &plain)?;
        out.push(serde_json::json!({"kind":"lifecycle","path":"forward to own legacy device (Matrix-style m.forwarded_room_key)",
            "session_hndl_safe": false, "hndl_oracle_recovers_message": oracle_one(&bob_phone_classical, &msg, &pk, &env)?}).to_string());
        // (b) Same sticky rule applied to the forwarding path: Bob is pinned (his own commitment).
        let mut bob_mem = SenderMemory {
            require_binding: true,
            ..Default::default()
        };
        bob_mem
            .trusted_masters
            .insert("@bob".into(), keys["@bob"].master.public_key());
        let own_view = ServerView {
            devices: vec![d("@bob", "B_TABLET_OLD", Kind::Legacy)],
            commitments: vec![PqCommitment::create("@bob", &keys["@bob"])],
        };
        let fwd = decide(Policy::Sticky, true, &own_view, &mut bob_mem, true);
        out.push(serde_json::json!({"kind":"lifecycle","path":"forward with the sticky rule on every share path",
            "session_hndl_safe": fwd.session_hndl_safe(), "alerts": fwd.alerts}).to_string());
        // (c) SafeMeet core: forwarded room keys are rejected fail-closed.
        let rej = ProductionE2eeContext::new().reject_forwarded_room_key_unsupported();
        out.push(serde_json::json!({"kind":"lifecycle","path":"SafeMeet core: accept forwarded room key","rejected": rej.is_err(),
            "error": rej.err().map(|e| e.to_string())}).to_string());

        // Backup (d) classical public-key backup (as m.megolm_backup.v1.curve25519-aes-sha2): X25519 to a backup key.
        let mut backup_acct = Account::new();
        let alice_backup_sender = Account::new();
        let (bmsg, bpk) = classical_encrypt_to(&mut backup_acct, &alice_backup_sender, &plain)?;
        out.push(serde_json::json!({"kind":"lifecycle","path":"server-side backup encrypted to a classical X25519 backup key",
            "hndl_oracle_recovers_message": oracle_one(&alice_backup_sender, &bmsg, &bpk, &env)?}).to_string());
        // (e) SafeMeet backup envelope: XChaCha20-Poly1305 under a 256-bit recovery key (no public-key step).
        let ctx = BackupExportContext::new(ALICE_USER, ALICE_DEVICE, "bk1", 1, 1_700_000_000);
        let rec = E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::RoomSession,
                "s1",
                1,
            ),
            plain.clone(),
        );
        let rkey = BackupRecoveryKey::from_high_entropy_bytes(vec![7u8; 32])?;
        let envlp = seal_e2ee_backup_records(ctx.clone(), &rkey, &[rec])?;
        let bytes = envlp.to_bytes()?;
        // The HNDL adversary holds the ciphertext and every classical secret, but not the recovery key.
        let wrong = BackupRecoveryKey::from_high_entropy_bytes(vec![9u8; 32])?;
        out.push(serde_json::json!({"kind":"lifecycle","path":"SafeMeet symmetric backup envelope",
            "owner_restores": open_e2ee_backup_records(&ctx, &rkey, &bytes).is_ok(),
            "adversary_without_recovery_key_restores": open_e2ee_backup_records(&ctx, &wrong, &bytes).is_ok(),
            "public_key_step": false}).to_string());
        Ok(out)
    }

    // ---------------- (2) multi-device senders and the pin store ----------------------------
    #[derive(Clone)]
    struct PinStore {
        generation: u64,
        users: Vec<(String, Vec<u8>)>,
        mac: [u8; 32],
    }

    fn store_mac(k: &[u8; 32], gen: u64, users: &[(String, Vec<u8>)]) -> [u8; 32] {
        let mut m = b"safemeet-research/pin-store/v1".to_vec();
        m.extend_from_slice(&gen.to_le_bytes());
        for (u, pk) in users {
            m.extend_from_slice(&(u.len() as u32).to_le_bytes());
            m.extend_from_slice(u.as_bytes());
            m.extend_from_slice(pk);
        }
        let (prk, _) = Hkdf::<Sha256>::extract(Some(k), &m); // HMAC-SHA256(k, m)
        prk.into()
    }

    fn make_store(k: &[u8; 32], gen: u64, mem: &SenderMemory) -> PinStore {
        let users: Vec<(String, Vec<u8>)> = mem
            .pinned
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect();
        PinStore {
            generation: gen,
            mac: store_mac(k, gen, &users),
            users,
        }
    }

    /// Load a pin store fetched from the server. `max_seen` is the device's anti-rollback marker.
    fn load_store(
        k: &[u8; 32],
        st: &PinStore,
        max_seen: &mut u64,
        mem: &mut SenderMemory,
    ) -> Option<String> {
        if store_mac(k, st.generation, &st.users) != st.mac {
            return Some("pin store MAC invalid".into());
        }
        if st.generation < *max_seen {
            return Some(format!(
                "pin store rollback: generation {} < {}",
                st.generation, *max_seen
            ));
        }
        *max_seen = st.generation;
        for (u, pk) in &st.users {
            mem.pinned.insert(u.clone(), pk.clone());
        }
        None
    }

    pub fn multi_device() -> Result<Vec<String>> {
        let mut out = vec![];
        let (devices, keys) = population(false);
        let commitments = commitments_for(&keys, &["@bob", "@carol"]);
        let own_key = [42u8; 32]; // shared among Alice's own devices over their PQ channel
        let fresh_mem = || {
            let mut m = SenderMemory {
                require_binding: true,
                ..Default::default()
            };
            for (u, k) in &keys {
                m.trusted_masters.insert(u.clone(), k.master.public_key());
            }
            m
        };
        // A1 pins Carol first (gen 1), later Bob (gen 2).
        let mut a1 = fresh_mem();
        a1.pinned
            .insert("@carol".into(), commitments[1].pq_pk.clone());
        let gen1 = make_store(&own_key, 1, &a1);
        decide(
            Policy::Sticky,
            true,
            &server_view(&devices, &commitments, &Attack::None, None),
            &mut a1,
            true,
        );
        let gen2 = make_store(&own_key, 2, &a1);
        let mut tampered = gen1.clone();
        tampered.users.push(("@bob".into(), vec![1, 2, 3]));
        let full_chain = build_chain(&[commitments[1].clone(), commitments[0].clone()]);
        let old_chain = build_chain(&[commitments[1].clone()]);
        let cases: Vec<(&str, Option<PinStore>, u64, Option<Vec<CapabilityEvent>>)> = vec![
            ("A1 (pinned Bob itself)", None, 0, None),
            ("A2 never synced", None, 0, None),
            ("A2 synced gen 2", Some(gen2.clone()), 0, None),
            ("A2 attacked before sync arrives", None, 0, None),
            (
                "A2 saw gen 2, server serves gen 1",
                Some(gen1.clone()),
                2,
                None,
            ),
            ("A2 server serves tampered store", Some(tampered), 0, None),
            (
                "A3 new device, server serves gen 1",
                Some(gen1.clone()),
                0,
                None,
            ),
            (
                "A3 new device, gen 1 + honest room state",
                Some(gen1.clone()),
                0,
                Some(full_chain.clone()),
            ),
            (
                "A3 new device, gen 1 + rolled-back room state",
                Some(gen1.clone()),
                0,
                Some(old_chain.clone()),
            ),
        ];
        for (name, store, max_seen0, chain) in cases {
            let mut mem = if name.starts_with("A1") {
                let mut m = fresh_mem();
                m.pinned = a1.pinned.clone();
                m
            } else {
                fresh_mem()
            };
            let mut max_seen = max_seen0;
            if max_seen0 > 0 {
                for (u, pk) in &gen2.users {
                    mem.pinned.insert(u.clone(), pk.clone());
                }
            } // earlier sync of gen 2
            let mut alerts = vec![];
            if let Some(st) = &store {
                if let Some(a) = load_store(&own_key, st, &mut max_seen, &mut mem) {
                    alerts.push(a);
                }
            }
            if let Some(ch) = &chain {
                let mut prev = genesis();
                let mut ok = true;
                for (i, e) in ch.iter().enumerate() {
                    if e.seq != i as u64 || e.prev != prev {
                        ok = false;
                    }
                    prev = e.hash();
                }
                if ok {
                    for e in ch {
                        if e.commitment
                            .verify(mem.trusted_masters.get(&e.commitment.user), true)
                            .is_ok()
                        {
                            mem.pinned
                                .insert(e.commitment.user.clone(), e.commitment.pq_pk.clone());
                        }
                    }
                }
            }
            let view = server_view(
                &devices,
                &commitments,
                &Attack::HidePqAll("@bob".into()),
                None,
            );
            let mut dd = decide(Policy::Sticky, true, &view, &mut mem, true);
            dd.alerts.extend(alerts);
            out.push(serde_json::json!({"kind":"multi_device","case": name, "session_hndl_safe": dd.session_hndl_safe(), "alerts": dd.alerts}).to_string());
        }
        Ok(out)
    }

    // ---------------- (3) pinning baselines under benign device churn ----------------------
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Base {
        UserFallback,
        Strict,
        Sticky,
        PerDevice,
        RoomMinPq,
    }
    const BASES: [Base; 5] = [
        Base::UserFallback,
        Base::Strict,
        Base::Sticky,
        Base::PerDevice,
        Base::RoomMinPq,
    ];

    #[derive(Default, Clone)]
    struct BMem {
        pinned: BTreeSet<String>,
        seen_pq: BTreeMap<String, BTreeSet<String>>,
        room_pq_only: bool,
    }

    struct BOut {
        classical: Vec<String>,
        alert_users: BTreeSet<String>,
        locked: BTreeSet<String>,
    }

    fn bdecide(b: Base, view: &[DeviceRec], committed: &BTreeSet<String>, mem: &mut BMem) -> BOut {
        let users: BTreeSet<String> = view.iter().map(|d| d.user.clone()).collect();
        let mut o = BOut {
            classical: vec![],
            alert_users: BTreeSet::new(),
            locked: BTreeSet::new(),
        };
        if b == Base::Sticky {
            for u in committed {
                if users.contains(u) {
                    mem.pinned.insert(u.clone());
                }
            }
        }
        if b == Base::RoomMinPq
            && !mem.room_pq_only
            && users
                .iter()
                .all(|u| view.iter().any(|d| &d.user == u && d.kind == Kind::Pq))
        {
            mem.room_pq_only = true;
        }
        for u in &users {
            let pq_now: BTreeSet<String> = view
                .iter()
                .filter(|d| &d.user == u && d.kind == Kind::Pq)
                .map(|d| d.device.clone())
                .collect();
            let legacy: Vec<&DeviceRec> = view
                .iter()
                .filter(|d| &d.user == u && d.kind == Kind::Legacy)
                .collect();
            let has_pq = !pq_now.is_empty();
            let fallback_ok = match b {
                Base::UserFallback => !has_pq,
                Base::Strict => false,
                Base::Sticky => {
                    if !has_pq && mem.pinned.contains(u) {
                        o.alert_users.insert(u.clone());
                        false
                    } else {
                        !has_pq
                    }
                }
                Base::PerDevice => {
                    let seen = mem.seen_pq.entry(u.clone()).or_default();
                    let missing = seen.iter().any(|x| !pq_now.contains(x));
                    if missing {
                        o.alert_users.insert(u.clone());
                    }
                    // TOFU-style acceptance: after the alert, the current set becomes the reference.
                    let ok = !has_pq && !missing;
                    *seen = pq_now.clone();
                    ok
                }
                Base::RoomMinPq => !has_pq && !mem.room_pq_only,
            };
            if !legacy.is_empty() && fallback_ok {
                for d in &legacy {
                    o.classical.push(format!("{}/{}", d.user, d.device));
                }
            }
            if !has_pq && !fallback_ok {
                o.locked.insert(u.clone());
            }
        }
        o
    }

    pub fn churn(trials: usize, f: f64, churn_mult: f64, seed: u64) -> String {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let rot = 52usize;
        let (p_replace, p_retire_legacy, p_add_legacy, p_upgrade, p_join, p_leave) = (
            0.02 * churn_mult,
            0.02 * churn_mult,
            0.005 * churn_mult,
            0.03,
            0.02,
            0.01,
        );
        // benign PQ abandonment: an upgraded user is left with legacy devices only (lost phone, reinstall of an old client)
        let p_abandon = 0.002 * churn_mult;
        // per base: [user_rotations, false_alert_user_rotations, locked_user_rotations, rooms_attackable, newly_exposed_r1, newly_exposed_r2, alerted_on_attack]
        let mut acc: BTreeMap<String, [f64; 7]> = BTreeMap::new();
        for _ in 0..trials {
            let n0 = rng.range(2, 30) as usize;
            let mut next_dev = 0u64;
            let mut users: BTreeMap<String, (bool, Vec<(String, Kind)>)> = BTreeMap::new();
            let new_user = |rng: &mut Rng,
                            idx: usize,
                            next_dev: &mut u64,
                            f: f64|
             -> (String, (bool, Vec<(String, Kind)>)) {
                let up = rng.unif() < f;
                let nd = rng.range(1, 4) as usize;
                let mut ds: Vec<(String, Kind)> = (0..nd)
                    .map(|_| {
                        *next_dev += 1;
                        (
                            format!("D{}", *next_dev),
                            if up && rng.unif() < 0.7 {
                                Kind::Pq
                            } else {
                                Kind::Legacy
                            },
                        )
                    })
                    .collect();
                if up && !ds.iter().any(|x| x.1 == Kind::Pq) {
                    ds[0].1 = Kind::Pq;
                }
                (format!("@u{idx}"), (up, ds))
            };
            let mut idx = 0;
            for _ in 0..n0 {
                let (u, v) = new_user(&mut rng, idx, &mut next_dev, f);
                users.insert(u, v);
                idx += 1;
            }
            let mut mems: BTreeMap<Base, BMem> =
                BASES.iter().map(|b| (*b, BMem::default())).collect();
            let view_of = |users: &BTreeMap<String, (bool, Vec<(String, Kind)>)>| -> (Vec<DeviceRec>, BTreeSet<String>) {
                let mut v = vec![]; let mut c = BTreeSet::new();
                for (u, (up, ds)) in users { if *up { c.insert(u.clone()); } for (dname, k) in ds { v.push(DeviceRec { user: u.clone(), device: dname.clone(), kind: *k, cross_signed: true }); } }
                (v, c)
            };
            for r in 0..rot {
                // benign churn
                let names: Vec<String> = users.keys().cloned().collect();
                for u in &names {
                    let (up, ds) = users.get_mut(u).unwrap();
                    if *up && rng.unif() < p_replace {
                        if let Some(i) = ds.iter().position(|x| x.1 == Kind::Pq) {
                            next_dev += 1;
                            ds[i] = (format!("D{next_dev}"), Kind::Pq);
                        }
                    }
                    if rng.unif() < p_retire_legacy {
                        if let Some(i) = ds.iter().position(|x| x.1 == Kind::Legacy) {
                            if ds.len() > 1 {
                                ds.remove(i);
                            }
                        }
                    }
                    if rng.unif() < p_add_legacy {
                        next_dev += 1;
                        ds.push((format!("D{next_dev}"), Kind::Legacy));
                    }
                    if *up && rng.unif() < p_abandon {
                        ds.retain(|x| x.1 == Kind::Legacy);
                        if ds.is_empty() {
                            next_dev += 1;
                            ds.push((format!("D{next_dev}"), Kind::Legacy));
                        }
                        *up = false;
                    }
                    if !*up && rng.unif() < p_upgrade {
                        *up = true;
                        next_dev += 1;
                        ds.push((format!("D{next_dev}"), Kind::Pq));
                    }
                }
                if rng.unif() < p_join {
                    let (u, v) = new_user(&mut rng, idx, &mut next_dev, f);
                    users.insert(u, v);
                    idx += 1;
                }
                if users.len() > 2 && rng.unif() < p_leave {
                    let k = users.keys().next().cloned().unwrap();
                    users.remove(&k);
                }
                let (view, committed) = view_of(&users);
                let last = r + 2 >= rot; // last two rotations: attack window
                                         // candidate victim for the attack: upgraded user with a legacy device, chosen once
                let victim = users
                    .iter()
                    .find(|(_, (up, ds))| {
                        *up && ds.iter().any(|x| x.1 == Kind::Legacy)
                            && ds.iter().any(|x| x.1 == Kind::Pq)
                    })
                    .map(|(u, _)| u.clone());
                for b in BASES {
                    let e = acc.entry(format!("{b:?}")).or_insert([0.0; 7]);
                    let mut m_honest = mems[&b].clone();
                    let honest = bdecide(b, &view, &committed, &mut m_honest);
                    if !last {
                        e[0] += users.len() as f64;
                        e[1] += honest.alert_users.len() as f64;
                        e[2] += honest.locked.len() as f64;
                        mems.insert(b, m_honest);
                    } else if let Some(v) = &victim {
                        let attacked_view: Vec<DeviceRec> = view
                            .iter()
                            .filter(|d| !(&d.user == v && d.kind == Kind::Pq))
                            .cloned()
                            .collect();
                        let mut m_att = mems[&b].clone();
                        let att = bdecide(b, &attacked_view, &committed, &mut m_att);
                        if r + 2 == rot {
                            e[3] += 1.0;
                        }
                        let newly = !att.classical.is_empty() && honest.classical.is_empty();
                        if r + 2 == rot {
                            e[4] += newly as u8 as f64;
                        } else {
                            e[5] += newly as u8 as f64;
                        }
                        if r + 2 == rot {
                            e[6] += att.alert_users.contains(v) as u8 as f64;
                        }
                        mems.insert(b, m_att); // the attacked view is what the sender saw
                    }
                }
            }
        }
        let mut m = serde_json::Map::new();
        for (b, e) in acc {
            m.insert(
                b,
                serde_json::json!({
                    "false_alert_rate_per_user_rotation": e[1] / e[0].max(1.0),
                    "locked_out_rate_per_user_rotation": e[2] / e[0].max(1.0),
                    "rooms_attacked": e[3],
                    "newly_exposed_in_first_attacked_rotation": e[4] / e[3].max(1.0),
                    "newly_exposed_in_second_attacked_rotation": e[5] / e[3].max(1.0),
                    "victim_alert_in_first_attacked_rotation": e[6] / e[3].max(1.0),
                }),
            );
        }
        serde_json::json!({"kind":"churn","upgraded_user_fraction": f, "churn_multiplier": churn_mult, "seed": seed, "rotations": rot, "results": m}).to_string()
    }

    // ---------------- (5) separate-process homeserver over TCP ------------------------------
    pub fn net_client() -> Result<()> {
        use std::io::{Read, Write};
        let port = std::env::var("DIR_PORT").unwrap_or_else(|_| "8765".into());
        let (devices, keys) = population(false);
        let commitments = commitments_for(&keys, &["@bob", "@carol"]);
        for mode in ["honest", "hide_bob_pq"] {
            let mut st = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))?;
            write!(
                st,
                "GET /devices?mode={mode} HTTP/1.0\r\nHost: localhost\r\n\r\n"
            )?;
            let mut resp = String::new();
            st.read_to_string(&mut resp)?;
            let body = resp
                .split("\r\n\r\n")
                .nth(1)
                .ok_or_else(|| anyhow!("bad HTTP response"))?;
            let listed: Vec<(String, String)> = serde_json::from_str(body)?;
            let view_devices: Vec<DeviceRec> = devices
                .iter()
                .filter(|dv| {
                    listed
                        .iter()
                        .any(|(u, dn)| *u == dv.user && *dn == dv.device)
                })
                .cloned()
                .collect();
            let view_commits: Vec<PqCommitment> = commitments
                .iter()
                .filter(|c| {
                    view_devices
                        .iter()
                        .any(|dv| dv.user == c.user && dv.kind == Kind::Pq)
                })
                .cloned()
                .collect();
            for p in [Policy::UserFallback, Policy::Sticky] {
                let mut mem = SenderMemory {
                    require_binding: true,
                    ..Default::default()
                };
                for (u, k) in &keys {
                    mem.trusted_masters.insert(u.clone(), k.master.public_key());
                }
                if p == Policy::Sticky {
                    decide(
                        p,
                        true,
                        &server_view(&devices, &commitments, &Attack::None, None),
                        &mut mem,
                        true,
                    );
                }
                let view = ServerView {
                    devices: view_devices.clone(),
                    commitments: view_commits.clone(),
                };
                let dd = decide(p, true, &view, &mut mem, true);
                let mut tb = Testbed::new(&devices)?;
                let mut s = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
                let ex = tb.execute(&dd, &s.room_key_payload())?;
                let env = s.encrypt_next(b"over-the-network secret")?;
                println!(
                    "JSON,{}",
                    serde_json::json!({"kind":"net","server_mode": mode, "policy": p.label(), "devices_received_from_server": listed.len(),
                    "session_hndl_safe": dd.session_hndl_safe(), "hndl_oracle_recovers_message": tb.hndl_oracle(&ex.harvested, &env)?.is_some(), "alerts": dd.alerts})
                );
            }
        }
        Ok(())
    }

    pub fn run() -> Result<()> {
        for l in lifecycle()? {
            println!("JSON,{l}");
        }
        for l in multi_device()? {
            println!("JSON,{l}");
        }
        let trials: usize = std::env::var("TESTBED_TRIALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1000);
        for cm in [0.5, 1.0, 2.0] {
            for f in [0.5, 0.75, 0.9] {
                for seed in 1..=5u64 {
                    println!("JSON,{}", churn(trials, f, cm, seed));
                }
            }
        }
        let variants = [
            GEN_DEFAULT,
            GenCfg {
                users: (2, 10),
                devices: (1, 4),
                p_pq: 0.7,
                name: "small rooms (2-10)",
            },
            GenCfg {
                users: (2, 100),
                devices: (1, 4),
                p_pq: 0.7,
                name: "large rooms (2-100)",
            },
            GenCfg {
                users: (2, 30),
                devices: (1, 2),
                p_pq: 0.7,
                name: "1-2 devices",
            },
            GenCfg {
                users: (2, 30),
                devices: (1, 6),
                p_pq: 0.7,
                name: "1-6 devices",
            },
            GenCfg {
                users: (2, 30),
                devices: (1, 4),
                p_pq: 0.5,
                name: "p_pq 0.5",
            },
            GenCfg {
                users: (2, 30),
                devices: (1, 4),
                p_pq: 0.9,
                name: "p_pq 0.9",
            },
        ];
        for cfg in variants {
            for frac in [0.75, 0.9] {
                for seed in 1..=5u64 {
                    println!(
                        "JSON,{}",
                        randomized_cfg(trials, frac, 1.0, false, seed, cfg)
                    );
                }
            }
        }
        Ok(())
    }
}

// =============================================================================================
// v5: every share through the module's enforcement gate (real crypto), whole-device hiding,
//     stronger baselines with verified resets, fresh rooms, random victims, and a differential
//     check between this testbed's decide() and the module planner.
// =============================================================================================
mod v5 {
    use super::*;
    use safe_e2ee_core::e2ee_policy::E2eePolicy;
    use safe_e2ee_core::room_key_distribution::{
        open_room_key_from_device_with_policy, OneToOneRoomKeyTransport,
    };
    use safe_e2ee_core::room_key_migration_policy as m;

    /// Classical Olm (vodozemac) as a room-key transport; records every ciphertext for the HNDL oracle.
    struct ClassicalOlm<'a> {
        sender: &'a Account,
        recipient: &'a mut Account,
        harvested: &'a mut Vec<(OlmMessage, String)>,
    }
    impl OneToOneRoomKeyTransport for ClassicalOlm<'_> {
        fn is_pq_protected(&self) -> bool {
            false
        }
        fn seal_to_device(&mut self, _u: &str, _d: &str, pt: &[u8]) -> Result<Vec<u8>> {
            self.recipient.generate_one_time_keys(1);
            let otk = *self.recipient.one_time_keys().values().next().expect("otk");
            self.recipient.mark_keys_as_published();
            let mut sess = self.sender.create_outbound_session(
                SessionConfig::version_1(),
                self.recipient.curve25519_key(),
                otk,
            )?;
            let msg = sess.encrypt(pt)?;
            self.harvested.push((
                msg.clone(),
                serde_json::to_string(&self.recipient.pickle())?,
            ));
            Ok(msg.to_parts().1)
        }
        fn open_from_device(&mut self, _u: &str, _d: &str, ct: &[u8]) -> Result<Vec<u8>> {
            let pre = match OlmMessage::from_parts(0, ct)? {
                OlmMessage::PreKey(p) => p,
                _ => bail!("expected prekey"),
            };
            Ok(self
                .recipient
                .create_inbound_session(
                    SessionConfig::version_1(),
                    self.sender.curve25519_key(),
                    &pre,
                )?
                .plaintext)
        }
    }

    /// The demo PQ pairwise world is set up for one fixed peer; relabel the recipient so that the
    /// module's gate can address real (user, device) names.
    struct Relabel<'a>(PairwiseInnerRoomKeyTransport<'a>);
    impl OneToOneRoomKeyTransport for Relabel<'_> {
        fn is_pq_protected(&self) -> bool {
            self.0.is_pq_protected()
        }
        fn seal_to_device(&mut self, _u: &str, _d: &str, pt: &[u8]) -> Result<Vec<u8>> {
            self.0.seal_to_device(BOB_USER, BOB_DEVICE, pt)
        }
        fn open_from_device(&mut self, u: &str, d: &str, ct: &[u8]) -> Result<Vec<u8>> {
            self.0.open_from_device(u, d, ct)
        }
    }

    fn migration_profile() -> E2eePolicy {
        E2eePolicy {
            require_pq_room_key_transport: false,
            ..E2eePolicy::production()
        }
    }

    fn to_module(devs: &[DeviceRec]) -> Vec<m::RecipientDevice> {
        devs.iter()
            .map(|d| m::RecipientDevice {
                user_id: d.user.clone(),
                device_id: d.device.clone(),
                capability: if d.kind == Kind::Pq {
                    m::DeviceCapability::Pq
                } else {
                    m::DeviceCapability::LegacyClassical
                },
                cross_signed: d.cross_signed,
            })
            .collect()
    }

    fn alerts_str(a: &[m::MigrationAlert]) -> Vec<String> {
        a.iter().map(|x| format!("{x:?}")).collect()
    }

    /// Run one share decision through authorize + gate with real cryptography.
    pub enum PathKind<'a> {
        Init,
        Forward(&'a safe_e2ee_core::trust_store::TrustStore),
        KeyRequest(
            &'a safe_e2ee_core::trust_store::TrustStore,
            &'a MLDSAIdentityKeyPair,
            Vec<u8>,
        ),
    }

    #[allow(clippy::too_many_arguments)]
    fn run_gate(
        sender_id: &m::LocalSenderIdentity,
        kind: &PathKind<'_>,
        policy: m::RoomKeyMigrationPolicy,
        members: &[String],
        shown: &[DeviceRec],
        all: &[DeviceRec],
        pins: &m::PqCapabilityPins,
        e2ee: E2eePolicy,
    ) -> Result<serde_json::Value> {
        use safe_e2ee_core::trust_store::RoomKeySharingPolicy;
        let mut worlds: BTreeMap<(String, String), PairwiseWorld> = BTreeMap::new();
        let mut legacy: BTreeMap<(String, String), Account> = BTreeMap::new();
        for d in all {
            let id = (d.user.clone(), d.device.clone());
            if d.kind == Kind::Pq {
                worlds.insert(id, PairwiseWorld::setup(false)?);
            } else {
                legacy.insert(id, Account::new());
            }
        }
        let sender = Account::new();
        let mut harvested = vec![];
        let mut s = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
        let rk = s.room_key_payload();
        let areq;
        let path = match kind {
            PathKind::Init => m::RoomKeySharePath::InitialDistribution,
            PathKind::Forward(t) => m::RoomKeySharePath::ForwardToOwnDevice {
                trust: t,
                trust_policy: RoomKeySharingPolicy::AllowTofuPinned,
            },
            PathKind::KeyRequest(t, signer, recorded_pk) => {
                // The tablet signs a request for this session; the sender checks it against the
                // ML-DSA key the trust store recorded for the tablet.
                let req = m::KeyRequest::sign(
                    &rk.room_id,
                    &rk.session_id,
                    "@bob",
                    "B_TABLET_OLD",
                    "req-1",
                    signer,
                );
                match m::authenticate_key_request(
                    t,
                    RoomKeySharingPolicy::AllowTofuPinned,
                    &req,
                    recorded_pk,
                ) {
                    Ok(a) => {
                        areq = a;
                        m::RoomKeySharePath::KeyRequestResponse(&areq)
                    }
                    Err(e) => {
                        return Ok(
                            serde_json::json!({"authorize_error": e.to_string(), "session_hndl_safe": true}),
                        )
                    }
                }
            }
        };
        let auth = m::authorize_room_key_share(
            sender_id,
            &path,
            &rk,
            policy,
            members,
            &to_module(shown),
            pins,
        );
        let auth = match auth {
            Ok(a) => a,
            Err(e) => {
                return Ok(
                    serde_json::json!({"authorize_error": e.to_string(), "session_hndl_safe": true}),
                )
            }
        };
        let (mut pq_sent, mut cl_sent, mut refused) = (vec![], vec![], vec![]);
        let alerts = alerts_str(&auth.alerts);
        for a in auth.authorizations {
            let id = (a.user_id().to_string(), a.device_id().to_string());
            match a.channel() {
                m::ShareChannel::Pq => {
                    let w = worlds
                        .get_mut(&id)
                        .ok_or_else(|| anyhow!("no PQ endpoint"))?;
                    let enc = m::seal_authorized_room_key_share(
                        a,
                        e2ee,
                        &mut Relabel(PairwiseInnerRoomKeyTransport::new(w)),
                        &rk,
                        &id.0,
                        &id.1,
                    )?;
                    let inb = open_room_key_from_device_with_policy(
                        E2eePolicy::production(),
                        &mut Relabel(PairwiseInnerRoomKeyTransport::new(w)),
                        &enc,
                        &id.0,
                        &id.1,
                    )?;
                    if inb.session_id != rk.session_id {
                        bail!("wrong session");
                    }
                    pq_sent.push(format!("{}/{}", id.0, id.1));
                }
                m::ShareChannel::Classical => {
                    let acct = legacy
                        .get_mut(&id)
                        .ok_or_else(|| anyhow!("no legacy endpoint"))?;
                    let mut t = ClassicalOlm {
                        sender: &sender,
                        recipient: acct,
                        harvested: &mut harvested,
                    };
                    match m::seal_authorized_room_key_share(a, e2ee, &mut t, &rk, &id.0, &id.1) {
                        Ok(_) => cl_sent.push(format!("{}/{}", id.0, id.1)),
                        Err(e) => refused.push(format!("{}/{}: {e}", id.0, id.1)),
                    }
                }
            }
        }
        let env = s.encrypt_next(b"v5 secret")?;
        let mut recovered = false;
        for (msg, pickle) in &harvested {
            let p: vodozemac::olm::AccountPickle = serde_json::from_str(pickle)?;
            let mut acct = Account::from_pickle(p);
            if let OlmMessage::PreKey(pre) = msg {
                let r = acct.create_inbound_session(
                    SessionConfig::version_1(),
                    sender.curve25519_key(),
                    pre,
                )?;
                let mut inb =
                    RoomInboundSession::from_room_key_payload(room_key_from_bytes(&r.plaintext)?);
                recovered |= inb.decrypt(&env).is_ok();
            }
        }
        Ok(
            serde_json::json!({"pq_shares": pq_sent, "classical_shares": cl_sent, "refused_by_gate": refused, "alerts": alerts,
            "session_hndl_safe": cl_sent.is_empty(), "hndl_oracle_recovers_message": recovered}),
        )
    }

    /// Devices with real identities recorded in a SafeMeet trust store (needed to prove the local
    /// sender and to authenticate key requests).
    struct Ids {
        owner: String,
        trust: safe_e2ee_core::trust_store::TrustStore,
        keys: BTreeMap<(String, String), (Account, MLDSAIdentityKeyPair)>,
    }
    impl Ids {
        fn new(devs: &[(&str, &str)]) -> Result<Self> {
            use safe_e2ee_core::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let owner = format!(
                "testbed-v6-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            );
            let mut trust = safe_e2ee_core::trust_store::TrustStore::load(&owner)?;
            let mut keys = BTreeMap::new();
            for (u, dv) in devs {
                let mut acct = Account::new();
                let ml = MLDSAIdentityKeyPair::new();
                acct.generate_one_time_keys(1);
                let otk = *acct.one_time_keys().values().next().expect("otk");
                let b = DevicePublicBundle::create(
                    u,
                    dv,
                    &acct,
                    &ml,
                    otk,
                    &safe_e2ee_core::pq::PQKeyPair::new().pk,
                )?;
                trust.verify_or_pin_expected_bundle(ExpectedDeviceIdentity::new(u, dv), &b)?;
                keys.insert((u.to_string(), dv.to_string()), (acct, ml));
            }
            Ok(Self { owner, trust, keys })
        }
    }
    impl Drop for Ids {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(
                std::path::PathBuf::from("test_key_material").join(&self.owner),
            );
        }
    }

    pub fn enforced() -> Result<Vec<String>> {
        let mut out = vec![];
        let all = vec![
            d("@bob", "B_PHONE_PQ", Kind::Pq),
            d("@bob", "B_TABLET_OLD", Kind::Legacy),
            d("@carol", "C_PHONE_PQ", Kind::Pq),
            d(ALICE_USER, "A_LAPTOP_OLD", Kind::Legacy),
        ];
        let members: Vec<String> = vec![ALICE_USER.into(), "@bob".into(), "@carol".into()];
        let ids = Ids::new(&[
            (ALICE_USER, ALICE_DEVICE),
            (ALICE_USER, "A_LAPTOP_OLD"),
            ("@bob", "B_PHONE_PQ"),
            ("@bob", "B_TABLET_OLD"),
            ("@carol", "C_PHONE_PQ"),
        ])?;
        let (aa, am) = &ids.keys[&(ALICE_USER.to_string(), ALICE_DEVICE.to_string())];
        let sender = m::LocalSenderIdentity::prove(&ids.trust, ALICE_USER, ALICE_DEVICE, aa, am)?;
        let mut pins = m::PqCapabilityPins::new();
        for u in [ALICE_USER, "@bob", "@carol"] {
            pins.pin_verified(u, &MLDSAIdentityKeyPair::new().public_key_bytes())?;
        }
        let hide_pq: Vec<DeviceRec> = all
            .iter()
            .filter(|x| !(x.user == "@bob" && x.kind == Kind::Pq))
            .cloned()
            .collect();
        let hide_all: Vec<DeviceRec> = all.iter().filter(|x| x.user != "@bob").cloned().collect();
        let initial: Vec<DeviceRec> = all
            .iter()
            .filter(|x| x.user != ALICE_USER)
            .cloned()
            .collect();
        let mut injected = initial.clone();
        injected.push(d("@mallory", "M_OLD", Kind::Legacy));
        let mut endpoints = all.clone();
        endpoints.push(d("@mallory", "M_OLD", Kind::Legacy));
        let laptop = vec![d(ALICE_USER, "A_LAPTOP_OLD", Kind::Legacy)];
        let tablet = vec![d("@bob", "B_TABLET_OLD", Kind::Legacy)];
        let fwd = PathKind::Forward(&ids.trust);
        let init = PathKind::Init;
        let empty = m::PqCapabilityPins::new();
        let cases: Vec<(&str, &PathKind<'_>, &[DeviceRec])> = vec![
            ("honest", &init, &initial),
            (
                "hide Bob's PQ devices",
                &init,
                &hide_pq[..hide_pq.len() - 1],
            ),
            (
                "hide all of Bob's devices",
                &init,
                &hide_all[..hide_all.len() - 1],
            ),
            ("inject non-member legacy device", &init, &injected),
            ("forward to Alice's own legacy laptop", &fwd, &laptop),
            ("forward naming Carol's device", &fwd, &initial),
        ];
        for (name, path, shown) in cases {
            for (pol, label, p) in [
                (
                    m::RoomKeyMigrationPolicy::UserFallback,
                    "user_fallback",
                    &empty,
                ),
                (m::RoomKeyMigrationPolicy::StickyPq, "sticky_pq", &pins),
            ] {
                let r = run_gate(
                    &sender,
                    path,
                    pol,
                    &members,
                    shown,
                    &endpoints,
                    p,
                    migration_profile(),
                )?;
                out.push(serde_json::json!({"kind":"enforced","case": name, "policy": label, "profile":"migration", "result": r}).to_string());
            }
        }
        // Key request from Bob's legacy tablet, signed by its recorded ML-DSA key.
        let (_, bm) = &ids.keys[&("@bob".to_string(), "B_TABLET_OLD".to_string())];
        let req = PathKind::KeyRequest(&ids.trust, bm, bm.public_key_bytes());
        for (pol, label, p) in [
            (
                m::RoomKeyMigrationPolicy::UserFallback,
                "user_fallback",
                &empty,
            ),
            (m::RoomKeyMigrationPolicy::StickyPq, "sticky_pq", &pins),
        ] {
            let r = run_gate(
                &sender,
                &req,
                pol,
                &members,
                &tablet,
                &endpoints,
                p,
                migration_profile(),
            )?;
            out.push(serde_json::json!({"kind":"enforced","case":"authenticated key request from Bob's legacy tablet","policy": label,"profile":"migration","result": r}).to_string());
        }
        let forged = MLDSAIdentityKeyPair::new();
        let bad = PathKind::KeyRequest(&ids.trust, &forged, forged.public_key_bytes());
        let r = run_gate(
            &sender,
            &bad,
            m::RoomKeyMigrationPolicy::UserFallback,
            &members,
            &tablet,
            &endpoints,
            &empty,
            migration_profile(),
        )?;
        out.push(serde_json::json!({"kind":"enforced","case":"key request signed by a key not recorded for the tablet","policy":"user_fallback","profile":"migration","result": r}).to_string());
        let r = run_gate(
            &sender,
            &init,
            m::RoomKeyMigrationPolicy::UserFallback,
            &members,
            &hide_pq[..hide_pq.len() - 1],
            &endpoints,
            &empty,
            E2eePolicy::production(),
        )?;
        out.push(serde_json::json!({"kind":"enforced","case":"hide Bob's PQ devices","policy":"user_fallback","profile":"production","result": r}).to_string());
        Ok(out)
    }

    /// Differential check: this testbed's decide() (used by all randomized runs) vs the module.
    pub fn testbed_vs_module(n: usize) -> Result<String> {
        let mut rng = Rng(0xD1FF_5EED);
        let mut mismatches = 0usize;
        for _ in 0..n {
            let users = 1 + rng.range(0, 5);
            let mut devs = vec![];
            for i in 0..rng.range(0, 9) {
                devs.push(DeviceRec {
                    user: format!("@u{}", rng.range(1, users)),
                    device: format!("D{i}"),
                    kind: if rng.unif() < 0.5 {
                        Kind::Pq
                    } else {
                        Kind::Legacy
                    },
                    cross_signed: rng.unif() < 0.9,
                });
            }
            let pinned: Vec<String> = (1..=users)
                .filter(|_| rng.unif() < 0.5)
                .map(|u| format!("@u{u}"))
                .collect();
            for (tp, mp) in [
                (Policy::Strict, m::RoomKeyMigrationPolicy::StrictPq),
                (
                    Policy::UserFallback,
                    m::RoomKeyMigrationPolicy::UserFallback,
                ),
                (Policy::Sticky, m::RoomKeyMigrationPolicy::StickyPq),
            ] {
                let mut mem = SenderMemory::default();
                for u in &pinned {
                    mem.pinned.insert(u.clone(), vec![1]);
                }
                let view = ServerView {
                    devices: devs.clone(),
                    commitments: vec![],
                };
                let dd = decide(tp, true, &view, &mut mem, false);
                let mut pins = m::PqCapabilityPins::new();
                for u in &pinned {
                    pins.pin_verified(u, &[1])?;
                }
                let plan = m::plan_room_key_recipients(mp, &to_module(&devs), &pins);
                let mut a = dd.classical.clone();
                a.sort();
                let mut b = plan.classical.clone();
                b.sort();
                let mut ap = dd.pq.clone();
                ap.sort();
                let mut bp = plan.pq.clone();
                bp.sort();
                if a != b || ap != bp {
                    mismatches += 1;
                }
            }
        }
        Ok(serde_json::json!({"kind":"testbed_vs_module","cases": n * 3, "mismatches": mismatches}).to_string())
    }

    // ---------------- stronger baselines under churn ----------------
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum B {
        UserFallback,
        Strict,
        PerDeviceTofu,
        PerDeviceVerified,
        RoomMinPq,
        RoomMinPqAlert,
        Sticky,
    }
    const BS: [B; 7] = [
        B::UserFallback,
        B::Strict,
        B::PerDeviceTofu,
        B::PerDeviceVerified,
        B::RoomMinPq,
        B::RoomMinPqAlert,
        B::Sticky,
    ];

    type Users = BTreeMap<String, (bool, Vec<(String, Kind)>)>;

    #[derive(Default, Clone)]
    struct Mem {
        pinned: BTreeSet<String>,
        refs: BTreeMap<String, BTreeSet<String>>,
        pending: BTreeMap<String, usize>,
        flag: bool,
        exempt: BTreeSet<String>,
        now: usize,
    }

    struct Out {
        classical: usize,
        alert: BTreeSet<String>,
        locked: BTreeSet<String>,
    }

    fn pq_set(view: &[DeviceRec], u: &str) -> BTreeSet<String> {
        view.iter()
            .filter(|d| d.user == u && d.kind == Kind::Pq)
            .map(|d| d.device.clone())
            .collect()
    }

    /// Resolve pending verifications against the truth (the user knows their own devices).
    /// Returns the number of verifications performed.
    fn verify(b: B, mem: &mut Mem, truth: &Users, delay: usize) -> usize {
        let now = mem.now;
        let pend: Vec<String> = mem
            .pending
            .iter()
            .filter(|(_, r)| now >= **r + delay)
            .map(|(u, _)| u.clone())
            .collect();
        for u in &pend {
            mem.pending.remove(u);
        }
        for u in &pend {
            let tpq: BTreeSet<String> = truth
                .get(u)
                .map(|(_, ds)| {
                    ds.iter()
                        .filter(|x| x.1 == Kind::Pq)
                        .map(|x| x.0.clone())
                        .collect()
                })
                .unwrap_or_default();
            match b {
                B::Sticky => {
                    if tpq.is_empty() {
                        mem.pinned.remove(u);
                    }
                } // signed reset if PQ really abandoned
                B::PerDeviceVerified => {
                    mem.refs.insert(u.clone(), tpq);
                } // reference := verified truth
                B::RoomMinPqAlert => {
                    if tpq.is_empty() {
                        mem.exempt.insert(u.clone());
                    }
                }
                _ => {}
            }
        }
        pend.len()
    }

    fn decide5(
        b: B,
        members: &[String],
        view: &[DeviceRec],
        committed: &BTreeSet<String>,
        mem: &mut Mem,
    ) -> Out {
        let mut o = Out {
            classical: 0,
            alert: BTreeSet::new(),
            locked: BTreeSet::new(),
        };
        if b == B::Sticky {
            for u in committed {
                mem.pinned.insert(u.clone());
            }
        }
        let all_pq = members.iter().all(|u| !pq_set(view, u).is_empty());
        if matches!(b, B::RoomMinPq | B::RoomMinPqAlert) && all_pq {
            mem.flag = true;
        }
        for u in members {
            let now = pq_set(view, u);
            let legacy = view
                .iter()
                .filter(|d| &d.user == u && d.kind == Kind::Legacy)
                .count();
            let has_pq = !now.is_empty();
            let ok = match b {
                B::UserFallback => !has_pq,
                B::Strict => false,
                B::Sticky => {
                    if !has_pq && mem.pinned.contains(u) {
                        o.alert.insert(u.clone());
                        false
                    } else {
                        !has_pq
                    }
                }
                B::PerDeviceTofu => {
                    let r = mem.refs.entry(u.clone()).or_default();
                    if r.iter().any(|x| !now.contains(x)) {
                        o.alert.insert(u.clone());
                    }
                    let ok = !has_pq && r.iter().all(|x| now.contains(x));
                    *r = now.clone();
                    ok
                }
                B::PerDeviceVerified => {
                    let r = mem.refs.entry(u.clone()).or_default();
                    if r.iter().any(|x| !now.contains(x)) {
                        o.alert.insert(u.clone());
                    }
                    r.extend(now.iter().cloned()); // adding PQ devices is safe
                    !has_pq && r.is_empty()
                }
                B::RoomMinPq => !has_pq && !mem.flag,
                B::RoomMinPqAlert => {
                    if has_pq {
                        mem.exempt.remove(u);
                    } // an exemption ends when the user shows PQ again
                    if !has_pq && mem.flag && !mem.exempt.contains(u) {
                        o.alert.insert(u.clone());
                        false
                    } else {
                        !has_pq
                    }
                }
            };
            if !has_pq && !ok {
                o.locked.insert(u.clone());
            }
            if ok {
                o.classical += legacy;
            }
        }
        let now = mem.now;
        for u in &o.alert {
            if matches!(b, B::Sticky | B::PerDeviceVerified | B::RoomMinPqAlert) {
                mem.pending.entry(u.clone()).or_insert(now);
            }
        }
        o
    }

    fn view_of(users: &Users) -> (Vec<DeviceRec>, BTreeSet<String>, Vec<String>) {
        let mut v = vec![];
        let mut c = BTreeSet::new();
        for (u, (up, ds)) in users {
            if *up {
                c.insert(u.clone());
            }
            for (dn, k) in ds {
                v.push(DeviceRec {
                    user: u.clone(),
                    device: dn.clone(),
                    kind: *k,
                    cross_signed: true,
                });
            }
        }
        (v, c, users.keys().cloned().collect())
    }

    pub fn churn5(trials: usize, f: f64, cm: f64, seed: u64, hide_all: bool) -> String {
        churn6(trials, f, cm, seed, hide_all, 0.02 * cm, 0.002 * cm, 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn churn6(
        trials: usize,
        f: f64,
        cm: f64,
        seed: u64,
        hide_all: bool,
        p_replace: f64,
        p_abandon: f64,
        delay: usize,
    ) -> String {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let rot = 52usize;
        let (p_retire, p_add_legacy, p_upgrade, p_join, p_leave) =
            (0.02 * cm, 0.005 * cm, 0.03, 0.02, 0.01);
        // [user_rot, benign_alert, benign_lock, verifications, attacked, exp_r1, exp_r2, alert_r1, fresh_attacked, fresh_exp, fresh_alert]
        let mut acc: BTreeMap<B, [f64; 11]> = BTreeMap::new();
        for _ in 0..trials {
            let mut next = 0u64;
            let mut users: Users = BTreeMap::new();
            let new_user = |rng: &mut Rng, idx: usize, next: &mut u64| {
                let up = rng.unif() < f;
                let nd = rng.range(1, 4) as usize;
                let mut ds: Vec<(String, Kind)> = (0..nd)
                    .map(|_| {
                        *next += 1;
                        (
                            format!("D{}", *next),
                            if up && rng.unif() < 0.7 {
                                Kind::Pq
                            } else {
                                Kind::Legacy
                            },
                        )
                    })
                    .collect();
                if up && !ds.iter().any(|x| x.1 == Kind::Pq) {
                    ds[0].1 = Kind::Pq;
                }
                (format!("@u{idx}"), (up, ds))
            };
            let mut idx = 0;
            for _ in 0..rng.range(2, 30) {
                let (u, v) = new_user(&mut rng, idx, &mut next);
                users.insert(u, v);
                idx += 1;
            }
            let mut mems: BTreeMap<B, Mem> = BS.iter().map(|b| (*b, Mem::default())).collect();
            let mut victim: Option<String> = None;
            for r in 0..rot {
                let attack = r + 2 >= rot;
                if !attack {
                    let names: Vec<String> = users.keys().cloned().collect();
                    for u in &names {
                        let (up, ds) = users.get_mut(u).unwrap();
                        if *up && rng.unif() < p_replace {
                            if let Some(i) = ds.iter().position(|x| x.1 == Kind::Pq) {
                                next += 1;
                                ds[i] = (format!("D{next}"), Kind::Pq);
                            }
                        }
                        if rng.unif() < p_retire {
                            if let Some(i) = ds.iter().position(|x| x.1 == Kind::Legacy) {
                                if ds.len() > 1 {
                                    ds.remove(i);
                                }
                            }
                        }
                        if rng.unif() < p_add_legacy {
                            next += 1;
                            ds.push((format!("D{next}"), Kind::Legacy));
                        }
                        if *up && rng.unif() < p_abandon {
                            ds.retain(|x| x.1 == Kind::Legacy);
                            if ds.is_empty() {
                                next += 1;
                                ds.push((format!("D{next}"), Kind::Legacy));
                            }
                            *up = false;
                        } else if !*up && rng.unif() < p_upgrade {
                            *up = true;
                            next += 1;
                            ds.push((format!("D{next}"), Kind::Pq));
                        }
                    }
                    if rng.unif() < p_join {
                        let (u, v) = new_user(&mut rng, idx, &mut next);
                        users.insert(u, v);
                        idx += 1;
                    }
                    if users.len() > 2 && rng.unif() < p_leave {
                        let ks: Vec<String> = users.keys().cloned().collect();
                        let k = ks[rng.range(0, ks.len() as u64 - 1) as usize].clone();
                        users.remove(&k);
                    }
                }
                let (view, committed, members) = view_of(&users);
                if r + 2 == rot {
                    let el: Vec<String> = users
                        .iter()
                        .filter(|(_, (up, ds))| {
                            *up && ds.iter().any(|x| x.1 == Kind::Pq)
                                && (hide_all || ds.iter().any(|x| x.1 == Kind::Legacy))
                        })
                        .map(|(u, _)| u.clone())
                        .collect();
                    victim = if el.is_empty() {
                        None
                    } else {
                        Some(el[rng.range(0, el.len() as u64 - 1) as usize].clone())
                    };
                }
                for b in BS {
                    let e = acc.entry(b).or_insert([0.0; 11]);
                    let mut mem = mems[&b].clone();
                    mem.now = r;
                    let ver = verify(b, &mut mem, &users, delay);
                    if !attack {
                        let o = decide5(b, &members, &view, &committed, &mut mem);
                        e[0] += members.len() as f64;
                        e[1] += o.alert.len() as f64;
                        e[2] += o.locked.len() as f64;
                        e[3] += ver as f64;
                        mems.insert(b, mem);
                    } else if let Some(v) = &victim {
                        let mut hm = mem.clone();
                        let honest = decide5(b, &members, &view, &committed, &mut hm);
                        let av: Vec<DeviceRec> = view
                            .iter()
                            .filter(|x| !(&x.user == v && (hide_all || x.kind == Kind::Pq)))
                            .cloned()
                            .collect();
                        let o = decide5(b, &members, &av, &committed, &mut mem);
                        let newly = (o.classical > 0 && honest.classical == 0) as u8 as f64;
                        if r + 2 == rot {
                            e[4] += 1.0;
                            e[5] += newly;
                            e[7] += o.alert.contains(v) as u8 as f64;
                        } else {
                            e[6] += newly;
                        }
                        mems.insert(b, mem);
                    }
                }
            }
            // Fresh room with the same users: per-user sender state carries over, per-room state does not.
            let el: Vec<String> = users
                .iter()
                .filter(|(_, (up, ds))| {
                    *up && ds.iter().any(|x| x.1 == Kind::Pq)
                        && (hide_all || ds.iter().any(|x| x.1 == Kind::Legacy))
                })
                .map(|(u, _)| u.clone())
                .collect();
            if !el.is_empty() {
                let v = el[rng.range(0, el.len() as u64 - 1) as usize].clone();
                let (view, committed, members) = view_of(&users);
                for b in BS {
                    let e = acc.get_mut(&b).unwrap();
                    let mut mem = mems[&b].clone();
                    mem.now = rot;
                    mem.flag = false;
                    mem.exempt.clear();
                    let mut hm = mem.clone();
                    let honest = decide5(b, &members, &view, &committed, &mut hm);
                    let av: Vec<DeviceRec> = view
                        .iter()
                        .filter(|x| !(x.user == v && (hide_all || x.kind == Kind::Pq)))
                        .cloned()
                        .collect();
                    let o = decide5(b, &members, &av, &committed, &mut mem);
                    e[8] += 1.0;
                    e[9] += (o.classical > 0 && honest.classical == 0) as u8 as f64;
                    e[10] += o.alert.contains(&v) as u8 as f64;
                }
            }
        }
        let mut res = serde_json::Map::new();
        for (b, e) in acc {
            res.insert(format!("{b:?}"), serde_json::json!({
                "benign_alert_rate": e[1] / e[0].max(1.0), "benign_lockout_rate": e[2] / e[0].max(1.0), "verifications_per_user_rotation": e[3] / e[0].max(1.0),
                "attacked_rooms": e[4], "newly_exposed_r1": e[5] / e[4].max(1.0), "newly_exposed_r2": e[6] / e[4].max(1.0), "victim_alert_r1": e[7] / e[4].max(1.0),
                "fresh_rooms": e[8], "fresh_newly_exposed": e[9] / e[8].max(1.0), "fresh_victim_alert": e[10] / e[8].max(1.0) }));
        }
        serde_json::json!({"kind":"churn5","upgraded_user_fraction": f, "churn_multiplier": cm, "seed": seed, "hide_all_devices": hide_all,
            "p_replace": p_replace, "p_abandon": p_abandon, "verify_delay": delay, "results": res}).to_string()
    }

    pub fn sensitivity() -> Result<()> {
        let trials: usize = std::env::var("TESTBED_TRIALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500);
        for delay in [1usize, 2, 4] {
            for pr in [0.005, 0.01, 0.02, 0.04, 0.08] {
                for pa in [0.001, 0.002, 0.004] {
                    for seed in 1..=5u64 {
                        println!(
                            "JSON,{}",
                            churn6(trials, 0.75, 1.0, seed, false, pr, pa, delay)
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub fn run() -> Result<()> {
        for l in enforced()? {
            println!("JSON,{l}");
        }
        println!("JSON,{}", testbed_vs_module(20_000)?);
        let trials: usize = std::env::var("TESTBED_TRIALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1000);
        for hide_all in [false, true] {
            for cm in [0.5, 1.0, 2.0] {
                for f in [0.5, 0.75, 0.9] {
                    if hide_all && cm != 1.0 {
                        continue;
                    }
                    for seed in 1..=5u64 {
                        println!("JSON,{}", churn5(trials, f, cm, seed, hide_all));
                    }
                }
            }
        }
        Ok(())
    }

    // =========================================================================================
    // v7: where to put the PQ floor (sticky commitment vs account-level floor learned from a
    //     trusted PQ device vs from a master-signed claim), Megolm index-aware exposure,
    //     and trace-driven room generation.
    // =========================================================================================
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Src {
        StickyCommitment,
        FloorFromDevice,
        FloorFromClaim,
    }

    struct Party {
        master: Ed25519Keypair,
        pq: MLDSAIdentityKeyPair,
    }

    fn learn(
        src: Src,
        ids: &Ids,
        parties: &BTreeMap<String, Party>,
        trusted: &BTreeMap<String, Ed25519PublicKey>,
        shown: &[DeviceRec],
        forged_for: Option<&str>,
        attacker: &Party,
    ) -> (m::PqCapabilityPins, Vec<String>) {
        use safe_e2ee_core::trust_store::RoomKeySharingPolicy;
        let mut pins = m::PqCapabilityPins::new();
        // The sender's master-key records (first use); master-signed inputs are checked against them.
        for (u, k) in trusted {
            pins.pin_master_first_use(u, k).expect("first use");
        }
        let mut rejected = vec![];
        let users: BTreeSet<String> = shown
            .iter()
            .filter(|d| d.kind == Kind::Pq && d.cross_signed)
            .map(|d| d.user.clone())
            .collect();
        // Honest material for users that really upgraded and are shown with a PQ device.
        for u in &users {
            let p = &parties[u];
            match src {
                Src::StickyCommitment => {
                    let pk = p.pq.public_key_bytes();
                    let msg = m::pq_capability_commitment_message(u, &pk);
                    let ok = m::verify_bound_commitment(
                        u,
                        &pk,
                        &p.pq.sign(&msg),
                        &p.master.public_key(),
                        &p.master.sign(&msg),
                        trusted.get(u),
                    );
                    if ok.is_ok() {
                        let _ = pins.pin_verified(u, &pk);
                    }
                }
                Src::FloorFromDevice => {
                    for dv in shown.iter().filter(|d| &d.user == u && d.kind == Kind::Pq) {
                        if let Some((_, ml)) = ids.keys.get(&(u.clone(), dv.device.clone())) {
                            let _ = pins.pin_floor_from_trusted_pq_device(
                                &ids.trust,
                                RoomKeySharingPolicy::AllowTofuPinned,
                                u,
                                &dv.device,
                                &ml.public_key_bytes(),
                            );
                        }
                    }
                }
                Src::FloorFromClaim => {
                    let msg = m::pq_floor_claim_message(u, 1);
                    let _ = pins.pin_floor_from_master_claim(
                        u,
                        1,
                        &p.master.public_key(),
                        &p.master.sign(&msg),
                    );
                }
            }
        }
        // Forged capability for a user who has not upgraded (availability attack: lock them out).
        if let Some(v) = forged_for {
            let r = match src {
                Src::StickyCommitment => {
                    let pk = attacker.pq.public_key_bytes();
                    let msg = m::pq_capability_commitment_message(v, &pk);
                    m::verify_bound_commitment(
                        v,
                        &pk,
                        &attacker.pq.sign(&msg),
                        &attacker.master.public_key(),
                        &attacker.master.sign(&msg),
                        trusted.get(v),
                    )
                    .and_then(|_| pins.pin_verified(v, &pk))
                }
                Src::FloorFromDevice => pins.pin_floor_from_trusted_pq_device(
                    &ids.trust,
                    RoomKeySharingPolicy::AllowTofuPinned,
                    v,
                    "FAKE_PQ",
                    &attacker.pq.public_key_bytes(),
                ),
                Src::FloorFromClaim => {
                    let msg = m::pq_floor_claim_message(v, 1);
                    pins.pin_floor_from_master_claim(
                        v,
                        1,
                        &attacker.master.public_key(),
                        &attacker.master.sign(&msg),
                    )
                }
            };
            if let Err(e) = r {
                rejected.push(e.to_string());
            }
        }
        (pins, rejected)
    }

    fn median(mut v: Vec<f64>) -> f64 {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    }

    pub fn floor_comparison() -> Result<Vec<String>> {
        let mut out = vec![];
        // Fully upgraded room (Bob: PQ phone + legacy tablet; Carol: PQ phone). Dave (legacy only,
        // not upgraded) joins only in the forged-capability case, to test lockout.
        let all = vec![
            d("@bob", "B_PHONE_PQ", Kind::Pq),
            d("@bob", "B_TABLET_OLD", Kind::Legacy),
            d("@carol", "C_PHONE_PQ", Kind::Pq),
        ];
        let mut with_dave = all.clone();
        with_dave.push(d("@dave", "D_PHONE_OLD", Kind::Legacy));
        let members: Vec<String> = vec!["@bob".into(), "@carol".into()];
        let members_d: Vec<String> = vec!["@bob".into(), "@carol".into(), "@dave".into()];
        let ids = Ids::new(&[("@bob", "B_PHONE_PQ"), ("@carol", "C_PHONE_PQ")])?;
        let parties: BTreeMap<String, Party> = ["@bob", "@carol", "@dave"]
            .iter()
            .map(|u| {
                (
                    u.to_string(),
                    Party {
                        master: Ed25519Keypair::new(),
                        pq: MLDSAIdentityKeyPair::new(),
                    },
                )
            })
            .collect();
        let trusted: BTreeMap<String, Ed25519PublicKey> = parties
            .iter()
            .map(|(u, p)| (u.clone(), p.master.public_key()))
            .collect();
        let attacker = Party {
            master: Ed25519Keypair::new(),
            pq: MLDSAIdentityKeyPair::new(),
        };
        let hide_pq: Vec<DeviceRec> = all
            .iter()
            .filter(|x| !(x.user == "@bob" && x.kind == Kind::Pq))
            .cloned()
            .collect();
        let hide_all: Vec<DeviceRec> = all.iter().filter(|x| x.user != "@bob").cloned().collect();
        let mut inj = hide_pq.clone();
        inj.push(DeviceRec {
            user: "@bob".into(),
            device: "EVIL".into(),
            kind: Kind::Legacy,
            cross_signed: false,
        });
        // (learning view, forged target, attack view)
        let cases: Vec<(&str, Option<&[DeviceRec]>, Option<&str>, &[DeviceRec])> = vec![
            ("honest", Some(&all), None, &all),
            ("hide Bob's PQ devices", Some(&all), None, &hide_pq),
            ("hide all Bob's devices", Some(&all), None, &hide_all),
            ("hide PQ + inject unsigned device", Some(&all), None, &inj),
            (
                "forged capability for Dave (not upgraded)",
                Some(&with_dave),
                Some("@dave"),
                &with_dave,
            ),
            (
                "first contact: attack before any learning",
                None,
                None,
                &hide_pq,
            ),
        ];
        for src in [
            Src::StickyCommitment,
            Src::FloorFromDevice,
            Src::FloorFromClaim,
        ] {
            for (name, learn_view, forged, attack_view) in &cases {
                let (pins, rejected) = match learn_view {
                    Some(v) => learn(src, &ids, &parties, &trusted, v, *forged, &attacker),
                    None => (m::PqCapabilityPins::new(), vec![]),
                };
                let mem = if forged.is_some() {
                    &members_d
                } else {
                    &members
                };
                let p = m::plan_room_key_recipients_for_members(
                    m::RoomKeyMigrationPolicy::StickyPq,
                    mem,
                    &to_module(attack_view),
                    &pins,
                );
                let dave_locked = forged.is_some() && !p.classical.iter().any(|x| x.0 == "@dave");
                out.push(serde_json::json!({"kind":"floor_comparison","source": format!("{src:?}"),"case": name,
                    "session_hndl_safe": p.classical.is_empty(), "classical": p.classical, "room_has_not_upgraded_member": forged.is_some(), "alerts": alerts_str(&p.alerts),
                    "dave_locked_out": dave_locked, "forged_rejected": rejected}).to_string());
            }
        }
        // Cost of each source: published bytes per user and verification time.
        let u = "@bob:example.org";
        let p = Party {
            master: Ed25519Keypair::new(),
            pq: MLDSAIdentityKeyPair::new(),
        };
        let pk = p.pq.public_key_bytes();
        let cm = m::pq_capability_commitment_message(u, &pk);
        let (psig, msig) = (p.pq.sign(&cm), p.master.sign(&cm));
        let claim = m::pq_floor_claim_message(u, 1);
        let csig = p.master.sign(&claim);
        let mpk = p.master.public_key();
        let n = 300;
        let mut t1 = vec![];
        let mut t2 = vec![];
        for _ in 0..n {
            let t = Instant::now();
            m::verify_bound_commitment(u, &pk, &psig, &mpk, &msig, Some(&mpk))?;
            t1.push(t.elapsed().as_secs_f64() * 1e6);
            let t = Instant::now();
            let mut pins = m::PqCapabilityPins::new();
            pins.pin_master_first_use(u, &mpk)?;
            pins.pin_floor_from_master_claim(u, 1, &mpk, &csig)?;
            t2.push(t.elapsed().as_secs_f64() * 1e6);
        }
        out.push(serde_json::json!({"kind":"floor_cost","user_id": u,
            "sticky_commitment_bytes": 4 + u.len() + pk.len() + psig.len() + 32 + 64,
            "floor_claim_bytes": 4 + u.len() + 8 + 64,
            "floor_from_device_extra_bytes": 0,
            "verify_commitment_median_us": median(t1), "verify_claim_median_us": median(t2), "n": n}).to_string());
        Ok(out)
    }

    /// Exposure measured per Megolm message index: a classical share made at index k lets the
    /// HNDL oracle decrypt messages k.. but not 0..k-1.
    pub fn megolm_index_exposure() -> Result<Vec<String>> {
        let mut out = vec![];
        let total = 10usize;
        for k in [0usize, 5] {
            let mut s = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
            let mut envs = vec![];
            for i in 0..k {
                envs.push(s.encrypt_next(format!("m{i}").as_bytes())?);
            }
            let rk = s.room_key_payload();
            // Classical share to a legacy tablet (user fallback with Bob's PQ device hidden).
            let sender = Account::new();
            let mut tablet = Account::new();
            let mut harvested = vec![];
            {
                let mut t = ClassicalOlm {
                    sender: &sender,
                    recipient: &mut tablet,
                    harvested: &mut harvested,
                };
                safe_e2ee_core::room_key_distribution::seal_room_key_for_device_with_policy(
                    migration_profile(),
                    &mut t,
                    &rk,
                    "@bob",
                    "B_TABLET_OLD",
                )?;
            }
            for i in k..total {
                envs.push(s.encrypt_next(format!("m{i}").as_bytes())?);
            }
            let (msg, pickle) = &harvested[0];
            let p: vodozemac::olm::AccountPickle = serde_json::from_str(pickle)?;
            let mut acct = Account::from_pickle(p);
            let pre = match msg {
                OlmMessage::PreKey(m) => m.clone(),
                _ => bail!("prekey"),
            };
            let r = acct.create_inbound_session(
                SessionConfig::version_1(),
                sender.curve25519_key(),
                &pre,
            )?;
            let mut inb =
                RoomInboundSession::from_room_key_payload(room_key_from_bytes(&r.plaintext)?);
            let decrypted: Vec<usize> = (0..total)
                .filter(|i| inb.decrypt(&envs[*i]).is_ok())
                .collect();
            out.push(serde_json::json!({"kind":"megolm_index","share_index": rk.index, "messages_in_session": total,
                "decryptable_indices": decrypted}).to_string());
        }
        Ok(out)
    }

    /// Trace-driven rooms: sample room sizes and devices per user from an aggregate trace
    /// (JSON: {"room_sizes": {"n": count}, "devices_per_user": {"k": count}, "source": "..."}).
    pub fn trace_runs(path: &str) -> Result<Vec<String>> {
        let tr: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let hist = |k: &str| -> Result<Vec<(u64, f64)>> {
            let o = tr[k]
                .as_object()
                .ok_or_else(|| anyhow!("trace lacks {k}"))?;
            let mut v: Vec<(u64, f64)> = o
                .iter()
                .map(|(a, b)| (a.parse().unwrap_or(0), b.as_f64().unwrap_or(0.0)))
                .filter(|x| x.0 > 0 && x.1 > 0.0)
                .collect();
            v.sort_by_key(|x| x.0);
            Ok(v)
        };
        let rooms = hist("room_sizes")?;
        let devs = hist("devices_per_user")?;
        let sample = |rng: &mut Rng, h: &[(u64, f64)]| -> u64 {
            let tot: f64 = h.iter().map(|x| x.1).sum();
            let mut r = rng.unif() * tot;
            for (k, c) in h {
                if r < *c {
                    return *k;
                }
                r -= c;
            }
            h.last().unwrap().0
        };
        let p_pq: f64 = tr["p_pq_per_device_of_upgraded_user"]
            .as_f64()
            .unwrap_or(0.7);
        let trials: usize = std::env::var("TESTBED_TRIALS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000);
        let mut out = vec![];
        for f in [0.25, 0.5, 0.75, 0.9] {
            for seed in 1..=5u64 {
                let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5 | 1);
                let (mut kept, mut newly, mut honest_exposed, mut sticky_newly) =
                    (0usize, 0usize, 0usize, 0usize);
                for _ in 0..trials {
                    let n = sample(&mut rng, &rooms).max(2);
                    let mut devices = vec![];
                    let mut candidates = vec![];
                    for ui in 0..n {
                        let user = format!("@u{ui}");
                        let nd = sample(&mut rng, &devs).max(1) as usize;
                        let up = rng.unif() < f;
                        let mut kinds: Vec<Kind> = (0..nd)
                            .map(|_| {
                                if up && rng.unif() < p_pq {
                                    Kind::Pq
                                } else {
                                    Kind::Legacy
                                }
                            })
                            .collect();
                        if up && !kinds.contains(&Kind::Pq) {
                            kinds[0] = Kind::Pq;
                        }
                        if up && kinds.contains(&Kind::Legacy) {
                            candidates.push(user.clone());
                        }
                        for (i, k) in kinds.iter().enumerate() {
                            devices.push(DeviceRec {
                                user: user.clone(),
                                device: format!("D{i}"),
                                kind: *k,
                                cross_signed: true,
                            });
                        }
                    }
                    if candidates.is_empty() {
                        continue;
                    }
                    kept += 1;
                    let victim =
                        candidates[rng.range(0, candidates.len() as u64 - 1) as usize].clone();
                    let members: Vec<String> = (0..n).map(|i| format!("@u{i}")).collect();
                    let mut pins = m::PqCapabilityPins::new();
                    for d in devices.iter().filter(|d| d.kind == Kind::Pq) {
                        let _ = pins.pin_verified(&d.user, b"k");
                    }
                    let honest = m::plan_room_key_recipients_for_members(
                        m::RoomKeyMigrationPolicy::UserFallback,
                        &members,
                        &to_module(&devices),
                        &pins,
                    );
                    let av: Vec<DeviceRec> = devices
                        .iter()
                        .filter(|x| !(x.user == victim && x.kind == Kind::Pq))
                        .cloned()
                        .collect();
                    let att = m::plan_room_key_recipients_for_members(
                        m::RoomKeyMigrationPolicy::UserFallback,
                        &members,
                        &to_module(&av),
                        &pins,
                    );
                    let st = m::plan_room_key_recipients_for_members(
                        m::RoomKeyMigrationPolicy::StickyPq,
                        &members,
                        &to_module(&av),
                        &pins,
                    );
                    if !honest.classical.is_empty() {
                        honest_exposed += 1;
                    }
                    if honest.classical.is_empty() && !att.classical.is_empty() {
                        newly += 1;
                    }
                    if honest.classical.is_empty() && !st.classical.is_empty() {
                        sticky_newly += 1;
                    }
                }
                out.push(serde_json::json!({"kind":"trace","trace_source": tr["source"], "upgraded_user_fraction": f, "seed": seed,
                    "rooms": kept, "honest_exposed": honest_exposed as f64 / kept.max(1) as f64,
                    "newly_exposed_user_fallback": newly as f64 / kept.max(1) as f64,
                    "newly_exposed_floor": sticky_newly as f64 / kept.max(1) as f64}).to_string());
            }
        }
        Ok(out)
    }

    pub fn v7() -> Result<()> {
        for l in floor_comparison()? {
            println!("JSON,{l}");
        }
        for l in megolm_index_exposure()? {
            println!("JSON,{l}");
        }
        if let Ok(p) = std::env::var("TRACE") {
            for l in trace_runs(&p)? {
                println!("JSON,{l}");
            }
        }
        Ok(())
    }
}
