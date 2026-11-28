#![allow(dead_code)]

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    num::NonZeroU64,
    path::PathBuf,
    sync::{atomic::{AtomicU64, Ordering}, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Result};
use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    e2ee_secret_store::E2eeSecretStore,
    e2ee_state_transaction::{InMemoryE2eeStateTransaction, TransactionalDecryptResult},
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    ec_pq_epoch_ratchet::EcPqEpochRatchetState,
    general_sparse_pq::GeneralSparsePQState,
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    pq_epoch_transport::{
        ExpectedPQEpochBatchIdentity, PQEpochPrivateKeyStore, SignedPQEpochKeyBatch,
    },
    production::ProductionE2eeContext,
    replay_protection::ReplayProtectionState,
    room_key_distribution::OneToOneRoomKeyTransport,
    trust_store::TrustStore,
    verified_room_state::SignedRoomStateEvent,
};
use sha2::{Digest, Sha256};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};
use zeroize::Zeroizing;

pub const ALICE_USER: &str = "@alice:example.org";
pub const ALICE_DEVICE: &str = "ALICE_PHONE";
pub const BOB_USER: &str = "@bob:example.org";
pub const BOB_DEVICE: &str = "BOB_PHONE";
pub const BOB_LAPTOP: &str = "BOB_LAPTOP";
pub const ROOM_ID: &str = "!safemeet-demo:example.org";
pub const INITIAL_TEXT: &[u8] = b"SafeMeet initial hybrid message";
pub const PQ_BATCH_COUNT: usize = 16;
pub const PQ_EPOCH_SIZE: u64 = 2;

static UNIQUE_ID: AtomicU64 = AtomicU64::new(0);

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_secs()
}

fn unique_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_nanos();
    let seq = UNIQUE_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}

pub fn banner(flow: u8, title: &str) {
    println!("\n============================================================");
    println!("SafeMeet E2EE - FLOW {flow}: {title}");
    println!("============================================================");
}

pub fn step(id: &str, title: &str) {
    println!("\n--- {id}: {title} ---");
}

pub fn pass(message: impl AsRef<str>) {
    println!("[PASS] {}", message.as_ref());
}

pub fn info(message: impl AsRef<str>) {
    println!("[INFO] {}", message.as_ref());
}

pub fn expected_fail(message: impl AsRef<str>, err: &impl std::fmt::Display) {
    println!("[EXPECTED-FAIL] {} -> {}", message.as_ref(), err);
}

pub fn finish(flow: u8) {
    println!("\n[FLOW {flow} PASS] All checked invariants completed.\n");
}

pub fn short_hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn show_blob(label: &str, bytes: &[u8]) {
    println!(
        "[CHECK] {label}: len={} sha256_prefix={}",
        bytes.len(),
        short_hash(bytes)
    );
}

pub fn show_public_bundle(label: &str, bundle: &DevicePublicBundle) {
    println!("[CHECK] {label}: user={} device={}", bundle.user_id, bundle.device_id);
    println!("        Curve25519={}", bundle.curve25519_key.to_base64());
    println!("        Ed25519={}", bundle.ed25519_key.to_base64());
    println!(
        "        ML-DSA-pk: len={} sha256_prefix={}",
        bundle.mldsa_identity_public_key_bytes.len(),
        short_hash(&bundle.mldsa_identity_public_key_bytes)
    );
}

pub struct DemoOwner {
    owner: String,
}

impl DemoOwner {
    pub fn new(prefix: &str) -> Self {
        Self { owner: unique_name(prefix) }
    }

    pub fn as_str(&self) -> &str {
        &self.owner
    }
}

impl Drop for DemoOwner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(&self.owner));
        let _ = fs::remove_dir(PathBuf::from("test_key_material"));
    }
}

pub struct DemoRuntimeDir {
    path: PathBuf,
}

impl DemoRuntimeDir {
    pub fn new(prefix: &str) -> Result<Self> {
        let path = PathBuf::from("target")
            .join("safemeet-flow-examples")
            .join(unique_name(prefix));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub fn replay_path(&self, name: &str) -> PathBuf {
        self.path.join(format!("{name}-replay.log"))
    }
}

impl Drop for DemoRuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// In-memory test implementation only.
/// It deliberately does NOT claim production confidentiality/rollback resistance.
#[derive(Default)]
pub struct DemoSecretStore {
    records: Mutex<HashMap<(String, String), (Vec<u8>, Vec<u8>)>>,
}

impl DemoSecretStore {
    pub fn record_count(&self) -> usize {
        self.records.lock().expect("demo mutex poisoned").len()
    }
}

impl E2eeSecretStore for DemoSecretStore {
    fn put_secret(&self, namespace: &str, key: &str, plaintext: &[u8], aad: &[u8]) -> Result<()> {
        self.records.lock().expect("demo mutex poisoned").insert(
            (namespace.to_owned(), key.to_owned()),
            (plaintext.to_vec(), aad.to_vec()),
        );
        Ok(())
    }

    fn get_secret(&self, namespace: &str, key: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let guard = self.records.lock().expect("demo mutex poisoned");
        let (plaintext, stored_aad) = guard
            .get(&(namespace.to_owned(), key.to_owned()))
            .ok_or_else(|| anyhow!("demo secret not found"))?;
        if stored_aad.as_slice() != aad {
            bail!("demo secret AAD mismatch");
        }
        Ok(Zeroizing::new(plaintext.clone()))
    }

    fn delete_secret(&self, namespace: &str, key: &str) -> Result<()> {
        self.records
            .lock()
            .expect("demo mutex poisoned")
            .remove(&(namespace.to_owned(), key.to_owned()));
        Ok(())
    }
}

#[derive(Default)]
pub struct DemoOutboundJournal {
    staged: Vec<Vec<u8>>,
}

impl DemoOutboundJournal {
    pub fn stage(&mut self, bytes: &[u8]) {
        self.staged.push(bytes.to_vec());
    }

    pub fn len(&self) -> usize {
        self.staged.len()
    }
}

pub struct DemoDevice {
    pub account: Account,
    pub mldsa: MLDSAIdentityKeyPair,
    pub bundle_pq: PQKeyPair,
    pub bundle: DevicePublicBundle,
    pub pq_store: PQEpochPrivateKeyStore,
    pub pq_batch: SignedPQEpochKeyBatch,
}

pub fn create_device(
    user_id: &str,
    device_id: &str,
    first_pq_key_id: u64,
    now: u64,
) -> Result<DemoDevice> {
    let mut account = Account::new();
    account.generate_one_time_keys(1);
    let one_time_key = *account
        .one_time_keys()
        .values()
        .next()
        .ok_or_else(|| anyhow!("missing Olm one-time key"))?;

    let mldsa = MLDSAIdentityKeyPair::new();
    let bundle_pq = PQKeyPair::new();
    let bundle = DevicePublicBundle::create(
        user_id,
        device_id,
        &account,
        &mldsa,
        one_time_key,
        &bundle_pq.pk,
    )?;

    let mut pq_store = PQEpochPrivateKeyStore::new(first_pq_key_id);
    let prekeys = pq_store.generate_batch(
        1,
        pilot_batch_count(),
        now,
        now + 7 * 24 * 60 * 60,
    )?;
    let pq_batch = SignedPQEpochKeyBatch::sign(
        &account,
        &mldsa,
        user_id,
        device_id,
        1,
        now,
        now + 7 * 24 * 60 * 60,
        prekeys,
    )?;

    Ok(DemoDevice {
        account,
        mldsa,
        bundle_pq,
        bundle,
        pq_store,
        pq_batch,
    })
}

/// In-process SERVER mock. It stores only public material and opaque ciphertext.
/// This is a contract demonstrator, not an HTTP/database implementation.
#[derive(Default)]
pub struct DemoServer {
    bundles: HashMap<(String, String), Vec<u8>>,
    pq_batches: HashMap<(String, String), VecDeque<Vec<u8>>>,
    olm_events: VecDeque<OlmMessage>,
    opaque_1to1: VecDeque<Vec<u8>>,
    group_events: VecDeque<Vec<u8>>,
    room_state_events: HashMap<String, Vec<SignedRoomStateEvent>>,
    backups: HashMap<(String, String, String), Vec<u8>>,
    revoked_devices: HashSet<(String, String)>,
}

impl DemoServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put_bundle(&mut self, bundle: &DevicePublicBundle) -> Result<()> {
        self.bundles.insert(
            (bundle.user_id.clone(), bundle.device_id.clone()),
            bundle.to_canonical_frame_bytes()?,
        );
        Ok(())
    }

    pub fn get_bundle(&self, user: &str, device: &str) -> Result<Vec<u8>> {
        self.bundles
            .get(&(user.to_owned(), device.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow!("bundle not found for {user} {device}"))
    }

    pub fn list_devices(&self, user: &str) -> Vec<String> {
        let mut devices: Vec<String> = self
            .bundles
            .keys()
            .filter(|(u, d)| {
                u.as_str() == user
                    && !self
                        .revoked_devices
                        .contains(&(u.to_string(), d.to_string()))
            })
            .map(|(_, d)| d.to_string())
            .collect();
        devices.sort();
        devices
    }

    pub fn publish_pq_batch(&mut self, batch: &SignedPQEpochKeyBatch) -> Result<()> {
        self.pq_batches
            .entry((batch.user_id.clone(), batch.device_id.clone()))
            .or_default()
            .push_back(batch.to_canonical_frame_bytes()?);
        Ok(())
    }

    /// Atomic in this single-process mock: remove-on-claim.
    pub fn claim_pq_batch(&mut self, user: &str, device: &str) -> Result<Option<Vec<u8>>> {
        if self.revoked_devices.contains(&(user.to_owned(), device.to_owned())) {
            bail!("device is revoked");
        }
        Ok(self
            .pq_batches
            .get_mut(&(user.to_owned(), device.to_owned()))
            .and_then(VecDeque::pop_front))
    }

    pub fn relay_olm(&mut self, message: OlmMessage) {
        self.olm_events.push_back(message);
    }

    pub fn pop_olm(&mut self) -> Result<OlmMessage> {
        self.olm_events
            .pop_front()
            .ok_or_else(|| anyhow!("Olm relay queue empty"))
    }

    pub fn relay_opaque_1to1(&mut self, bytes: Vec<u8>) {
        self.opaque_1to1.push_back(bytes);
    }

    pub fn pop_opaque_1to1(&mut self) -> Result<Vec<u8>> {
        self.opaque_1to1
            .pop_front()
            .ok_or_else(|| anyhow!("opaque 1:1 queue empty"))
    }

    pub fn append_room_state_event(&mut self, room_id: &str, event: SignedRoomStateEvent) {
        self.room_state_events
            .entry(room_id.to_owned())
            .or_default()
            .push(event);
    }

    pub fn sync_room_state_events(&self, room_id: &str) -> Vec<SignedRoomStateEvent> {
        self.room_state_events.get(room_id).cloned().unwrap_or_default()
    }

    pub fn relay_group(&mut self, bytes: Vec<u8>) {
        self.group_events.push_back(bytes);
    }

    pub fn pop_group(&mut self) -> Result<Vec<u8>> {
        self.group_events
            .pop_front()
            .ok_or_else(|| anyhow!("group queue empty"))
    }

    pub fn revoke_device(&mut self, user: &str, device: &str) {
        self.revoked_devices
            .insert((user.to_owned(), device.to_owned()));
    }

    pub fn upload_backup(&mut self, user: &str, device: &str, backup_id: &str, bytes: Vec<u8>) {
        self.backups.insert(
            (user.to_owned(), device.to_owned(), backup_id.to_owned()),
            bytes,
        );
    }

    pub fn download_backup(&self, user: &str, device: &str, backup_id: &str) -> Result<Vec<u8>> {
        self.backups
            .get(&(user.to_owned(), device.to_owned(), backup_id.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow!("backup not found"))
    }
}

// PILOT (measurement-only patch, not in original source):
// env SAFEMEET_PILOT_EPOCH, SAFEMEET_PILOT_BATCH, SAFEMEET_PILOT_POLICY=first|every
pub fn pilot_epoch_size() -> u64 {
    std::env::var("SAFEMEET_PILOT_EPOCH").ok().and_then(|v| v.parse().ok()).unwrap_or(PQ_EPOCH_SIZE)
}
pub fn pilot_batch_count() -> usize {
    std::env::var("SAFEMEET_PILOT_BATCH").ok().and_then(|v| v.parse().ok()).unwrap_or(PQ_BATCH_COUNT)
}
pub static PILOT_INITIAL_INNER_LEN: AtomicU64 = AtomicU64::new(0);
pub static PILOT_INITIAL_HYBRID_LEN: AtomicU64 = AtomicU64::new(0);
pub static PILOT_INITIAL_OUTER_LEN: AtomicU64 = AtomicU64::new(0);

fn empty_pq_state_with_local_store(local_store: PQEpochPrivateKeyStore) -> GeneralSparsePQState {
    let epoch = NonZeroU64::new(pilot_epoch_size()).expect("epoch non-zero");
    let first = std::env::var("SAFEMEET_PILOT_POLICY").map(|v| v == "first").unwrap_or(false);
    if first {
        #[cfg(not(feature = "production"))]
        {
            return GeneralSparsePQState::new_with_policy(
                epoch,
                Vec::new(),
                local_store,
                safe_e2ee_core::general_sparse_pq::PQEpochUpdateDeliveryPolicy::FirstMessageOnly,
            );
        }
        #[cfg(feature = "production")]
        panic!("FirstMessageOnly is unavailable in the production feature build");
    }
    GeneralSparsePQState::new_production(epoch, Vec::new(), local_store)
}

pub struct PairwiseWorld {
    pub _runtime: DemoRuntimeDir,
    pub _alice_trust_owner: DemoOwner,
    pub _bob_trust_owner: DemoOwner,
    pub e2ee: ProductionE2eeContext,
    pub server: DemoServer,
    pub alice_session: Session,
    pub bob_session: Session,
    pub alice_ratchet: EcPqEpochRatchetState,
    pub bob_ratchet: EcPqEpochRatchetState,
    pub hybrid_session_id: String,
    pub alice_replay: ReplayProtectionState,
    pub bob_replay: ReplayProtectionState,
    pub alice_bundle: DevicePublicBundle,
    pub bob_bundle: DevicePublicBundle,
    pub alice_mldsa: MLDSAIdentityKeyPair,
    pub bob_mldsa: MLDSAIdentityKeyPair,
    pub alice_bundle_pq: PQKeyPair,
    pub bob_bundle_pq: PQKeyPair,
}

impl PairwiseWorld {
    pub fn setup(verbose: bool) -> Result<Self> {
        let now = now_unix();
        let e2ee = ProductionE2eeContext::new();
        let runtime = DemoRuntimeDir::new("pairwise")?;
        let alice_trust_owner = DemoOwner::new("alice-trust");
        let bob_trust_owner = DemoOwner::new("bob-trust");
        let mut alice_trust = TrustStore::load(alice_trust_owner.as_str())?;
        let mut bob_trust = TrustStore::load(bob_trust_owner.as_str())?;
        let mut server = DemoServer::new();

        let alice = create_device(ALICE_USER, ALICE_DEVICE, 10_000, now)?;
        let mut bob = create_device(BOB_USER, BOB_DEVICE, 20_000, now)?;

        server.put_bundle(&alice.bundle)?;
        server.put_bundle(&bob.bundle)?;
        server.publish_pq_batch(&alice.pq_batch)?;
        server.publish_pq_batch(&bob.pq_batch)?;

        let alice_bundle = DevicePublicBundle::from_canonical_frame_bytes(
            &server.get_bundle(ALICE_USER, ALICE_DEVICE)?,
        )?;
        let bob_bundle = DevicePublicBundle::from_canonical_frame_bytes(
            &server.get_bundle(BOB_USER, BOB_DEVICE)?,
        )?;

        let expected_alice = ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE);
        let expected_bob = ExpectedDeviceIdentity::new(BOB_USER, BOB_DEVICE);
        alice_bundle.verify_expected(expected_alice)?;
        bob_bundle.verify_expected(expected_bob)?;
        alice_trust.verify_or_pin_expected_bundle(expected_bob, &bob_bundle)?;
        bob_trust.verify_or_pin_expected_bundle(expected_alice, &alice_bundle)?;

        let bob_batch_bytes = server
            .claim_pq_batch(BOB_USER, BOB_DEVICE)?
            .ok_or_else(|| anyhow!("Bob PQ batch exhausted"))?;
        let alice_batch_bytes = server
            .claim_pq_batch(ALICE_USER, ALICE_DEVICE)?
            .ok_or_else(|| anyhow!("Alice PQ batch exhausted"))?;
        let bob_batch = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&bob_batch_bytes)?;
        let alice_batch = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&alice_batch_bytes)?;

        let bob_verified = bob_batch.verified_prekeys(
            ExpectedPQEpochBatchIdentity::new(BOB_USER, BOB_DEVICE),
            bob_bundle.ed25519_key,
            &bob_bundle.mldsa_identity_public_key_bytes,
            now,
            1,
        )?;
        let alice_verified = alice_batch.verified_prekeys(
            ExpectedPQEpochBatchIdentity::new(ALICE_USER, ALICE_DEVICE),
            alice_bundle.ed25519_key,
            &alice_bundle.mldsa_identity_public_key_bytes,
            now,
            1,
        )?;

        let alice_ec_key = ECKeyPair::new();
        let bob_ec_key = ECKeyPair::new();
        let alice_ec_public = alice_ec_key.public_key_bytes();
        let bob_ec_public = bob_ec_key.public_key_bytes();
        let alice_ec = ECMessageRatchetState::new(alice_ec_key, bob_ec_public);
        let bob_ec = ECMessageRatchetState::new(bob_ec_key, alice_ec_public);

        let mut alice_pq = empty_pq_state_with_local_store(alice.pq_store);
        let mut bob_pq = empty_pq_state_with_local_store(bob.pq_store);
        let installed_for_alice = alice_pq.install_verified_peer_prekey_batch(
            &bob_batch,
            BOB_USER,
            BOB_DEVICE,
            bob_bundle.ed25519_key,
            &bob_bundle.mldsa_identity_public_key_bytes,
            now,
        )?;
        let installed_for_bob = bob_pq.install_verified_peer_prekey_batch(
            &alice_batch,
            ALICE_USER,
            ALICE_DEVICE,
            alice_bundle.ed25519_key,
            &alice_bundle.mldsa_identity_public_key_bytes,
            now,
        )?;
        debug_assert_eq!(installed_for_alice, bob_verified.len());
        debug_assert_eq!(installed_for_bob, alice_verified.len());

        let mut alice_ratchet = EcPqEpochRatchetState::new(alice_ec, alice_pq);
        let mut bob_ratchet = EcPqEpochRatchetState::new(bob_ec, bob_pq);

        let mut alice_session = alice.account.create_outbound_session(
            SessionConfig::version_1(),
            bob_bundle.curve25519_key,
            bob_bundle.one_time_key,
        )?;
        let classical_session_id = alice_session.session_id();
        let hybrid_setup = e2ee.create_outbound_olm_mlkem_setup(
            &classical_session_id,
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
        )?;

        let mut prepared = e2ee.prepare_ec_pq_epoch_message(
            &alice_ratchet,
            &hybrid_setup.hybrid_session_id,
            INITIAL_TEXT,
        )?;
        let initial_inner = prepared.envelope_bytes().to_vec();
        let mut initial_journal = DemoOutboundJournal::default();
        initial_journal.stage(&initial_inner);
        e2ee.commit_ec_pq_epoch_message(&mut alice_ratchet, &mut prepared)?;

        let initial_hybrid = e2ee.seal_initial_payload(
            &hybrid_setup,
            &classical_session_id,
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
            &initial_inner,
        )?;
        let initial_outer = alice_session.encrypt(&initial_hybrid)?;
        PILOT_INITIAL_INNER_LEN.store(initial_inner.len() as u64, Ordering::Relaxed);
        PILOT_INITIAL_HYBRID_LEN.store(initial_hybrid.len() as u64, Ordering::Relaxed);
        PILOT_INITIAL_OUTER_LEN.store(initial_outer.to_parts().1.len() as u64, Ordering::Relaxed);
        server.relay_olm(initial_outer);

        let from_server = server.pop_olm()?;
        let prekey = match from_server {
            OlmMessage::PreKey(message) => message,
            OlmMessage::Normal(_) => bail!("initial Olm message is not a PreKey message"),
        };
        let inbound = bob.account.create_inbound_session(
            SessionConfig::version_1(),
            alice_bundle.curve25519_key,
            &prekey,
        )?;
        let bob_session = inbound.session;
        let received_hybrid = inbound.plaintext;

        let mut initial_replay = ReplayProtectionState::load_from_path(
            "bob-initial",
            runtime.replay_path("bob-initial"),
        )?;
        let opened = e2ee.open_initial_payload(
            &mut initial_replay,
            ALICE_DEVICE,
            &bob_session.session_id(),
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
            &bob.bundle_pq,
            &received_hybrid,
        )?;
        if opened.hybrid_session_id != hybrid_setup.hybrid_session_id {
            bail!("hybrid_session_id mismatch between Alice and Bob");
        }

        let mut bob_replay = ReplayProtectionState::load_from_path(
            "bob-pairwise",
            runtime.replay_path("bob-pairwise"),
        )?;
        let mut tx = InMemoryE2eeStateTransaction::new();
        let first = e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut bob_ratchet,
            &mut bob_replay,
            &mut tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &opened.hybrid_session_id,
            &opened.plaintext,
        )?;
        if first.plaintext() != Some(INITIAL_TEXT) {
            bail!("initial inner plaintext mismatch");
        }

        let alice_replay = ReplayProtectionState::load_from_path(
            "alice-pairwise",
            runtime.replay_path("alice-pairwise"),
        )?;

        if verbose {
            info(format!("bundle verification: Alice/Bob OK"));
            info(format!("Bob signed PQ prekeys verified: {}", bob_verified.len()));
            info(format!("Alice signed PQ prekeys verified: {}", alice_verified.len()));
            info(format!("initial outbound journal records: {}", initial_journal.len()));
            info(format!("classical Olm session id: {classical_session_id}"));
            info(format!("hybrid_session_id: {}", opened.hybrid_session_id));
            pass("initial transactional decrypt committed and plaintext matched");
        }

        Ok(Self {
            _runtime: runtime,
            _alice_trust_owner: alice_trust_owner,
            _bob_trust_owner: bob_trust_owner,
            e2ee,
            server,
            alice_session,
            bob_session,
            alice_ratchet,
            bob_ratchet,
            hybrid_session_id: opened.hybrid_session_id,
            alice_replay,
            bob_replay,
            alice_bundle,
            bob_bundle,
            alice_mldsa: alice.mldsa,
            bob_mldsa: bob.mldsa,
            alice_bundle_pq: alice.bundle_pq,
            bob_bundle_pq: bob.bundle_pq,
        })
    }

    pub fn prepare_alice_inner(&self, plaintext: &[u8]) -> Result<safe_e2ee_core::ec_pq_epoch_ratchet::PreparedEcPqEpochSend> {
        self.e2ee.prepare_ec_pq_epoch_message(
            &self.alice_ratchet,
            &self.hybrid_session_id,
            plaintext,
        )
    }

    pub fn commit_alice_inner(
        &mut self,
        prepared: &mut safe_e2ee_core::ec_pq_epoch_ratchet::PreparedEcPqEpochSend,
    ) -> Result<()> {
        self.e2ee
            .commit_ec_pq_epoch_message(&mut self.alice_ratchet, prepared)
    }

    pub fn alice_send_olm(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, OlmMessage)> {
        let mut prepared = self.prepare_alice_inner(plaintext)?;
        let inner = prepared.envelope_bytes().to_vec();
        self.commit_alice_inner(&mut prepared)?;
        let outer = self.alice_session.encrypt(&inner)?;
        Ok((inner, outer))
    }

    pub fn bob_open_inner_transactional(
        &mut self,
        inner: &[u8],
    ) -> Result<TransactionalDecryptResult> {
        let mut tx = InMemoryE2eeStateTransaction::new();
        self.e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut self.bob_ratchet,
            &mut self.bob_replay,
            &mut tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &self.hybrid_session_id,
            inner,
        )
    }

    pub fn bob_receive_olm(&mut self, outer: &OlmMessage) -> Result<TransactionalDecryptResult> {
        let inner = self.bob_session.decrypt(outer)?;
        self.bob_open_inner_transactional(&inner)
    }

    pub fn bob_send_olm(&mut self, plaintext: &[u8]) -> Result<OlmMessage> {
        let mut prepared = self.e2ee.prepare_ec_pq_epoch_message(
            &self.bob_ratchet,
            &self.hybrid_session_id,
            plaintext,
        )?;
        let inner = prepared.envelope_bytes().to_vec();
        self.e2ee
            .commit_ec_pq_epoch_message(&mut self.bob_ratchet, &mut prepared)?;
        Ok(self.bob_session.encrypt(&inner)?)
    }

    pub fn alice_receive_olm(&mut self, outer: &OlmMessage) -> Result<TransactionalDecryptResult> {
        let inner = self.alice_session.decrypt(outer)?;
        let mut tx = InMemoryE2eeStateTransaction::new();
        self.e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut self.alice_ratchet,
            &mut self.alice_replay,
            &mut tx,
            ALICE_USER,
            ALICE_DEVICE,
            BOB_DEVICE,
            &self.hybrid_session_id,
            &inner,
        )
    }
}

pub fn require_plaintext(result: TransactionalDecryptResult, expected: &[u8]) -> Result<()> {
    match result {
        TransactionalDecryptResult::CommittedPlaintext(actual) if actual == expected => Ok(()),
        TransactionalDecryptResult::CommittedPlaintext(actual) => bail!(
            "plaintext mismatch: got {:?}, expected {:?}",
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(expected)
        ),
        TransactionalDecryptResult::Buffered => bail!("expected plaintext, got Buffered"),
    }
}

/// PQ-protected 1:1 byte transport for Flow 6.
/// It uses the SafeMeet EC-PQ pairwise ratchet and transactional receive path.
/// The outer Olm wrapper is demonstrated separately in Flow 3.
pub struct PairwiseInnerRoomKeyTransport<'a> {
    world: &'a mut PairwiseWorld,
}

impl<'a> PairwiseInnerRoomKeyTransport<'a> {
    pub fn new(world: &'a mut PairwiseWorld) -> Self {
        Self { world }
    }
}

impl OneToOneRoomKeyTransport for PairwiseInnerRoomKeyTransport<'_> {
    fn is_pq_protected(&self) -> bool {
        true
    }

    fn seal_to_device(
        &mut self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        if recipient_user_id != BOB_USER || recipient_device_id != BOB_DEVICE {
            bail!("demo room-key transport only targets Bob phone");
        }
        let mut prepared = self.world.e2ee.prepare_ec_pq_epoch_message(
            &self.world.alice_ratchet,
            &self.world.hybrid_session_id,
            plaintext,
        )?;
        let bytes = prepared.envelope_bytes().to_vec();
        // DEMO: this Vec is the durable staging boundary in the example.
        self.world
            .e2ee
            .commit_ec_pq_epoch_message(&mut self.world.alice_ratchet, &mut prepared)?;
        Ok(bytes)
    }

    fn open_from_device(
        &mut self,
        sender_user_id: &str,
        sender_device_id: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if sender_user_id != ALICE_USER || sender_device_id != ALICE_DEVICE {
            bail!("unexpected room-key sender in demo transport");
        }
        let mut tx = InMemoryE2eeStateTransaction::new();
        let result = self.world.e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut self.world.bob_ratchet,
            &mut self.world.bob_replay,
            &mut tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &self.world.hybrid_session_id,
            ciphertext,
        )?;
        match result {
            TransactionalDecryptResult::CommittedPlaintext(plaintext) => Ok(plaintext),
            TransactionalDecryptResult::Buffered => bail!("room-key transport message buffered"),
        }
    }
}
