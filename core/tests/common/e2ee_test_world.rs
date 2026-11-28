#![allow(dead_code, unused_imports)]

use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::bail;
pub(crate) use anyhow::Result;
pub(crate) use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    e2ee_state_transaction::{InMemoryE2eeStateTransaction, TransactionalDecryptResult},
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    ec_pq_epoch_ratchet::EcPqEpochRatchetState,
    general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState, PQEpochPreKeyPublic},
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    production::ProductionE2eeContext,
    replay_protection::ReplayProtectionState,
    room_group_policy::RoomKeyShareContext,
    room_key_distribution::{EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport},
    room_session::{RoomKeyPayload, RoomMessageEnvelope, RoomOutboundSession},
    trust_store::{RoomKeySharingPolicy, TrustStore, VerificationState},
};
pub(crate) use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};

pub(crate) const ALICE_USER_ID: &str = "@alice:example.org";
pub(crate) const BOB_USER_ID: &str = "@bob:example.org";
pub(crate) const MALLORY_USER_ID: &str = "@mallory:example.org";

pub(crate) const ALICE_DEVICE_ID: &str = "ALICE_PHONE";
pub(crate) const BOB_DEVICE_ID: &str = "BOB_PHONE";
pub(crate) const MALLORY_DEVICE_ID: &str = "MALLORY_PHONE";

pub(crate) const ALICE_PQ_PREKEY_START: u64 = 10_000;
pub(crate) const BOB_PQ_PREKEY_START: u64 = 20_000;
pub(crate) const PQ_PREKEY_COUNT: u64 = 16;

pub(crate) const INITIAL_TEXT: &[u8] =
    b"CLIENT Alice: hello Bob, this is the first SafeMeet Olm-ML-KEM Session Binding-protected message";

// Guarantees unique test-runtime paths even when Windows reports the same
// SystemTime value to tests started concurrently in the same process.
static NEXT_TEST_RUNTIME_ID: AtomicU64 = AtomicU64::new(0);

/// Owner guard used by trust-store tests.
///
/// The library test-support trust store writes under `test_key_material/<owner>`.
/// This guard removes the owner directory and attempts to remove the root
/// `test_key_material/` directory when it is empty, so release-hygiene tests do
/// not fail after this integration target has run.
pub(crate) struct TestOwner {
    owner: String,
}

impl TestOwner {
    pub(crate) fn new(prefix: &str) -> Self {
        Self {
            owner: unique_name(prefix),
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.owner
    }
}

impl Drop for TestOwner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(PathBuf::from("test_key_material").join(&self.owner));
        let _ = fs::remove_dir(PathBuf::from("test_key_material"));
    }
}

/// Runtime directory guard used for replay logs and other local test files.
pub(crate) struct RuntimeDir {
    path: PathBuf,
}

impl RuntimeDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let path = PathBuf::from("target")
            .join("e2ee-alice-bob-full-system-flow")
            .join(unique_name(prefix));

        fs::create_dir_all(&path).expect("runtime test directory must be creatable");

        Self { path }
    }

    pub(crate) fn replay_path(&self, owner: &str) -> PathBuf {
        self.path.join(format!("{owner}-replay.log"))
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn unique_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be valid")
        .as_nanos();
    let sequence = NEXT_TEST_RUNTIME_ID.fetch_add(1, Ordering::Relaxed);

    format!("{prefix}-{}-{nanos}-{sequence}", std::process::id())
}

/// Minimal server-side public state.
///
/// SERVER MOCK:
/// - stores public device bundles;
/// - stores public PQ epoch prekeys;
/// - atomically claims public PQ prekeys by removing them from the queue;
/// - relays opaque Olm ciphertext events, encrypted room-key events, and room
///   ciphertext envelopes.
///
/// It intentionally has no fields for private keys, room keys, ratchet state, or
/// plaintext messages.
pub(crate) struct MockCiphertextOnlyServer {
    device_bundles: HashMap<(String, String), DevicePublicBundle>,
    pq_epoch_prekeys: HashMap<(String, String), VecDeque<PQEpochPreKeyPublic>>,
    olm_events: VecDeque<OlmMessage>,
    room_key_events: VecDeque<EncryptedRoomKeyForDevice>,
    room_message_events: VecDeque<RoomMessageEnvelope>,
}

impl MockCiphertextOnlyServer {
    pub(crate) fn new() -> Self {
        Self {
            device_bundles: HashMap::new(),
            pq_epoch_prekeys: HashMap::new(),
            olm_events: VecDeque::new(),
            room_key_events: VecDeque::new(),
            room_message_events: VecDeque::new(),
        }
    }

    pub(crate) fn publish_device_bundle(&mut self, bundle: DevicePublicBundle) {
        self.device_bundles
            .insert((bundle.user_id.clone(), bundle.device_id.clone()), bundle);
    }

    pub(crate) fn download_device_bundle(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<DevicePublicBundle> {
        self.device_bundles
            .get(&(user_id.to_owned(), device_id.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("server has no public bundle for {user_id} {device_id}"))
    }

    pub(crate) fn upload_pq_epoch_prekeys(
        &mut self,
        user_id: &str,
        device_id: &str,
        prekeys: Vec<PQEpochPreKeyPublic>,
    ) {
        self.pq_epoch_prekeys.insert(
            (user_id.to_owned(), device_id.to_owned()),
            VecDeque::from(prekeys),
        );
    }

    pub(crate) fn claim_pq_epoch_prekeys(
        &mut self,
        user_id: &str,
        device_id: &str,
        count: usize,
    ) -> Result<Vec<PQEpochPreKeyPublic>> {
        let queue = self
            .pq_epoch_prekeys
            .get_mut(&(user_id.to_owned(), device_id.to_owned()))
            .ok_or_else(|| anyhow::anyhow!("server has no PQ prekeys for {user_id} {device_id}"))?;

        if queue.len() < count {
            bail!("server PQ prekey inventory exhausted");
        }

        Ok((0..count)
            .map(|_| queue.pop_front().expect("length was checked"))
            .collect())
    }

    pub(crate) fn relay_olm_ciphertext(&mut self, event: OlmMessage) {
        // SERVER: opaque ciphertext relay only. The server does not decrypt and
        // does not know whether this is the initial SafeMeet Olm-ML-KEM Session Binding payload or a later
        // EC-PQ epoch ratchet message.
        self.olm_events.push_back(event);
    }

    pub(crate) fn pop_olm_ciphertext(&mut self) -> Result<OlmMessage> {
        self.olm_events
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server event queue is empty"))
    }

    pub(crate) fn relay_room_key(&mut self, event: EncryptedRoomKeyForDevice) {
        // SERVER: stores only encrypted room-key event. It never sees the
        // `RoomKeyPayload` plaintext or chain key.
        self.room_key_events.push_back(event);
    }

    pub(crate) fn pop_room_key(&mut self) -> Result<EncryptedRoomKeyForDevice> {
        self.room_key_events
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server room-key queue is empty"))
    }

    pub(crate) fn relay_room_message(&mut self, event: RoomMessageEnvelope) {
        // SERVER: stores only encrypted room-message envelope.
        self.room_message_events.push_back(event);
    }

    pub(crate) fn pop_room_message(&mut self) -> Result<RoomMessageEnvelope> {
        self.room_message_events
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server room-message queue is empty"))
    }
}

/// Test transport for encrypted room-key delivery.
///
/// CLIENT E2EE: real production code must use an authenticated PQ-protected
/// one-to-one transport. This test transport acts as an identity transform so
/// the test can focus on policy, binding, and room-message behavior. Its
/// `is_pq_protected()` flag lets production policy reject non-PQ transport.
#[derive(Default)]
pub(crate) struct TestRoomKeyTransport {
    pq_protected: bool,
}

impl TestRoomKeyTransport {
    pub(crate) fn pq() -> Self {
        Self { pq_protected: true }
    }

    pub(crate) fn non_pq() -> Self {
        Self {
            pq_protected: false,
        }
    }
}

impl OneToOneRoomKeyTransport for TestRoomKeyTransport {
    fn is_pq_protected(&self) -> bool {
        self.pq_protected
    }

    fn seal_to_device(
        &mut self,
        _recipient_user_id: &str,
        _recipient_device_id: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn open_from_device(
        &mut self,
        _sender_user_id: &str,
        _sender_device_id: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(ciphertext.to_vec())
    }
}

pub(crate) struct DevicePrivateMaterial {
    pub(crate) account: Account,
    pub(crate) bundle_pq_keypair: PQKeyPair,
    pub(crate) bundle: DevicePublicBundle,
}

/// Open an initial hybrid envelope through the mandatory replay-protected
/// production API using an isolated replay log for a single test vector.
// This test helper intentionally keeps protocol inputs explicit so identity,
// session, replay, and envelope context remain visible at each call site.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_initial_with_fresh_replay(
    prefix: &str,
    e2ee: ProductionE2eeContext,
    peer_device_id: &str,
    classical_olm_session_id: &str,
    initiator_expected: ExpectedDeviceIdentity<'_>,
    initiator_bundle: &DevicePublicBundle,
    responder_expected: ExpectedDeviceIdentity<'_>,
    responder_bundle: &DevicePublicBundle,
    responder_pq_private_key: &PQKeyPair,
    envelope_bytes: &[u8],
) -> Result<safe_e2ee_core::hybrid_olm_mlkem::HybridOlmMlKemInboundOpen> {
    let runtime = RuntimeDir::new(prefix);
    let replay_owner = format!("{prefix}-initial");
    let mut replay =
        ReplayProtectionState::load_from_path(&replay_owner, runtime.replay_path("initial"))?;

    e2ee.open_initial_payload(
        &mut replay,
        peer_device_id,
        classical_olm_session_id,
        initiator_expected,
        initiator_bundle,
        responder_expected,
        responder_bundle,
        responder_pq_private_key,
        envelope_bytes,
    )
}

pub(crate) fn create_device(user_id: &str, device_id: &str) -> Result<DevicePrivateMaterial> {
    // [BƯỚC 01/28 - CLIENT]
    // Alice/Bob tạo identity material cục bộ trên thiết bị.
    // Private keys không được upload lên server. Server chỉ nhận public bundle.
    // CLIENT: identity private keys are generated locally and never uploaded.
    let mut account = Account::new();
    account.generate_one_time_keys(1);

    let one_time_key = *account
        .one_time_keys()
        .values()
        .next()
        .expect("device should have one one-time key");

    let mldsa_identity = MLDSAIdentityKeyPair::new();
    let bundle_pq_keypair = PQKeyPair::new();

    let bundle = DevicePublicBundle::create(
        user_id,
        device_id,
        &account,
        &mldsa_identity,
        one_time_key,
        &bundle_pq_keypair.pk,
    )?;

    Ok(DevicePrivateMaterial {
        account,
        bundle_pq_keypair,
        bundle,
    })
}

pub(crate) struct AliceBobWorld {
    pub(crate) _runtime: RuntimeDir,
    pub(crate) e2ee: ProductionE2eeContext,
    pub(crate) server: MockCiphertextOnlyServer,

    pub(crate) alice_session: Session,
    pub(crate) bob_session: Session,
    pub(crate) alice_triple: EcPqEpochRatchetState,
    pub(crate) bob_triple: EcPqEpochRatchetState,
    pub(crate) hybrid_session_id: String,

    pub(crate) bob_bundle: DevicePublicBundle,

    pub(crate) alice_replay: ReplayProtectionState,
    pub(crate) bob_replay: ReplayProtectionState,
}

impl AliceBobWorld {
    pub(crate) fn setup() -> Result<Self> {
        let runtime = RuntimeDir::new("world");
        let e2ee = ProductionE2eeContext::new();
        let mut server = MockCiphertextOnlyServer::new();

        // [BƯỚC 02/28 - SERVER]
        // Khởi tạo server mock. Đây KHÔNG phải server decrypt; nó chỉ giữ
        // public bundles, public PQ prekeys và ciphertext queues.

        // ------------------------------------------------------------------
        // CLIENT ALICE / CLIENT BOB: generate local device identity material.
        // ------------------------------------------------------------------
        let alice_device = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
        let mut bob_device = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

        // [BƯỚC 03/28 - CLIENT]
        // Alice và Bob đã có local Account/identity/PQ private key.
        // Từ đây trở đi server chỉ được thấy public bundle.

        // [BƯỚC 04/28 - SERVER]
        // Server publish/lưu public device bundle.
        // Bundle chứa public identity keys, signed PQ public key, one-time key;
        // tuyệt đối không chứa private key.
        // SERVER: publish public bundles only. These contain public identity
        // keys and signed PQ public keys, never private keys.
        server.publish_device_bundle(alice_device.bundle.clone());
        server.publish_device_bundle(bob_device.bundle.clone());

        // ------------------------------------------------------------------
        // CLIENTS: generate sparse PQ ratchet epoch prekeys.
        // SERVER: stores only the public side and atomically claims them later.
        // ------------------------------------------------------------------
        // [BƯỚC 05/28 - CLIENT]
        // Mỗi client sinh PQ epoch prekeys: public side upload lên server,
        // private side giữ local để decrypt/ratchet.
        let (alice_public_pq_prekeys, alice_private_pq_prekeys) =
            generate_pq_epoch_prekeys(ALICE_PQ_PREKEY_START, PQ_PREKEY_COUNT);
        let (bob_public_pq_prekeys, bob_private_pq_prekeys) =
            generate_pq_epoch_prekeys(BOB_PQ_PREKEY_START, PQ_PREKEY_COUNT);

        // [BƯỚC 06/28 - SERVER]
        // Server chỉ lưu public PQ prekeys để bên kia claim khi cần thiết lập session.
        server.upload_pq_epoch_prekeys(ALICE_USER_ID, ALICE_DEVICE_ID, alice_public_pq_prekeys);
        server.upload_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, bob_public_pq_prekeys);

        // [BƯỚC 07/28 - SERVER -> CLIENT]
        // Client tải public bundles từ server. Đây là dữ liệu untrusted cho tới
        // khi E2EE verify expected identity.
        let downloaded_alice_bundle =
            server.download_device_bundle(ALICE_USER_ID, ALICE_DEVICE_ID)?;
        let downloaded_bob_bundle = server.download_device_bundle(BOB_USER_ID, BOB_DEVICE_ID)?;

        let expected_alice = ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID);
        let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

        // [BƯỚC 08/28 - CLIENT E2EE]
        // Verify bundle bằng ExpectedDeviceIdentity từ context hội thoại.
        // Không được tin user_id/device_id tự nằm trong bundle nếu không khớp expected.
        // CLIENT E2EE: verify bundles against caller-supplied expected identity.
        // The expected values come from routing/conversation context, not from
        // the bundle itself.
        downloaded_alice_bundle.verify_expected(expected_alice)?;
        downloaded_bob_bundle.verify_expected(expected_bob)?;

        // [BƯỚC 09/28 - SERVER]
        // Server atomic-claim public PQ prekeys. Production server thật phải đảm
        // bảo one-time/epoch prekey không bị phát trùng nếu thiết kế yêu cầu.
        let alice_claimed_bob_pq_prekeys =
            server.claim_pq_epoch_prekeys(BOB_USER_ID, BOB_DEVICE_ID, PQ_PREKEY_COUNT as usize)?;
        let bob_claimed_alice_pq_prekeys = server.claim_pq_epoch_prekeys(
            ALICE_USER_ID,
            ALICE_DEVICE_ID,
            PQ_PREKEY_COUNT as usize,
        )?;

        // ------------------------------------------------------------------
        // CLIENTS: create local EC and PQ ratchet state.
        // SERVER: never sees this state.
        // ------------------------------------------------------------------
        // [BƯỚC 10/28 - CLIENT E2EE]
        // Tạo EC ratchet state và PQ ratchet state cục bộ.
        // Server không thấy ratchet private state.
        let alice_initial_ec = ECKeyPair::new();
        let bob_initial_ec = ECKeyPair::new();
        let alice_initial_ec_public = alice_initial_ec.public_key_bytes();
        let bob_initial_ec_public = bob_initial_ec.public_key_bytes();

        let alice_ec_state = ECMessageRatchetState::new(alice_initial_ec, bob_initial_ec_public);
        let bob_ec_state = ECMessageRatchetState::new(bob_initial_ec, alice_initial_ec_public);

        let alice_pq_state = GeneralSparsePQState::try_new(
            2,
            alice_claimed_bob_pq_prekeys,
            alice_private_pq_prekeys,
        )?;
        let bob_pq_state =
            GeneralSparsePQState::try_new(2, bob_claimed_alice_pq_prekeys, bob_private_pq_prekeys)?;

        let mut alice_triple = EcPqEpochRatchetState::new(alice_ec_state, alice_pq_state);
        let mut bob_triple = EcPqEpochRatchetState::new(bob_ec_state, bob_pq_state);

        // ------------------------------------------------------------------
        // CLIENT ALICE: create classical Olm outbound session, then bind it to
        // a hybrid SafeMeet Olm-ML-KEM Session Binding setup through ProductionE2eeContext.
        // ------------------------------------------------------------------
        // [BƯỚC 11/28 - CLIENT ALICE]
        // Alice tạo classical Olm outbound session làm transport ban đầu.
        // Sau đó Phase 1/2 wrapper sẽ bind nó với hybrid SafeMeet Olm-ML-KEM Session Binding.
        let mut alice_session = alice_device.account.create_outbound_session(
            SessionConfig::version_1(),
            downloaded_bob_bundle.curve25519_key,
            downloaded_bob_bundle.one_time_key,
        )?;

        let classical_olm_session_id = alice_session.session_id();

        // [BƯỚC 12/28 - CLIENT ALICE E2EE]
        // Tạo hybrid SafeMeet Olm-ML-KEM Session Binding setup bằng ProductionE2eeContext.
        // Production path yêu cầu expected Alice/Bob identity và PQ material.
        let olm_mlkem_setup = e2ee.create_outbound_olm_mlkem_setup(
            &classical_olm_session_id,
            expected_alice,
            &downloaded_alice_bundle,
            expected_bob,
            &downloaded_bob_bundle,
        )?;

        // [BƯỚC 13/28 - CLIENT ALICE E2EE]
        // Alice encrypt message đầu tiên bằng EC-PQ epoch ratchet ratchet.
        // Đây là inner E2EE payload, chưa gửi server trực tiếp.
        let initial_inner_envelope =
            alice_triple.encrypt_next(&olm_mlkem_setup.hybrid_session_id, INITIAL_TEXT)?;

        // [BƯỚC 14/28 - CLIENT ALICE E2EE]
        // Seal inner payload vào initial SafeMeet Olm-ML-KEM Session Binding envelope, rồi bọc qua Olm ciphertext.
        let initial_hybrid_envelope = e2ee.seal_initial_payload(
            &olm_mlkem_setup,
            &classical_olm_session_id,
            expected_alice,
            &downloaded_alice_bundle,
            expected_bob,
            &downloaded_bob_bundle,
            &initial_inner_envelope,
        )?;

        let initial_olm_ciphertext = alice_session.encrypt(&initial_hybrid_envelope)?;

        // [BƯỚC 15/28 - SERVER]
        // Server relay chỉ ciphertext. Server không decrypt và không biết plaintext.
        // SERVER: relay only ciphertext.
        server.relay_olm_ciphertext(initial_olm_ciphertext.clone());

        // ------------------------------------------------------------------
        // CLIENT BOB: receive initial event, create inbound Olm session, check
        // initial replay, open SafeMeet Olm-ML-KEM Session Binding, then decrypt the inner EC-PQ epoch ratchet
        // message transactionally.
        // ------------------------------------------------------------------
        // [BƯỚC 16/28 - CLIENT BOB]
        // Bob nhận ciphertext initial từ server và tạo inbound Olm session.
        let initial_from_server = server.pop_olm_ciphertext()?;
        let pre_key_message = match initial_from_server.clone() {
            OlmMessage::PreKey(message) => message,
            OlmMessage::Normal(_) => bail!("initial Olm message must be PreKey"),
        };

        let inbound = bob_device.account.create_inbound_session(
            SessionConfig::version_1(),
            downloaded_alice_bundle.curve25519_key,
            &pre_key_message,
        )?;

        let bob_session = inbound.session;
        let bob_received_hybrid_envelope = inbound.plaintext;

        // [BƯỚC 17/28 - CLIENT BOB E2EE]
        // Sprint 1: the production opening API now requires replay state and
        // commits the initial replay identifier only after successful bundle
        // verification and AEAD authentication.
        let mut bob_initial_replay = ReplayProtectionState::load_from_path(
            "bob-initial",
            runtime.replay_path("bob-initial"),
        )?;

        // [BƯỚC 18/28 - CLIENT BOB E2EE]
        // Bob opens the initial hybrid payload through the mandatory
        // replay-protected production entry point.
        let bob_open = e2ee.open_initial_payload(
            &mut bob_initial_replay,
            ALICE_DEVICE_ID,
            &bob_session.session_id(),
            expected_alice,
            &downloaded_alice_bundle,
            expected_bob,
            &downloaded_bob_bundle,
            &bob_device.bundle_pq_keypair,
            &bob_received_hybrid_envelope,
        )?;

        // [BƯỚC 19/28 - ATTACKER]
        // Replaying the exact initial envelope through the high-level API must
        // fail before plaintext is returned.
        assert!(e2ee
            .open_initial_payload(
                &mut bob_initial_replay,
                ALICE_DEVICE_ID,
                &bob_session.session_id(),
                expected_alice,
                &downloaded_alice_bundle,
                expected_bob,
                &downloaded_bob_bundle,
                &bob_device.bundle_pq_keypair,
                &bob_received_hybrid_envelope,
            )
            .is_err());

        assert_eq!(
            olm_mlkem_setup.hybrid_session_id,
            bob_open.hybrid_session_id
        );
        assert_ne!(classical_olm_session_id, bob_open.hybrid_session_id);

        let mut bob_replay =
            ReplayProtectionState::load_from_path("bob-triple", runtime.replay_path("bob-triple"))?;
        // [BƯỚC 20/28 - CLIENT BOB E2EE]
        // Decrypt inner EC-PQ epoch ratchet message theo contract Phase 3:
        // AEAD success -> stage state -> commit -> mới expose plaintext.
        let mut tx = InMemoryE2eeStateTransaction::new();
        let result = e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut bob_triple,
            &mut bob_replay,
            &mut tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &bob_open.hybrid_session_id,
            &bob_open.plaintext,
        )?;

        assert_eq!(result.plaintext(), Some(INITIAL_TEXT));
        assert!(tx.is_closed());
        assert!(!tx.committed_records().is_empty());

        let alice_replay = ReplayProtectionState::load_from_path(
            "alice-triple",
            runtime.replay_path("alice-triple"),
        )?;

        Ok(Self {
            _runtime: runtime,
            e2ee,
            server,
            alice_session,
            bob_session,
            alice_triple,
            bob_triple,
            hybrid_session_id: bob_open.hybrid_session_id,
            bob_bundle: downloaded_bob_bundle,
            alice_replay,
            bob_replay,
        })
    }

    pub(crate) fn alice_encrypt_to_bob(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(EcPqEpochEnvelope, OlmMessage)> {
        let envelope_bytes = self
            .alice_triple
            .encrypt_next(&self.hybrid_session_id, plaintext)?;
        let envelope = EcPqEpochEnvelope::from_canonical_frame_bytes(&envelope_bytes)?;
        let olm = self.alice_session.encrypt(&envelope_bytes)?;
        Ok((envelope, olm))
    }

    pub(crate) fn bob_encrypt_to_alice(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(EcPqEpochEnvelope, OlmMessage)> {
        let envelope_bytes = self
            .bob_triple
            .encrypt_next(&self.hybrid_session_id, plaintext)?;
        let envelope = EcPqEpochEnvelope::from_canonical_frame_bytes(&envelope_bytes)?;
        let olm = self.bob_session.encrypt(&envelope_bytes)?;
        Ok((envelope, olm))
    }

    pub(crate) fn bob_receive_from_alice(
        &mut self,
        olm: &OlmMessage,
    ) -> Result<TransactionalDecryptResult> {
        let envelope_bytes = self.bob_session.decrypt(olm)?;
        let mut tx = InMemoryE2eeStateTransaction::new();

        self.e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut self.bob_triple,
            &mut self.bob_replay,
            &mut tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &self.hybrid_session_id,
            &envelope_bytes,
        )
    }

    pub(crate) fn alice_receive_from_bob(
        &mut self,
        olm: &OlmMessage,
    ) -> Result<TransactionalDecryptResult> {
        let envelope_bytes = self.alice_session.decrypt(olm)?;
        let mut tx = InMemoryE2eeStateTransaction::new();

        self.e2ee.decrypt_ec_pq_epoch_message_transactional(
            &mut self.alice_triple,
            &mut self.alice_replay,
            &mut tx,
            ALICE_USER_ID,
            ALICE_DEVICE_ID,
            BOB_DEVICE_ID,
            &self.hybrid_session_id,
            &envelope_bytes,
        )
    }
}

pub(crate) fn expect_plaintext(result: TransactionalDecryptResult, expected: &[u8]) {
    match result {
        TransactionalDecryptResult::CommittedPlaintext(actual) => {
            assert_eq!(actual.as_slice(), expected);
        }
        TransactionalDecryptResult::Buffered => {
            panic!("expected committed plaintext, got Buffered");
        }
    }
}

pub(crate) fn expect_buffered(result: TransactionalDecryptResult) {
    match result {
        TransactionalDecryptResult::Buffered => {}
        TransactionalDecryptResult::CommittedPlaintext(actual) => {
            panic!(
                "expected Buffered, got plaintext {:?}",
                String::from_utf8_lossy(&actual)
            );
        }
    }
}

pub(crate) fn record_async_plaintext_or_buffered(
    result: TransactionalDecryptResult,
    allowed_plaintexts: &[&[u8]],
    observed_plaintexts: &mut Vec<Vec<u8>>,
) -> bool {
    match result {
        TransactionalDecryptResult::CommittedPlaintext(actual) => {
            assert!(
                allowed_plaintexts.contains(&actual.as_slice()),
                "unexpected async plaintext: {:?}",
                String::from_utf8_lossy(&actual)
            );
            observed_plaintexts.push(actual.as_slice().to_vec());
            false
        }
        TransactionalDecryptResult::Buffered => true,
    }
}

pub(crate) fn assert_observed_exactly_once(observed_plaintexts: &[Vec<u8>], expected: &[u8]) {
    let count = observed_plaintexts
        .iter()
        .filter(|actual| actual.as_slice() == expected)
        .count();
    assert_eq!(
        count,
        1,
        "expected async plaintext {:?} exactly once, observed {} time(s)",
        String::from_utf8_lossy(expected),
        count
    );
}
