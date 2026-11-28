//! Full Alice/Bob E2EE system-flow test.
//!
//! MỤC ĐÍCH FILE NÀY
//! -----------------
//! Đây là một integration test dạng “walkthrough” để bạn đọc được toàn bộ flow
//! E2EE thực tế từ đầu đến cuối: Alice/Bob tạo key, server mock chỉ relay
//! ciphertext, hai bên chat 1:1, room-key distribution, replay protection,
//! TOFU/key-substitution attacks, out-of-order delivery, tamper và lỗi commit.
//!
//! CODE BẮT ĐẦU CHẠY TỪ ĐÂU?
//! -------------------------
//! Khi chạy lệnh:
//!
//! ```powershell
//! cargo test --no-default-features --features production --test e2ee_alice_bob_full_system_flow
//! ```
//!
//! Cargo sẽ chạy 3 hàm `#[test]` trong file này. Luồng chính bắt đầu tại:
//!
//! ```rust,ignore
//! alice_and_bob_create_keys_handshake_chat_async_room_and_replay_flow()
//! ```
//!
//! Hàm này gọi:
//!
//! ```rust,ignore
//! AliceBobWorld::setup()
//! ```
//!
//! `AliceBobWorld::setup()` là phần bootstrap quan trọng nhất: tạo key Alice/Bob,
//! publish public bundle lên server mock, tạo PQ/EC ratchet state, thiết lập
//! hybrid SafeMeet Olm-ML-KEM Session Binding qua Olm transport, Bob nhận initial message và decrypt
//! transactionally.
//!
//! CÁCH ĐỌC 28 BƯỚC
//! ----------------
//! Trong code bên dưới, các comment có dạng:
//!
//! ```text
//! [BƯỚC XX/28 - CLIENT/SERVER/ATTACKER]
//! ```
//!
//! - CLIENT: việc xảy ra ở thiết bị Alice/Bob, nơi giữ private key và plaintext.
//! - SERVER: server mock chỉ lưu public state hoặc ciphertext, không decrypt.
//! - ATTACKER: mô phỏng server/network/device adversary.
//!
//! RANH GIỚI TRÁCH NHIỆM
//! ---------------------
//! - CLIENT ALICE / CLIENT BOB:
//!   Tạo private keys, giữ private keys local, verify expected identity, thiết
//!   lập SafeMeet Olm-ML-KEM Session Binding, encrypt/decrypt, update replay/ratchet state, quyết định có
//!   share room key không, và decrypt room messages.
//!
//! - SERVER MOCK:
//!   Chỉ lưu/relay public device bundles, public PQ ratchet prekeys, Olm
//!   ciphertext events, encrypted room-key events và encrypted room-message
//!   envelopes. Server không có private key, room key, ratchet state hoặc
//!   plaintext.
//!
//! - ATTACKER MODEL TRONG FILE NÀY:
//!   Server/network có thể replay ciphertext, giao message sai thứ tự, trả sai
//!   device bundle, thay bundle khác cho cùng device, sửa E2EE envelope, gửi
//!   room key sai recipient, replay room messages, hoặc làm transaction commit
//!   thất bại.
//!
//! CÁC NGUY CƠ ĐÃ COVER TRONG TEST NÀY
//! -----------------------------------
//! - Server chỉ relay ciphertext, không thấy plaintext.
//! - Expected identity binding: Alice không tin bundle chỉ vì bundle tự ký đúng.
//! - Initial SafeMeet Olm-ML-KEM Session Binding replay bị chặn.
//! - 1:1 ciphertext replay bị chặn.
//! - Out-of-order delivery được xử lý an toàn: decrypt ngay hoặc buffer đều được,
//!   miễn plaintext được authenticate và xuất hiện đúng một lần.
//! - Room-key sharing yêu cầu trust state Verified và PQ-protected transport.
//! - Wrong recipient không mở được room key.
//! - Room message out-of-order/skipped keys được xử lý.
//! - Room message replay bị chặn.
//! - Tampered room ciphertext bị AEAD reject.
//! - Non-PQ room-key transport bị reject.
//! - Server key substitution bằng Mallory bundle bị reject.
//! - TOFU replacement attack bị reject.
//! - Blocked/Revoked/Removed devices không được nhận room key.
//! - Tampered EC-PQ epoch ratchet ciphertext bị reject.
//! - Transaction commit failure không expose plaintext.
//!
//! CÁC VIỆC CHƯA COVER / CẦN CHECK Ở LỚP SYSTEM SAU NÀY
//! ----------------------------------------------------
//! - UI/timeline ordering: app phải hiển thị theo server_pos/room timeline, không
//!   hiển thị theo thứ tự packet đến. E2EE chỉ decrypt/authenticate.
//! - Production CryptoStore thật: Windows DPAPI/macOS Keychain/Android Keystore/
//!   SQLCipher không nằm trong test này.
//! - Anti-rollback thật: cần support từ storage/system/backend.
//! - Real key server, signed device list backend, Key Transparency backend thật.
//! - Push notification, account recovery UX, rate limit, abuse control.
//! - External audit và fuzzing coverage sâu hơn.

#![cfg(feature = "mlkem-pqcrypto")]

use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Result};
use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    e2ee_state_transaction::{InMemoryE2eeStateTransaction, TransactionalDecryptResult},
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    general_sparse_pq::{generate_pq_epoch_prekeys, GeneralSparsePQState, PQEpochPreKeyPublic},
    ec_pq_epoch_ratchet::EcPqEpochRatchetState,
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    mldsa_identity::MLDSAIdentityKeyPair,
    pq::PQKeyPair,
    production::ProductionE2eeContext,
    replay_protection::ReplayProtectionState,
    room_group_policy::RoomKeyShareContext,
    room_key_distribution::{EncryptedRoomKeyForDevice, OneToOneRoomKeyTransport},
    room_session::{RoomMessageEnvelope, RoomOutboundSession},
    trust_store::{RoomKeySharingPolicy, TrustStore, VerificationState},
};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};

const ALICE_USER_ID: &str = "@alice:example.org";
const BOB_USER_ID: &str = "@bob:example.org";
const MALLORY_USER_ID: &str = "@mallory:example.org";

const ALICE_DEVICE_ID: &str = "ALICE_PHONE";
const BOB_DEVICE_ID: &str = "BOB_PHONE";
const MALLORY_DEVICE_ID: &str = "MALLORY_PHONE";

const ALICE_PQ_PREKEY_START: u64 = 10_000;
const BOB_PQ_PREKEY_START: u64 = 20_000;
const PQ_PREKEY_COUNT: u64 = 16;

const INITIAL_TEXT: &[u8] = b"CLIENT Alice: hello Bob, this is the first SafeMeet Olm-ML-KEM Session Binding-protected message";

/// Owner guard used by trust-store tests.
///
/// The library test-support trust store writes under `test_key_material/<owner>`.
/// This guard removes the owner directory and attempts to remove the root
/// `test_key_material/` directory when it is empty, so release-hygiene tests do
/// not fail after this integration target has run.
struct TestOwner {
    owner: String,
}

impl TestOwner {
    fn new(prefix: &str) -> Self {
        Self {
            owner: unique_name(prefix),
        }
    }

    fn as_str(&self) -> &str {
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
struct RuntimeDir {
    path: PathBuf,
}

impl RuntimeDir {
    fn new(prefix: &str) -> Self {
        let path = PathBuf::from("target")
            .join("e2ee-alice-bob-full-system-flow")
            .join(unique_name(prefix));

        fs::create_dir_all(&path).expect("runtime test directory must be creatable");

        Self { path }
    }

    fn replay_path(&self, owner: &str) -> PathBuf {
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

    format!("{prefix}-{}-{nanos}", std::process::id())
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
struct MockCiphertextOnlyServer {
    device_bundles: HashMap<(String, String), DevicePublicBundle>,
    pq_epoch_prekeys: HashMap<(String, String), VecDeque<PQEpochPreKeyPublic>>,
    olm_events: VecDeque<OlmMessage>,
    room_key_events: VecDeque<EncryptedRoomKeyForDevice>,
    room_message_events: VecDeque<RoomMessageEnvelope>,
}

impl MockCiphertextOnlyServer {
    fn new() -> Self {
        Self {
            device_bundles: HashMap::new(),
            pq_epoch_prekeys: HashMap::new(),
            olm_events: VecDeque::new(),
            room_key_events: VecDeque::new(),
            room_message_events: VecDeque::new(),
        }
    }

    fn publish_device_bundle(&mut self, bundle: DevicePublicBundle) {
        self.device_bundles
            .insert((bundle.user_id.clone(), bundle.device_id.clone()), bundle);
    }

    fn download_device_bundle(&self, user_id: &str, device_id: &str) -> Result<DevicePublicBundle> {
        self.device_bundles
            .get(&(user_id.to_owned(), device_id.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("server has no public bundle for {user_id} {device_id}"))
    }

    fn upload_pq_epoch_prekeys(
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

    fn claim_pq_epoch_prekeys(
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

    fn relay_olm_ciphertext(&mut self, event: OlmMessage) {
        // SERVER: opaque ciphertext relay only. The server does not decrypt and
        // does not know whether this is the initial SafeMeet Olm-ML-KEM Session Binding payload or a later
        // EC-PQ epoch ratchet message.
        self.olm_events.push_back(event);
    }

    fn pop_olm_ciphertext(&mut self) -> Result<OlmMessage> {
        self.olm_events
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server event queue is empty"))
    }

    fn relay_room_key(&mut self, event: EncryptedRoomKeyForDevice) {
        // SERVER: stores only encrypted room-key event. It never sees the
        // `RoomKeyPayload` plaintext or chain key.
        self.room_key_events.push_back(event);
    }

    fn pop_room_key(&mut self) -> Result<EncryptedRoomKeyForDevice> {
        self.room_key_events
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server room-key queue is empty"))
    }

    fn relay_room_message(&mut self, event: RoomMessageEnvelope) {
        // SERVER: stores only encrypted room-message envelope.
        self.room_message_events.push_back(event);
    }

    fn pop_room_message(&mut self) -> Result<RoomMessageEnvelope> {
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
struct TestRoomKeyTransport {
    pq_protected: bool,
}

impl TestRoomKeyTransport {
    fn pq() -> Self {
        Self { pq_protected: true }
    }

    fn non_pq() -> Self {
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

struct DevicePrivateMaterial {
    account: Account,
    bundle_pq_keypair: PQKeyPair,
    bundle: DevicePublicBundle,
}

fn create_device(user_id: &str, device_id: &str) -> Result<DevicePrivateMaterial> {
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

struct AliceBobWorld {
    _runtime: RuntimeDir,
    e2ee: ProductionE2eeContext,
    server: MockCiphertextOnlyServer,

    alice_session: Session,
    bob_session: Session,
    alice_triple: EcPqEpochRatchetState,
    bob_triple: EcPqEpochRatchetState,
    hybrid_session_id: String,

    bob_bundle: DevicePublicBundle,

    alice_replay: ReplayProtectionState,
    bob_replay: ReplayProtectionState,
}

impl AliceBobWorld {
    fn setup() -> Result<Self> {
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

        let alice_pq_state =
            GeneralSparsePQState::try_new(2, alice_claimed_bob_pq_prekeys, alice_private_pq_prekeys)?;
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

        assert_eq!(olm_mlkem_setup.hybrid_session_id, bob_open.hybrid_session_id);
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

    fn alice_encrypt_to_bob(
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

    fn bob_encrypt_to_alice(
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

    fn bob_receive_from_alice(&mut self, olm: &OlmMessage) -> Result<TransactionalDecryptResult> {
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

    fn alice_receive_from_bob(&mut self, olm: &OlmMessage) -> Result<TransactionalDecryptResult> {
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

fn expect_plaintext(result: TransactionalDecryptResult, expected: &[u8]) {
    match result {
        TransactionalDecryptResult::CommittedPlaintext(actual) => {
            assert_eq!(actual.as_slice(), expected);
        }
        TransactionalDecryptResult::Buffered => {
            panic!("expected committed plaintext, got Buffered");
        }
    }
}

fn expect_buffered(result: TransactionalDecryptResult) {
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

fn record_async_plaintext_or_buffered(
    result: TransactionalDecryptResult,
    allowed_plaintexts: &[&[u8]],
    observed_plaintexts: &mut Vec<Vec<u8>>,
) -> bool {
    match result {
        TransactionalDecryptResult::CommittedPlaintext(actual) => {
            assert!(
                allowed_plaintexts
                    .iter()
                    .any(|expected| *expected == actual.as_slice()),
                "unexpected async plaintext: {:?}",
                String::from_utf8_lossy(&actual)
            );
            observed_plaintexts.push(actual.as_slice().to_vec());
            false
        }
        TransactionalDecryptResult::Buffered => true,
    }
}

fn assert_observed_exactly_once(observed_plaintexts: &[Vec<u8>], expected: &[u8]) {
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

#[test]
fn alice_and_bob_create_keys_handshake_chat_async_room_and_replay_flow() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    // ----------------------------------------------------------------------
    // [BƯỚC 21/28 - CLIENT/SERVER]
    // Alice gửi message 1:1 bình thường sau handshake. Server relay ciphertext,
    // Bob decrypt transactional.
    // CASE 1 — CLIENT Alice sends a normal 1:1 message after initial SafeMeet Olm-ML-KEM Session Binding.
    // SERVER relays only ciphertext.
    // CLIENT Bob decrypts after replay/ratchet state commit.
    // ----------------------------------------------------------------------
    let alice_msg_1 = b"Alice normal message 1: ciphertext-only server relay";
    let (_env1, olm1) = world.alice_encrypt_to_bob(alice_msg_1)?;
    world.server.relay_olm_ciphertext(olm1.clone());
    let delivered1 = world.server.pop_olm_ciphertext()?;
    expect_plaintext(world.bob_receive_from_alice(&delivered1)?, alice_msg_1);

    // [BƯỚC 22/28 - ATTACKER]
    // Replay ciphertext 1:1 phải bị reject ở Olm/session layer hoặc E2EE replay layer.
    // ATTACKER: replay the exact same Olm ciphertext. Bob's Olm/session layer
    // or the E2EE replay layer must reject it. Either error is acceptable.
    assert!(world.bob_receive_from_alice(&delivered1).is_err());

    // ----------------------------------------------------------------------
    // [BƯỚC 23/28 - CLIENT BOB]
    // Bob reply lại Alice, xác nhận ratchet bidirectional hoạt động.
    // CASE 2 — CLIENT Bob replies to Alice using the same established hybrid
    // session. This verifies bidirectional ratchet usage.
    // ----------------------------------------------------------------------
    let bob_reply = b"Bob reply 1: I decrypted Alice's message and reply locally";
    let (_reply_env, bob_olm) = world.bob_encrypt_to_alice(bob_reply)?;
    world.server.relay_olm_ciphertext(bob_olm.clone());
    let delivered_reply = world.server.pop_olm_ciphertext()?;
    expect_plaintext(world.alice_receive_from_bob(&delivered_reply)?, bob_reply);

    // ----------------------------------------------------------------------
    // [BƯỚC 24/28 - SERVER/CLIENT]
    // Server giao message sai thứ tự. E2EE có thể decrypt ngay hoặc buffer.
    // UI/timeline layer sau này phải sắp xếp theo server_pos/room timeline,
    // không hiển thị theo thứ tự packet đến.
    // CASE 3 — asynchronous delivery / out-of-order messages.
    // Alice sends messages 2, 3, 4. SERVER deliberately delivers message 4
    // before message 3 and 2. Depending on the current ratchet/PQ epoch state,
    // the E2EE core may either:
    //   A) decrypt message 4 immediately using available skipped/future state, or
    //   B) buffer message 4 and expose it only after the missing opener arrives.
    // Both outcomes are secure. What must never happen is plaintext exposure
    // without authentication, replay recording before decrypt, or panic.
    // ----------------------------------------------------------------------
    let alice_msg_2 = b"Alice message 2: async delivery, may arrive late";
    let alice_msg_3 = b"Alice message 3: async delivery, middle message";
    let alice_msg_4 = b"Alice message 4: delivered first by server";

    let (_env2, olm2) = world.alice_encrypt_to_bob(alice_msg_2)?;
    let (_env3, olm3) = world.alice_encrypt_to_bob(alice_msg_3)?;
    let (_env4, olm4) = world.alice_encrypt_to_bob(alice_msg_4)?;

    // SERVER: deliver messages in reverse order. CLIENT Bob may decrypt some
    // immediately and buffer others depending on the exact ratchet/PQ epoch
    // relationship. The production invariant is not a fixed buffering pattern;
    // it is that every exposed plaintext is authenticated, committed, and
    // observed exactly once after all required state arrives.
    let allowed_async_plaintexts: &[&[u8]] = &[alice_msg_2, alice_msg_3, alice_msg_4];
    let mut observed_async_plaintexts: Vec<Vec<u8>> = Vec::new();

    let msg4_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm4)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );

    let msg3_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm3)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );

    let msg2_buffered = record_async_plaintext_or_buffered(
        world.bob_receive_from_alice(&olm2)?,
        allowed_async_plaintexts,
        &mut observed_async_plaintexts,
    );

    // CLIENT Bob: once the missing opener/state has arrived, retry pending
    // messages. If nothing was buffered, this returns an empty list. If some
    // messages were buffered, they must now become committed plaintexts.
    if msg4_buffered || msg3_buffered || msg2_buffered {
        let mut pending_tx = InMemoryE2eeStateTransaction::new();
        let pending = world.e2ee.try_decrypt_pending_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut pending_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
        )?;
        for plaintext in pending {
            assert!(
                allowed_async_plaintexts
                    .iter()
                    .any(|expected| *expected == plaintext.as_slice()),
                "unexpected pending plaintext: {:?}",
                String::from_utf8_lossy(&plaintext)
            );
            observed_async_plaintexts.push(plaintext.as_slice().to_vec());
        }
    }

    assert_observed_exactly_once(&observed_async_plaintexts, alice_msg_2);
    assert_observed_exactly_once(&observed_async_plaintexts, alice_msg_3);
    assert_observed_exactly_once(&observed_async_plaintexts, alice_msg_4);

    // ----------------------------------------------------------------------
    // [BƯỚC 25/28 - CLIENT ALICE/BOB]
    // Room-key distribution: Alice chỉ share room key cho Bob nếu trust state đủ
    // điều kiện và transport là PQ-protected.
    // CASE 4 — group/room key distribution and room-message encryption.
    // SERVER can route room membership metadata and relay encrypted events, but
    // CLIENT Alice decides whether Bob is eligible to receive the room key.
    // ----------------------------------------------------------------------
    let trust_owner = TestOwner::new("full-flow-room-trust");
    let mut trust_store = TrustStore::load(trust_owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);

    trust_store.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
    trust_store.mark_expected_device_verified(expected_bob)?;

    let mut room_outbound = RoomOutboundSession::new(
        "!alice-bob-room:example.org",
        ALICE_USER_ID,
        ALICE_DEVICE_ID,
    );
    let room_key = room_outbound.room_key_payload();
    let context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        1,    // room_epoch attached to this share
        1,    // current_room_epoch known by the client
        7,    // member/device epoch attached to this share
        7,    // current member/device epoch known by the client
        true, // Bob is currently a member
    );

    let mut pq_room_key_transport = TestRoomKeyTransport::pq();
    let encrypted_room_key = world.e2ee.seal_room_key_for_room_epoch(
        &trust_store,
        RoomKeySharingPolicy::RequireVerified,
        &mut pq_room_key_transport,
        &room_key,
        expected_bob,
        &context,
    )?;

    // SERVER: relay encrypted room-key event only.
    world
        .server
        .relay_room_key(encrypted_room_key.encrypted.clone());
    let encrypted_room_key_for_bob = world.server.pop_room_key()?;

    // [BƯỚC 26/28 - ATTACKER]
    // Sai recipient không được mở room key; replay/tamper/non-PQ transport cũng bị reject.
    // ATTACKER: wrong recipient cannot open Bob's encrypted room-key event.
    let mut pq_room_key_transport = TestRoomKeyTransport::pq();
    assert!(world
        .e2ee
        .open_room_key_from_device(
            &mut pq_room_key_transport,
            &encrypted_room_key_for_bob,
            "@carol:example.org",
            "CAROL_PHONE",
        )
        .is_err());

    // CLIENT Bob opens the room key locally and obtains a RoomInboundSession.
    let mut pq_room_key_transport = TestRoomKeyTransport::pq();
    let mut bob_room_inbound = world.e2ee.open_room_key_from_device(
        &mut pq_room_key_transport,
        &encrypted_room_key_for_bob,
        BOB_USER_ID,
        BOB_DEVICE_ID,
    )?;

    // CLIENT Alice encrypts three room messages. SERVER relays ciphertext
    // envelopes only. Bob receives them out of order to exercise skipped keys.
    let room_msg_0 = room_outbound.encrypt_next(b"room message 0")?;
    let room_msg_1 = room_outbound.encrypt_next(b"room message 1")?;
    let room_msg_2 = room_outbound.encrypt_next(b"room message 2 arrives first")?;

    world.server.relay_room_message(room_msg_2.clone());
    let delivered_room_2 = world.server.pop_room_message()?;
    assert_eq!(
        bob_room_inbound.decrypt(&delivered_room_2)?.as_slice(),
        b"room message 2 arrives first"
    );

    assert_eq!(
        bob_room_inbound.decrypt(&room_msg_0)?.as_slice(),
        b"room message 0"
    );
    assert_eq!(
        bob_room_inbound.decrypt(&room_msg_1)?.as_slice(),
        b"room message 1"
    );

    // ATTACKER: replaying an already-decrypted room message index is rejected.
    assert!(bob_room_inbound.decrypt(&room_msg_1).is_err());

    // ATTACKER: tampering with room ciphertext is rejected by AEAD.
    let mut tampered_room = room_outbound.encrypt_next(b"room message tamper target")?;
    tampered_room.aead_ciphertext[0] ^= 0x55;
    assert!(bob_room_inbound.decrypt(&tampered_room).is_err());

    // ATTACKER: non-PQ room-key transport is rejected before sealing.
    let mut non_pq_transport = TestRoomKeyTransport::non_pq();
    assert!(world
        .e2ee
        .seal_room_key_for_room_epoch(
            &trust_store,
            RoomKeySharingPolicy::RequireVerified,
            &mut non_pq_transport,
            &room_key,
            expected_bob,
            &context,
        )
        .is_err());

    Ok(())
}

#[test]
fn server_key_substitution_tofu_replacement_and_revoked_device_attacks_are_rejected() -> Result<()>
{
    // ----------------------------------------------------------------------
    // [BƯỚC 27/28 - ATTACKER/SERVER]
    // Server key substitution: server trả Mallory bundle khi Alice hỏi Bob.
    // ExpectedDeviceIdentity phải reject trước khi tạo session.
    // CASE 5 — SERVER ATTACK: returns Mallory's valid bundle when Alice asked
    // for Bob's device. Production setup uses ExpectedDeviceIdentity, so the
    // mismatch is rejected before a session is created.
    // ----------------------------------------------------------------------
    let e2ee = ProductionE2eeContext::new();
    let alice = create_device(ALICE_USER_ID, ALICE_DEVICE_ID)?;
    let bob = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;
    let mallory = create_device(MALLORY_USER_ID, MALLORY_DEVICE_ID)?;

    let mut alice_session = alice.account.create_outbound_session(
        SessionConfig::version_1(),
        bob.bundle.curve25519_key,
        bob.bundle.one_time_key,
    )?;
    let classical_session_id = alice_session.session_id();

    assert!(e2ee
        .create_outbound_olm_mlkem_setup(
            &classical_session_id,
            ExpectedDeviceIdentity::new(ALICE_USER_ID, ALICE_DEVICE_ID),
            &alice.bundle,
            ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID),
            &mallory.bundle,
        )
        .is_err());

    // ----------------------------------------------------------------------
    // CASE 6 — TOFU replacement attack: server first shows a Bob bundle, then
    // later swaps in a different valid Bob bundle for the same user/device.
    // The local TrustStore rejects the replacement.
    // ----------------------------------------------------------------------
    let owner = TestOwner::new("tofu-replacement");
    let mut trust_store = TrustStore::load(owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER_ID, BOB_DEVICE_ID);
    let bob_replacement = create_device(BOB_USER_ID, BOB_DEVICE_ID)?;

    trust_store.observe_unverified_expected_bundle(expected_bob, &bob.bundle)?;
    assert!(trust_store
        .observe_unverified_expected_bundle(expected_bob, &bob_replacement.bundle)
        .is_err());
    assert!(trust_store
        .verify_or_pin_expected_bundle(expected_bob, &bob_replacement.bundle)
        .is_err());

    // ----------------------------------------------------------------------
    // CASE 7 — terminal negative device states. Even a valid bundle must not
    // cause a blocked/revoked/removed device to receive room keys.
    // ----------------------------------------------------------------------
    let terminal_cases = [
        VerificationState::Blocked,
        VerificationState::Revoked,
        VerificationState::Removed,
    ];

    for state in terminal_cases {
        let owner = TestOwner::new("terminal-device-state");
        let mut store = TrustStore::load(owner.as_str())?;
        store.verify_or_pin_expected_bundle(expected_bob, &bob.bundle)?;

        match state {
            VerificationState::Blocked => store.block_expected_device(expected_bob)?,
            VerificationState::Revoked => store.revoke_expected_device(expected_bob)?,
            VerificationState::Removed => store.remove_expected_device(expected_bob)?,
            _ => unreachable!("test only covers terminal negative states"),
        }

        assert_eq!(store.verification_state_for(expected_bob)?, state);
        assert!(store
            .ensure_expected_device_can_receive_room_key(expected_bob)
            .is_err());
        assert!(store
            .verify_or_pin_expected_bundle(expected_bob, &bob.bundle)
            .is_err());
    }

    // Keep variable live enough to avoid accidental optimization assumptions in
    // the walkthrough comments.
    let _ = &mut alice_session;

    Ok(())
}

#[test]
fn tampered_sparse_triple_ciphertext_and_commit_failure_are_rejected() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    // ----------------------------------------------------------------------
    // [BƯỚC 28/28 - ATTACKER/STORAGE]
    // Tamper EC-PQ epoch ratchet ciphertext và commit failure: không được trả plaintext.
    // CASE 8 — ATTACKER tampers with the inner EcPqEpochEnvelope
    // after classical transport decryption. AEAD authentication must fail and
    // no plaintext is returned.
    // ----------------------------------------------------------------------
    let mut envelope_bytes = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"tamper target")?;
    let last = envelope_bytes
        .last_mut()
        .expect("canonical frame should not be empty");
    *last ^= 0x01;

    let mut tx = InMemoryE2eeStateTransaction::new();
    assert!(world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
            &envelope_bytes,
        )
        .is_err());

    // ----------------------------------------------------------------------
    // CASE 9 — storage transaction failure. The production wrapper returns an
    // error instead of delivering plaintext when the caller-supplied E2EE state
    // transaction fails to commit.
    // ----------------------------------------------------------------------
    let envelope_bytes = world
        .alice_triple
        .encrypt_next(&world.hybrid_session_id, b"commit failure target")?;
    let mut failing_tx = InMemoryE2eeStateTransaction::new_failing_commit();

    assert!(world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut world.bob_triple,
            &mut world.bob_replay,
            &mut failing_tx,
            BOB_USER_ID,
            BOB_DEVICE_ID,
            ALICE_DEVICE_ID,
            &world.hybrid_session_id,
            &envelope_bytes,
        )
        .is_err());

    Ok(())
}
