//! Flow 2 - Alice establishes a hybrid E2EE session with Bob
//! Run: cargo run --example flow_2 --no-default-features --features production
//!
//! This version deliberately expands F2-01 .. F2-18 one by one so that
//! developers can inspect the intermediate state/result of every step.

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use std::num::NonZeroU64;

use anyhow::{bail, Result};
use safe_e2ee_core::{
    device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity},
    e2ee_state_transaction::InMemoryE2eeStateTransaction,
    ec_message_ratchet::{ECKeyPair, ECMessageRatchetState},
    ec_pq_epoch_ratchet::EcPqEpochRatchetState,
    general_sparse_pq::GeneralSparsePQState,
    pq_epoch_transport::{ExpectedPQEpochBatchIdentity, SignedPQEpochKeyBatch},
    production::ProductionE2eeContext,
    replay_protection::ReplayProtectionState,
    trust_store::TrustStore,
};

use support::*;
use vodozemac::olm::{OlmMessage, SessionConfig};

// ============================================================================
// HELPER CHỈ DÙNG ĐỂ HIỂN THỊ GIẢI THÍCH.
// KHÔNG THAM GIA VÀO THUẬT TOÁN E2EE.
// ============================================================================
fn explain_step(
    step_id: &str,
    input: &str,
    input_meaning: &str,
    output: &str,
    output_meaning: &str,
    correct_when: &str,
    wrong_when: &str,
) {
    println!();
    println!("======================================================================");
    println!("[STEP CONTRACT] {step_id}");
    println!("----------------------------------------------------------------------");
    println!("[INPUT]");
    println!("  {input}");
    println!();
    println!("[INPUT LÀ GÌ?]");
    println!("  {input_meaning}");
    println!();
    println!("[OUTPUT]");
    println!("  {output}");
    println!();
    println!("[OUTPUT LÀ GÌ?]");
    println!("  {output_meaning}");
    println!();
    println!("[ĐÚNG KHI]");
    println!("  {correct_when}");
    println!();
    println!("[SAI KHI]");
    println!("  {wrong_when}");
    println!("======================================================================");
    println!();
}

fn main() -> Result<()> {
    banner(2, "Alice thiết lập hybrid E2EE session với Bob");

    let now = now_unix();
    let e2ee = ProductionE2eeContext::new();

    // ---------------------------------------------------------------------
    // PRECONDITION: Flow 1 has already completed for Alice and Bob.
    // ---------------------------------------------------------------------

    explain_step(
        "PRECONDITION",
        "Alice device state, Bob device state và mock Server.",
        "Đây là trạng thái được tạo ở Flow 1: mỗi device có Olm account, \
         ML-DSA identity, ML-KEM key, PQ private store, DevicePublicBundle \
         và signed PQ batch. Server chỉ giữ public bundle và public PQ batch.",
        "Alice/Bob device state + public material đã có trên Server.",
        "Flow 2 không bắt đầu từ việc sinh identity key mới. Nó sử dụng kết quả \
         của Flow 1 để Alice có thể tìm và xác minh Bob.",
        "Alice và Bob đều được create_device() thành công; Server nhận bundle \
         và PQ batch của cả hai.",
        "Thiếu device state, bundle hoặc PQ batch thì Flow 2 không có đủ đầu vào \
         để thiết lập session.",
    );

    step(
        "PRECONDITION",
        "Tạo trạng thái Flow 1 cho Alice/Bob và publish public material lên mock Server",
    );

    let runtime = DemoRuntimeDir::new("flow2-explicit")?;

    let alice_trust_owner = DemoOwner::new("flow2-alice-trust");
    let bob_trust_owner = DemoOwner::new("flow2-bob-trust");

    let mut alice_trust = TrustStore::load(alice_trust_owner.as_str())?;
    let mut bob_trust = TrustStore::load(bob_trust_owner.as_str())?;

    let mut server = DemoServer::new();

    let alice = create_device(ALICE_USER, ALICE_DEVICE, 10_000, now)?;

    let mut bob = create_device(BOB_USER, BOB_DEVICE, 20_000, now)?;

    server.put_bundle(&alice.bundle)?;
    server.put_bundle(&bob.bundle)?;

    server.publish_pq_batch(&alice.pq_batch)?;
    server.publish_pq_batch(&bob.pq_batch)?;

    println!(
        "[CHECK] server Alice devices = {:?}",
        server.list_devices(ALICE_USER)
    );

    println!(
        "[CHECK] server Bob devices   = {:?}",
        server.list_devices(BOB_USER)
    );

    pass("Flow 1 precondition ready: bundles + signed PQ batches are on mock Server");

    // =====================================================================
    // F2-01 - Fetch Bob bundle
    // =====================================================================

    explain_step(
        "F2-01",
        "BOB_USER, BOB_DEVICE và DevicePublicBundle bytes đang lưu trên Server.",
        "BOB_USER và BOB_DEVICE đến từ Chat Application: Alice đang muốn nói chuyện \
         với user Bob trên device cụ thể. Server dùng cặp này để lookup public bundle.",
        "bob_bundle_bytes và bob_bundle.",
        "bob_bundle_bytes là dữ liệu canonical nhận từ Server. bob_bundle là \
         DevicePublicBundle đã parse thành cấu trúc Rust để các bước sau kiểm tra.",
        "Server có bundle cho đúng user/device và canonical bytes parse thành công.",
        "Không tìm thấy bundle, bytes bị hỏng hoặc không parse được canonical frame \
         => trả Err và không tiếp tục.",
    );

    step("F2-01", "Alice lấy Bob DevicePublicBundle từ Server");

    let bob_bundle_bytes = server.get_bundle(BOB_USER, BOB_DEVICE)?;

    show_blob("Bob bundle bytes fetched from Server", &bob_bundle_bytes);

    let bob_bundle = DevicePublicBundle::from_canonical_frame_bytes(&bob_bundle_bytes)?;

    show_public_bundle("Bob bundle parsed", &bob_bundle);

    pass("F2-01: Alice fetch + parse được canonical DevicePublicBundle của Bob");

    // Alice's own bundle is also needed later for hybrid identity binding.
    let alice_bundle_bytes = server.get_bundle(ALICE_USER, ALICE_DEVICE)?;

    let alice_bundle = DevicePublicBundle::from_canonical_frame_bytes(&alice_bundle_bytes)?;

    // =====================================================================
    // F2-02 - ExpectedDeviceIdentity + verify_expected
    // =====================================================================

    explain_step(
        "F2-02",
        "bob_bundle từ F2-01 và ExpectedDeviceIdentity của Alice/Bob.",
        "ExpectedDeviceIdentity là user_id + device_id mà Chat Application mong đợi. \
         Nó không lấy từ bundle để tránh tin mù dữ liệu Server trả về.",
        "Bundle đã qua verify_expected.",
        "Nếu hàm trả Ok(()), bundle có identity/binding/signature phù hợp với \
         user/device mà application yêu cầu.",
        "bob_bundle.verify_expected(expected_bob) và \
         alice_bundle.verify_expected(expected_alice) đều trả Ok.",
        "Sai user_id, sai device_id, chữ ký không hợp lệ hoặc binding public-key sai \
         => Err; thiết lập session phải dừng.",
    );

    step(
        "F2-02",
        "Alice kiểm tra Bob bundle theo ExpectedDeviceIdentity",
    );

    let expected_alice = ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE);

    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER, BOB_DEVICE);

    println!("[CHECK] expected Bob user   = {BOB_USER}");

    println!("[CHECK] expected Bob device = {BOB_DEVICE}");

    bob_bundle.verify_expected(expected_bob)?;

    alice_bundle.verify_expected(expected_alice)?;

    pass("F2-02: user_id/device_id/signature/PQ binding của Bob bundle hợp lệ");

    // =====================================================================
    // F2-03 - Trust / pin identity
    // =====================================================================

    explain_step(
        "F2-03",
        "expected_bob + bob_bundle đã verify ở F2-02 + Alice TrustStore.",
        "F2-02 chỉ chứng minh bundle tự nhất quán và đúng user/device mong đợi. \
         F2-03 quyết định Alice có chấp nhận identity key cụ thể này của Bob hay không.",
        "Trust record của Bob trong Alice TrustStore.",
        "TrustStore lưu fingerprint/identity của Bob để các lần sau phát hiện \
         nếu cùng user/device nhưng key bị thay thế.",
        "verify_or_pin_expected_bundle() trả Ok và verification_state_for() đọc \
         lại được trust state tương ứng.",
        "Cùng user/device đã được pin nhưng xuất hiện identity khác, device bị block/revoke \
         hoặc policy trust không cho phép => Err/fail closed.",
    );

    step("F2-03", "Alice pin/verify trust state của Bob");

    alice_trust.verify_or_pin_expected_bundle(expected_bob, &bob_bundle)?;

    // Symmetric trust is kept in the runnable demo so Bob also has a local
    // trust record for Alice. The Alice->Bob setup requirement is the line above.
    bob_trust.verify_or_pin_expected_bundle(expected_alice, &alice_bundle)?;

    println!(
        "[CHECK] Alice trust state for Bob = {:?}",
        alice_trust.verification_state_for(expected_bob,)?
    );

    pass("F2-03: Bob identity được pin locally; unexpected replacement sẽ fail closed");

    // =====================================================================
    // F2-04 - Atomic PQ claim
    // =====================================================================

    explain_step(
        "F2-04",
        "BOB_USER, BOB_DEVICE và signed PQ batch đang nằm trong Server queue.",
        "Alice cần lấy PQ public prekeys của Bob. Claim phải atomic để cùng material \
         không bị cấp đồng thời nhiều lần trái policy.",
        "bob_claimed_batch_bytes. Demo cũng claim alice_claimed_batch_bytes \
         để khởi tạo Bob ratchet đối xứng.",
        "Đây vẫn chỉ là signed public PQ material nhận từ Server. Nó CHƯA được tin cậy \
         cho đến khi F2-05 kiểm tra chữ ký, generation và thời hạn.",
        "claim_pq_batch() trả Some(bytes). Batch được lấy khỏi queue theo semantics \
         của DemoServer.",
        "Server trả None vì hết PQ key, claim lỗi hoặc tái cấp material trái policy. \
         Không được silent fallback sang classical-only.",
    );

    step(
        "F2-04",
        "Alice atomic-claim signed PQ batch của Bob từ Server",
    );

    let bob_claimed_batch_bytes = server
        .claim_pq_batch(BOB_USER, BOB_DEVICE)?
        .ok_or_else(|| anyhow::anyhow!("Bob PQ batch exhausted"))?;

    show_blob("claimed Bob signed PQ batch", &bob_claimed_batch_bytes);

    // The demo also claims Alice's batch so Bob's EC-PQ state can be initialized
    // symmetrically for the first transactional receive and later bidirectional use.
    let alice_claimed_batch_bytes = server
        .claim_pq_batch(ALICE_USER, ALICE_DEVICE)?
        .ok_or_else(|| anyhow::anyhow!("Alice PQ batch exhausted"))?;

    println!(
        "[CHECK] Bob PQ claim removed from server queue \
         (single-process atomic pop)"
    );

    pass("F2-04: PQ claim completed atomically in DemoServer");

    // =====================================================================
    // F2-05 - Verify signed PQ batch
    // =====================================================================

    explain_step(
        "F2-05",
        "bob_claimed_batch_bytes/alice_claimed_batch_bytes từ F2-04; \
         Ed25519 + ML-DSA public keys từ verified bundle F2-02; now; minimum generation.",
        "Claimed batch chỉ là dữ liệu Server giao. F2-05 kiểm tra rằng PQ prekeys \
         thực sự được đúng device ký, còn hiệu lực và không rollback generation.",
        "bob_batch, alice_batch, bob_verified_prekeys và alice_verified_prekeys.",
        "bob_verified_prekeys là các PQ public prekeys của Bob đã được xác minh; \
         chúng sẽ được đưa vào Alice ratchet ở F2-08. Alice prekeys dùng tương tự cho Bob.",
        "Canonical batch parse được; identity đúng; Ed25519 và ML-DSA signer đúng; \
         thời gian hợp lệ; generation >= minimum_generation.",
        "Batch hết hạn, signer mismatch, wrong user/device, malformed bytes hoặc \
         generation rollback => verified_prekeys() trả Err; không install vào ratchet.",
    );

    step(
        "F2-05",
        "Verify signed PQ batch + generation/lifetime/signers",
    );

    let bob_batch = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&bob_claimed_batch_bytes)?;

    let alice_batch =
        SignedPQEpochKeyBatch::from_canonical_frame_bytes(&alice_claimed_batch_bytes)?;

    let bob_verified_prekeys = bob_batch.verified_prekeys(
        ExpectedPQEpochBatchIdentity::new(BOB_USER, BOB_DEVICE),
        bob_bundle.ed25519_key,
        &bob_bundle.mldsa_identity_public_key_bytes,
        now,
        1,
    )?;

    let alice_verified_prekeys = alice_batch.verified_prekeys(
        ExpectedPQEpochBatchIdentity::new(ALICE_USER, ALICE_DEVICE),
        alice_bundle.ed25519_key,
        &alice_bundle.mldsa_identity_public_key_bytes,
        now,
        1,
    )?;

    println!(
        "[CHECK] Bob verified PQ prekeys   = {} generation={}",
        bob_verified_prekeys.len(),
        bob_batch.generation
    );

    println!(
        "[CHECK] Alice verified PQ prekeys = {} generation={}",
        alice_verified_prekeys.len(),
        alice_batch.generation
    );

    pass("F2-05: signed PQ batches verified before use");

    // =====================================================================
    // F2-06 - Create classical Olm outbound session
    // =====================================================================

    explain_step(
        "F2-06",
        "Alice Olm Account từ Flow 1; bob_bundle.curve25519_key và \
         bob_bundle.one_time_key từ verified Bob bundle F2-02.",
        "Curve25519 identity key xác định classical identity của Bob; one-time key \
         dùng để bootstrap Olm session ban đầu.",
        "alice_session và classical_session_id.",
        "alice_session là Olm session phía Alice. classical_session_id là định danh \
         classical session và sẽ được bind vào hybrid setup ở F2-07.",
        "create_outbound_session() trả Session hợp lệ và có session_id.",
        "Bob classical key/OTK sai, không hợp lệ hoặc session creation lỗi => Err; \
         không tạo hybrid setup.",
    );

    step("F2-06", "Alice tạo Olm outbound session tới Bob");

    let mut alice_session = alice.account.create_outbound_session(
        SessionConfig::version_1(),
        bob_bundle.curve25519_key,
        bob_bundle.one_time_key,
    )?;

    let classical_session_id = alice_session.session_id();

    println!("[CHECK] Alice Olm classical_session_id = {classical_session_id}");

    pass("F2-06: classical Olm outbound session created");

    // =====================================================================
    // F2-07 - Create SafeMeet Olm-ML-KEM hybrid setup
    // =====================================================================

    explain_step(
        "F2-07",
        "classical_session_id từ F2-06; expected identities từ F2-02; \
         alice_bundle và bob_bundle đã verify.",
        "SafeMeet dùng classical session context cùng Bob ML-KEM public key trong bundle \
         để tạo binding hybrid. Developer không tự lấy PQ shared secret ra ngoài.",
        "hybrid_setup và hybrid_setup.hybrid_session_id.",
        "hybrid_setup giữ dữ liệu cần cho initial hybrid payload. hybrid_session_id \
         là ID của hybrid session, khác classical Olm session ID.",
        "create_outbound_olm_mlkem_setup() thành công và hybrid_session_id khác \
         classical_session_id.",
        "Identity/bundle mismatch, ML-KEM public key không hợp lệ hoặc hybrid setup lỗi \
         => Err. Nếu hai ID bằng nhau thì demo cũng coi là invariant failure.",
    );

    step("F2-07", "Alice tạo SafeMeet Olm-ML-KEM hybrid setup");

    let hybrid_setup = e2ee.create_outbound_olm_mlkem_setup(
        &classical_session_id,
        expected_alice,
        &alice_bundle,
        expected_bob,
        &bob_bundle,
    )?;

    println!(
        "[CHECK] hybrid_session_id = {}",
        hybrid_setup.hybrid_session_id
    );

    if hybrid_setup.hybrid_session_id == classical_session_id {
        bail!(
            "hybrid_session_id must be distinct \
             from classical Olm session id"
        );
    }

    pass(
        "F2-07: hybrid binding created and hybrid_session_id \
         is distinct from Olm session id",
    );

    // =====================================================================
    // F2-08 - Initialize EC-PQ ratchet at both endpoints
    // =====================================================================

    explain_step(
        "F2-08",
        "Bob/Alice signed batches đã verify ở F2-05; local PQ private stores từ Flow 1; \
         EC keypair mới của Alice và Bob; PQ_EPOCH_SIZE.",
        "Mỗi endpoint cần own EC private state, peer EC public key, verified peer PQ prekeys \
         và own PQ private store để tạo EC-PQ ratchet.",
        "alice_ratchet và bob_ratchet.",
        "Hai ratchet là state dùng để derive/consume per-message keys. Alice ratchet có \
         Bob peer PQ inventory; Bob ratchet có Alice peer PQ inventory.",
        "Peer prekeys install thành công và số lượng installed bằng số verified prekeys; \
         epoch size khác 0; EcPqEpochRatchetState tạo được.",
        "Install signer/generation/lifecycle check fail, inventory mismatch, epoch size = 0 \
         hoặc local PQ state không hợp lệ => không được sử dụng ratchet.",
    );

    step("F2-08", "Khởi tạo EC-PQ ratchet cho Alice và Bob");

    let alice_ec_key = ECKeyPair::new();

    let bob_ec_key = ECKeyPair::new();

    let alice_ec_public = alice_ec_key.public_key_bytes();

    let bob_ec_public = bob_ec_key.public_key_bytes();

    let alice_ec = ECMessageRatchetState::new(alice_ec_key, bob_ec_public);

    let bob_ec = ECMessageRatchetState::new(bob_ec_key, alice_ec_public);

    let mut alice_pq = GeneralSparsePQState::new_production(
        NonZeroU64::new(PQ_EPOCH_SIZE).expect("PQ_EPOCH_SIZE must be non-zero"),
        Vec::new(),
        alice.pq_store,
    );

    let mut bob_pq = GeneralSparsePQState::new_production(
        NonZeroU64::new(PQ_EPOCH_SIZE).expect("PQ_EPOCH_SIZE must be non-zero"),
        Vec::new(),
        bob.pq_store,
    );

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

    println!(
        "[CHECK] installed Bob peer PQ prekeys into Alice ratchet = \
         {installed_for_alice}"
    );

    println!(
        "[CHECK] installed Alice peer PQ prekeys into Bob ratchet = \
         {installed_for_bob}"
    );

    if installed_for_alice != bob_verified_prekeys.len() {
        bail!("Alice installed PQ prekey count mismatch");
    }

    if installed_for_bob != alice_verified_prekeys.len() {
        bail!("Bob installed PQ prekey count mismatch");
    }

    let mut alice_ratchet = EcPqEpochRatchetState::new(alice_ec, alice_pq);

    let mut bob_ratchet = EcPqEpochRatchetState::new(bob_ec, bob_pq);

    pass(
        "F2-08: both endpoints have EC-PQ ratchet state \
         with verified peer PQ inventory",
    );

    // =====================================================================
    // F2-09 - Prepare + durable stage + commit first inner message
    // =====================================================================

    explain_step(
        "F2-09",
        "alice_ratchet từ F2-08; hybrid_session_id từ F2-07; INITIAL_TEXT \
         là plaintext do Chat Application muốn gửi.",
        "Ratchet state cung cấp per-message crypto state. hybrid_session_id bind message \
         với đúng hybrid session. INITIAL_TEXT là dữ liệu ứng dụng.",
        "prepared và initial_inner; sau commit alice_ratchet được advance.",
        "prepared chứa tentative send state. initial_inner là canonical EC-PQ encrypted \
         envelope. Journal phải stage message trước khi ratchet commit.",
        "prepare thành công; initial_inner được stage; sau đó \
         commit_ec_pq_epoch_message() thành công.",
        "Prepare lỗi, durable stage không thành công, prepared send stale hoặc ratchet state \
         đã thay đổi trước commit => không publish ciphertext.",
    );

    step(
        "F2-09",
        "Prepare + durable-stage + commit first EC-PQ inner message",
    );

    let mut prepared = e2ee.prepare_ec_pq_epoch_message(
        &alice_ratchet,
        &hybrid_setup.hybrid_session_id,
        INITIAL_TEXT,
    )?;

    let initial_inner = prepared.envelope_bytes().to_vec();

    show_blob("first EC-PQ inner envelope", &initial_inner);

    let mut initial_journal = DemoOutboundJournal::default();

    initial_journal.stage(&initial_inner);

    println!(
        "[CHECK] durable-demo staged records = {}",
        initial_journal.len()
    );

    e2ee.commit_ec_pq_epoch_message(&mut alice_ratchet, &mut prepared)?;

    pass("F2-09: first inner message staged before ratchet commit");

    // =====================================================================
    // F2-10 - Seal initial hybrid payload
    // =====================================================================

    explain_step(
        "F2-10",
        "hybrid_setup từ F2-07; classical_session_id từ F2-06; verified Alice/Bob \
         identities và bundles; initial_inner từ F2-09.",
        "initial_inner đã được EC-PQ encrypt. F2-10 bọc nó thêm trong initial \
         Olm-ML-KEM hybrid envelope với identity/session context.",
        "initial_hybrid.",
        "initial_hybrid là canonical encrypted HybridEnvelope bytes. Đây là plaintext \
         đối với outer Olm layer ở F2-11 nhưng bản thân nó đã được hybrid bảo vệ.",
        "seal_initial_payload() thành công với đúng setup, session ID, identities, bundles \
         và inner bytes.",
        "Sai identity, sai classical session context, bundle mismatch hoặc hybrid AEAD \
         failure => Err; không gửi outer Olm.",
    );

    step("F2-10", "Seal initial hybrid payload");

    let initial_hybrid = e2ee.seal_initial_payload(
        &hybrid_setup,
        &classical_session_id,
        expected_alice,
        &alice_bundle,
        expected_bob,
        &bob_bundle,
        &initial_inner,
    )?;

    show_blob("sealed initial hybrid payload", &initial_hybrid);

    pass(
        "F2-10: initial EC-PQ inner message is sealed inside \
         hybrid Olm-ML-KEM payload",
    );

    // =====================================================================
    // F2-11 - Outer Olm encrypt + relay
    // =====================================================================

    explain_step(
        "F2-11",
        "alice_session từ F2-06 và initial_hybrid từ F2-10.",
        "Olm session là classical transport layer. initial_hybrid là payload đã được \
         SafeMeet hybrid layer bảo vệ trước khi đưa vào Olm.",
        "initial_outer = OlmMessage và opaque message được đưa vào Server queue.",
        "Server chỉ nhìn thấy Olm ciphertext. Initial outbound message dự kiến là PreKey \
         vì Bob chưa có inbound Olm session.",
        "alice_session.encrypt() thành công và Server chỉ nhận opaque OlmMessage.",
        "Olm encryption fail hoặc relay fail => không regenerate crypto state tùy tiện; \
         host phải retry theo durable outbound policy.",
    );

    step("F2-11", "Outer Olm encrypt + relay qua Server");

    let initial_outer = alice_session.encrypt(&initial_hybrid)?;

    match &initial_outer {
        OlmMessage::PreKey(_) => {
            println!("[CHECK] initial outer Olm message type = PreKey");
        }

        OlmMessage::Normal(_) => {
            println!("[CHECK] initial outer Olm message type = Normal");
        }
    }

    server.relay_olm(initial_outer);

    pass("F2-11: Server received only opaque Olm ciphertext");

    // =====================================================================
    // F2-12 - Bob creates inbound Olm session
    // =====================================================================

    explain_step(
        "F2-12",
        "OlmMessage từ F2-11; Bob Olm Account từ Flow 1; \
         Alice Curve25519 public key từ verified alice_bundle.",
        "Bob cần outer PreKey message và Alice classical identity để tạo inbound \
         Olm session tương ứng với Alice outbound session.",
        "bob_session và received_hybrid_bytes.",
        "bob_session là classical inbound session phía Bob. received_hybrid_bytes \
         là plaintext của outer Olm layer, tức phải chính là initial_hybrid từ F2-10.",
        "Server trả PreKey message; create_inbound_session() thành công; \
         Bob session_id bằng Alice classical_session_id.",
        "Message là Normal thay vì PreKey, wrong Alice Curve25519 key, ciphertext bị sửa \
         hoặc Olm account không mở được => Err.",
    );

    step("F2-12", "Bob nhận outer message và tạo inbound Olm session");

    let from_server = server.pop_olm()?;

    let prekey_message = match from_server {
        OlmMessage::PreKey(message) => message,

        OlmMessage::Normal(_) => {
            bail!("initial Olm message is not a PreKey message");
        }
    };

    let inbound = bob.account.create_inbound_session(
        SessionConfig::version_1(),
        alice_bundle.curve25519_key,
        &prekey_message,
    )?;

    let bob_session = inbound.session;

    let received_hybrid_bytes = inbound.plaintext;

    println!("[CHECK] Bob Olm session id = {}", bob_session.session_id());

    show_blob(
        "Bob outer-Olm decrypted hybrid bytes",
        &received_hybrid_bytes,
    );

    if bob_session.session_id() != classical_session_id {
        bail!("Alice/Bob Olm session_id mismatch");
    }

    // Kiểm tra dữ liệu round-trip:
    // F2-10 output phải chính là F2-12 outer-Olm plaintext.
    if received_hybrid_bytes != initial_hybrid {
        bail!(
            "F2-12 hybrid payload mismatch: \
             outer Olm decrypt result != F2-10 initial_hybrid"
        );
    }

    println!("[CHECK] F2-12 received_hybrid_bytes == F2-10 initial_hybrid : OK");

    pass(
        "F2-12: Bob created matching inbound Olm session \
         and recovered hybrid payload bytes",
    );

    // =====================================================================
    // F2-13 - Bob open_initial_payload with replay protection
    // =====================================================================

    explain_step(
        "F2-13",
        "received_hybrid_bytes và bob_session từ F2-12; verified Alice/Bob bundles; \
         ExpectedDeviceIdentity; Bob bundle ML-KEM private key từ Flow 1; replay state.",
        "Bob đã bỏ outer Olm nhưng payload vẫn là hybrid ciphertext. \
         open_initial_payload kiểm tra session context, identities, replay, \
         ML-KEM decapsulation và AEAD.",
        "opened gồm opened.hybrid_session_id, opened.plaintext và opened.pq_ciphertext.",
        "opened.plaintext không phải chat plaintext cuối cùng; nó là first EC-PQ inner \
         envelope được tạo ở F2-09. opened.hybrid_session_id phải trùng với Alice.",
        "Replay check, identities, session ID, ML-KEM decapsulation và AEAD đều thành công; \
         hybrid_session_id hai bên bằng nhau.",
        "Replay, wrong Bob private ML-KEM key, tamper, wrong device/bundle/session context \
         => Err và không trả inner plaintext.",
    );

    step(
        "F2-13",
        "Bob open_initial_payload: identity/AAD/replay/ML-KEM/AEAD checks",
    );

    let mut initial_replay =
        ReplayProtectionState::load_from_path("bob-initial", runtime.replay_path("bob-initial"))?;

    let opened = e2ee.open_initial_payload(
        &mut initial_replay,
        ALICE_DEVICE,
        &bob_session.session_id(),
        expected_alice,
        &alice_bundle,
        expected_bob,
        &bob_bundle,
        &bob.bundle_pq,
        &received_hybrid_bytes,
    )?;

    println!(
        "[CHECK] Bob opened hybrid_session_id = {}",
        opened.hybrid_session_id
    );

    show_blob("opened first EC-PQ inner envelope", &opened.plaintext);

    show_blob(
        "ML-KEM ciphertext in initial open result",
        &opened.pq_ciphertext,
    );

    if opened.hybrid_session_id != hybrid_setup.hybrid_session_id {
        bail!("hybrid_session_id mismatch between Alice and Bob");
    }

    // F2-13 phải khôi phục chính xác inner envelope F2-09.
    if opened.plaintext != initial_inner {
        bail!(
            "F2-13 inner envelope mismatch: \
             opened.plaintext != F2-09 initial_inner"
        );
    }

    println!("[CHECK] F2-13 opened.plaintext == F2-09 initial_inner : OK");

    pass(
        "F2-13: Bob authenticated + opened initial hybrid payload; \
         hybrid_session_id agrees",
    );

    // =====================================================================
    // F2-14 - Transactional decrypt first EC-PQ message
    // =====================================================================

    explain_step(
        "F2-14",
        "bob_ratchet từ F2-08; opened.hybrid_session_id và opened.plaintext từ F2-13; \
         Bob replay state; receive transaction; owner/peer device context.",
        "opened.plaintext vẫn là EC-PQ ciphertext. F2-14 mới thực hiện receive-side \
         EC-PQ processing, replay protection, AEAD authentication và state transaction.",
        "TransactionalDecryptResult. Trong flow bình thường phải chứa \
         CommittedPlaintext = INITIAL_TEXT.",
        "CommittedPlaintext là chat plaintext đã được authenticate và chỉ xuất hiện \
         sau khi receive transaction commit thành công. None tương ứng trạng thái chưa \
         thể expose plaintext, ví dụ Buffered.",
        "decrypt_ec_pq_epoch_message_transactional() thành công, transaction commit được \
         và plaintext đúng bằng INITIAL_TEXT.",
        "Replay, tamper, wrong session/device context, ratchet mismatch, AEAD failure hoặc \
         transaction/storage failure => Err hoặc không có plaintext; UI không được hiển thị.",
    );

    step("F2-14", "Bob transactional decrypt first EC-PQ message");

    let mut bob_replay =
        ReplayProtectionState::load_from_path("bob-pairwise", runtime.replay_path("bob-pairwise"))?;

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

    match first.plaintext() {
        Some(bytes) => {
            println!(
                "[CHECK] committed plaintext = {:?}",
                String::from_utf8_lossy(bytes,)
            );

            if bytes != INITIAL_TEXT {
                bail!("initial plaintext mismatch");
            }

            println!("[CHECK] F2-14 plaintext == INITIAL_TEXT : OK");
        }

        None => {
            bail!("F2-14 returned Buffered; expected CommittedPlaintext");
        }
    }

    pass("F2-14: plaintext exposed only after transactional receive commit");

    // =====================================================================
    // F2-15 - Replay exact initial hybrid payload
    // =====================================================================

    explain_step(
        "F2-15",
        "Same received_hybrid_bytes đã được F2-13 mở thành công + cùng bob_session/context + cùng initial_replay state.",
        "Đây là negative test: attacker/Server gửi lại chính initial hybrid payload đã được Bob chấp nhận. Client không tự viết replay algorithm; test chỉ gọi lại SafeMeet Core API.",
        "open_initial_payload() lần hai phải trả Err.",
        "Err chứng minh initial replay identifier đã được Core commit sau lần mở hợp lệ và plaintext không được trả lại lần hai.",
        "Exact replay bị SafeMeet Core reject.",
        "Nếu replay trả Ok/opened plaintext lần nữa => initial-handshake replay protection bị bypass.",
    );

    step("F2-15", "Replay exact initial hybrid payload must fail");

    let initial_replay_err = e2ee
        .open_initial_payload(
            &mut initial_replay,
            ALICE_DEVICE,
            &bob_session.session_id(),
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
            &bob.bundle_pq,
            &received_hybrid_bytes,
        )
        .expect_err("exact initial hybrid replay must fail");

    expected_fail("initial hybrid payload replay rejected", &initial_replay_err);

    // =====================================================================
    // F2-16 - Server key substitution / wrong expected identity
    // =====================================================================

    explain_step(
        "F2-16",
        "ExpectedDeviceIdentity của Bob + một valid DevicePublicBundle thuộc Mallory.",
        "Mô phỏng Server trả bundle mật mã hợp lệ nhưng của user/device khác khi Alice đang hỏi Bob. ExpectedDeviceIdentity phải đến từ application context, không lấy từ bundle Server trả.",
        "verify_expected()/hybrid setup phải trả Err.",
        "Core phải reject trước khi pin trust hoặc dùng Mallory keys để tạo session cho Bob.",
        "Mallory bundle bị reject khi expected peer là Bob.",
        "Nếu bundle hợp lệ về chữ ký nhưng sai user/device vẫn được chấp nhận => Server substitution attack thành công.",
    );

    step("F2-16", "Server substitution with Mallory bundle must fail");

    let mallory = create_device("@mallory:example.org", "MALLORY_PHONE", 25_000, now)?;

    let substitution_err = mallory
        .bundle
        .verify_expected(expected_bob)
        .expect_err("Mallory bundle must not verify as Bob");
    expected_fail("Mallory bundle rejected for ExpectedDeviceIdentity(Bob)", &substitution_err);

    let substitution_setup_err = match e2ee.create_outbound_olm_mlkem_setup(
        &classical_session_id,
        expected_alice,
        &alice_bundle,
        expected_bob,
        &mallory.bundle,
    ) {
        Ok(_) => bail!("hybrid setup accepted a substituted responder bundle"),
        Err(err) => err,
    };
    expected_fail("hybrid setup rejected substituted Bob bundle", &substitution_setup_err);

    // =====================================================================
    // F2-17 - Tampered initial hybrid payload
    // =====================================================================

    explain_step(
        "F2-17",
        "A byte-modified copy of the valid initial hybrid payload + fresh replay state.",
        "Fresh replay state isolates AEAD/context authentication from replay rejection. The test modifies ciphertext bytes and lets Core perform the security check.",
        "open_initial_payload() must return Err and no plaintext.",
        "SafeMeet Core detects authenticated-ciphertext tampering internally.",
        "Tampered initial payload is rejected.",
        "If modified ciphertext opens successfully => initial hybrid authentication is broken.",
    );

    step("F2-17", "Tampered initial hybrid payload must fail");

    let mut tampered_initial = received_hybrid_bytes.clone();
    let tampered_last = tampered_initial
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow::anyhow!("empty initial hybrid payload"))?;
    tampered_initial[tampered_last] ^= 0x01;

    let mut tamper_replay = ReplayProtectionState::load_from_path(
        "bob-initial-tamper",
        runtime.replay_path("bob-initial-tamper"),
    )?;

    let tamper_err = e2ee
        .open_initial_payload(
            &mut tamper_replay,
            ALICE_DEVICE,
            &bob_session.session_id(),
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
            &bob.bundle_pq,
            &tampered_initial,
        )
        .expect_err("tampered initial hybrid payload must fail");
    expected_fail("tampered initial hybrid payload rejected", &tamper_err);

    // =====================================================================
    // F2-18 - Wrong classical session context rebinding
    // =====================================================================

    explain_step(
        "F2-18",
        "Valid initial hybrid payload + deliberately wrong classical Olm session id + fresh replay state.",
        "The hybrid envelope is authenticated against session/application context. A captured payload must not be reusable under a different session identifier.",
        "open_initial_payload() must return Err.",
        "Core rejects cross-session rebinding before returning inner plaintext.",
        "Wrong-session open is rejected.",
        "If the same payload opens under a different classical session id => context binding is missing/broken.",
    );

    step("F2-18", "Wrong classical session context must fail");

    let wrong_classical_session_id = format!("{}:attacker-rebound", bob_session.session_id());
    let mut wrong_session_replay = ReplayProtectionState::load_from_path(
        "bob-initial-wrong-session",
        runtime.replay_path("bob-initial-wrong-session"),
    )?;

    let wrong_session_err = e2ee
        .open_initial_payload(
            &mut wrong_session_replay,
            ALICE_DEVICE,
            &wrong_classical_session_id,
            expected_alice,
            &alice_bundle,
            expected_bob,
            &bob_bundle,
            &bob.bundle_pq,
            &received_hybrid_bytes,
        )
        .expect_err("initial payload must not open under a different classical session id");
    expected_fail("initial payload session rebinding rejected", &wrong_session_err);

    // ---------------------------------------------------------------------
    // FINAL CONSISTENCY CHECK
    // ---------------------------------------------------------------------

    println!();
    println!("======================================================================");
    println!("[FINAL DATA FLOW CHECK]");
    println!("======================================================================");

    println!("Alice classical Olm session id = {classical_session_id}");

    println!(
        "Bob   classical Olm session id = {}",
        bob_session.session_id()
    );

    println!(
        "Alice hybrid_session_id        = {}",
        hybrid_setup.hybrid_session_id
    );

    println!(
        "Bob   hybrid_session_id        = {}",
        opened.hybrid_session_id
    );

    println!();
    println!("F2-09 output initial_inner");
    println!("       ↓");
    println!("F2-10 output initial_hybrid");
    println!("       ↓");
    println!("F2-11 output Olm PreKey ciphertext");
    println!("       ↓");
    println!("F2-12 output received_hybrid_bytes");
    println!("       ↓  must equal F2-10 initial_hybrid");
    println!("F2-13 output opened.plaintext");
    println!("       ↓  must equal F2-09 initial_inner");
    println!("F2-14 output CommittedPlaintext");
    println!("F2-15..F2-18 adversarial handshake/context checks -> EXPECTED Err");
    println!("       ↓  must equal INITIAL_TEXT");

    if classical_session_id != bob_session.session_id() {
        bail!("final classical session id mismatch");
    }

    if hybrid_setup.hybrid_session_id != opened.hybrid_session_id {
        bail!("final hybrid session id mismatch");
    }

    if received_hybrid_bytes != initial_hybrid {
        bail!("final F2-10 -> F2-12 data mismatch");
    }

    if opened.plaintext != initial_inner {
        bail!("final F2-09 -> F2-13 data mismatch");
    }

    println!();
    println!("[PASS] FINAL: classical session IDs match");

    println!("[PASS] FINAL: hybrid_session_ids match");

    println!("[PASS] FINAL: F2-12 recovered exact F2-10 HybridEnvelope");

    println!("[PASS] FINAL: F2-13 recovered exact F2-09 EC-PQ inner envelope");

    // Keep trust owners alive until after all trust checks;
    // their Drop cleans demo files.
    let _keep_alive = (alice_trust_owner, bob_trust_owner);

    finish(2);

    Ok(())
}
