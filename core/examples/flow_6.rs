//! Flow 6 - Group / Room E2EE
//! Run: cargo run --example flow_6 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, Result};
use safe_e2ee_core::{
    device_bundle::ExpectedDeviceIdentity,
    production::advanced::{
        sign_room_state_event, unsigned_invite_event, unsigned_join_event, unsigned_kick_event,
        unsigned_room_create_event,
    },
    production::prelude::{
        RoomKeySharingPolicy, RoomOutboundSession, TrustedRoomSigners, VerifiedRoomState,
    },
    replay_protection::ReplayProtectionState,
    room_group_policy::RoomKeyShareContext,
    room_key_distribution::OneToOneRoomKeyTransport,
    room_session::{RoomInboundSession, RoomMessageEnvelope},
    trust_store::TrustStore,
};
use support::*;

// ============================================================================
// EXPLANATION HELPER
//
// Chỉ dùng để hiển thị INPUT / OUTPUT / ĐÚNG / SAI của từng bước.
// KHÔNG tham gia vào thuật toán E2EE.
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

struct PolicyProbeTransport {
    pq_protected: bool,
}

impl PolicyProbeTransport {
    fn pq() -> Self {
        Self { pq_protected: true }
    }

    fn non_pq() -> Self {
        Self { pq_protected: false }
    }
}

impl OneToOneRoomKeyTransport for PolicyProbeTransport {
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

fn main() -> Result<()> {
    banner(6, "Group / Room E2EE");
    let mut world = PairwiseWorld::setup(false)?;
    let e2ee = world.e2ee;

    explain_step(
        "F6-01",
        "Alice/Bob verified DevicePublicBundle + local TrustStore.",
        "Room-state signer không được lấy trực tiếp từ Server. Core dùng identity đã được local trust chấp nhận, \
         sau đó đăng ký ML-DSA public key tương ứng vào TrustedRoomSigners.",
        "TrustedRoomSigners chứa Alice và Bob device signer đã được chấp nhận.",
        "Đây là tập signer được phép xác minh các signed room-state event ở F6-02, F6-03 và F6-11.",
        "Bob bundle được pin/mark Verified thành công và cả Alice/Bob ML-DSA public keys được add vào signer set.",
        "Identity chưa được trust, wrong device, revoked device hoặc signer key không đúng => không được đăng ký làm trusted room signer.",
    );

    step("F6-01", "TrustedRoomSigners từ verified device keys");
    let trust_owner = DemoOwner::new("flow6-trust");
    let mut trust = TrustStore::load(trust_owner.as_str())?;
    let expected_bob = ExpectedDeviceIdentity::new(BOB_USER, BOB_DEVICE);
    trust.verify_or_pin_expected_bundle(expected_bob, &world.bob_bundle)?;
    trust.mark_expected_device_verified(expected_bob)?;

    // Keep a separate unverified trust record for the negative policy check in F6-16.
    let unverified_owner = DemoOwner::new("flow6-unverified-trust");
    let mut unverified_trust = TrustStore::load(unverified_owner.as_str())?;
    unverified_trust.observe_unverified_expected_bundle(expected_bob, &world.bob_bundle)?;

    let mut signers = TrustedRoomSigners::new();
    signers.add_verified_device(
        ExpectedDeviceIdentity::new(ALICE_USER, ALICE_DEVICE),
        world.alice_bundle.mldsa_identity_public_key_bytes.clone(),
    );
    signers.add_verified_device(
        expected_bob,
        world.bob_bundle.mldsa_identity_public_key_bytes.clone(),
    );
    pass("Alice/Bob ML-DSA room-state signers registered from locally accepted device identities");

    explain_step(
        "F6-02",
        "TrustedRoomSigners từ F6-01 + signed RoomCreate event do Alice tạo.",
        "RoomCreate là root của verified room-state chain. Event phải được ký bởi device signer đã được chấp nhận.",
        "room_state = VerifiedRoomState.",
        "room_state giữ room_id, room_epoch, member_epoch, last_event_id và verified membership state để bind các bước tiếp theo.",
        "RoomCreate signature hợp lệ, signer thuộc TrustedRoomSigners và create event đúng cấu trúc.",
        "Signer không trusted, signature sai, malformed create hoặc room identity/context sai => from_create_event() trả Err.",
    );

    step("F6-02", "Create VerifiedRoomState");
    let create = sign_room_state_event(
        unsigned_room_create_event(ROOM_ID, "$create", ALICE_USER, ALICE_DEVICE),
        &world.alice_mldsa,
    )?;
    let mut room_state = VerifiedRoomState::from_create_event(&signers, &create)?;
    println!(
        "[CHECK] room={} room_epoch={} member_epoch={} last_event={}",
        room_state.room_id(),
        room_state.room_epoch(),
        room_state.member_epoch(),
        room_state.last_event_id()
    );
    pass("signed RoomCreate accepted from trusted signer");

    explain_step(
        "F6-03",
        "room_state từ F6-02 + signed Invite event của Alice + signed Join event của Bob.",
        "Membership chỉ thay đổi qua ordered signed events. Mỗi event tham chiếu last_event_id và epoch hiện tại để tránh reorder/fork.",
        "room_state mới trong đó Bob phone là active verified room member/device.",
        "Sau Invite và Join, room_state.is_active_member_device(expected_bob) phải true. \
         member_epoch/last_event_id được advance theo chuỗi event đã xác minh.",
        "Cả Invite và Join signatures/order/epochs hợp lệ và Bob trở thành active member/device.",
        "Sai signer, sai prev_event, epoch mismatch, replay/out-of-order event hoặc Bob không active sau apply => Err.",
    );

    step("F6-03", "Invite + Join Bob with signed ordered events");
    let invite = sign_room_state_event(
        unsigned_invite_event(
            ROOM_ID,
            "$invite-bob",
            room_state.last_event_id(),
            ALICE_USER,
            ALICE_DEVICE,
            BOB_USER,
            BOB_DEVICE,
            room_state.room_epoch(),
            room_state.member_epoch() + 1,
        ),
        &world.alice_mldsa,
    )?;
    room_state.apply_event(&signers, &invite)?;

    let join = sign_room_state_event(
        unsigned_join_event(
            ROOM_ID,
            "$join-bob",
            room_state.last_event_id(),
            BOB_USER,
            BOB_DEVICE,
            room_state.room_epoch(),
            room_state.member_epoch() + 1,
        ),
        &world.bob_mldsa,
    )?;
    room_state.apply_event(&signers, &join)?;
    println!(
        "[CHECK] Bob active member/device = {}",
        room_state.is_active_member_device(expected_bob)
    );
    if !room_state.is_active_member_device(expected_bob) {
        return Err(anyhow!(
            "Bob did not become an active verified room member/device"
        ));
    }
    pass("membership advanced only through signed ordered room-state events");

    // Group messages do not change room-state head, so we can prepare/sign the
    // future kick event now. This avoids borrowing the pairwise world while the
    // room-key transport adapter holds &mut world later.
    let kick = sign_room_state_event(
        unsigned_kick_event(
            ROOM_ID,
            "$kick-bob",
            room_state.last_event_id(),
            ALICE_USER,
            ALICE_DEVICE,
            BOB_USER,
            BOB_DEVICE,
            room_state.room_epoch(),
            room_state.member_epoch() + 1,
        ),
        &world.alice_mldsa,
    )?;

    explain_step(
        "F6-04",
        "ROOM_ID + Alice user/device identity.",
        "Alice tạo sender-side room session riêng cho room. Session này chứa sender chain-key state ở endpoint.",
        "outbound = RoomOutboundSession.",
        "outbound giữ session_id và state dùng để derive group message keys. Raw chain key không được gửi lên Server.",
        "RoomOutboundSession::new() tạo sender session mới với session_id hợp lệ.",
        "Không tạo được local sender state hoặc host làm lộ/share raw chain key ra Server => sai security boundary.",
    );

    step("F6-04", "Create RoomOutboundSession");
    let mut outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    println!("[CHECK] room sender session_id={}", outbound.session_id);
    pass("F6-04: sender room session created endpoint-side");

    explain_step(
        "F6-05",
        "outbound từ F6-04.",
        "Từ sender session, Alice tạo RoomKeyPayload để cấp sender key/session metadata cho member hợp lệ qua pairwise E2EE.",
        "room_key = RoomKeyPayload.",
        "RoomKeyPayload là dữ liệu phân phối key cho member; nó phải được pairwise-protect ở F6-06/F6-07, \
         không gửi raw payload qua HTTP/TLS đơn thuần.",
        "room_key_payload() tạo payload với session/index hợp lệ và raw payload chưa bị đưa lên Server.",
        "Nếu raw RoomKeyPayload bị gửi trực tiếp cho Server hoặc phân phối trước membership/trust checks => sai.",
    );

    step("F6-05", "Create RoomKeyPayload");
    let room_key = outbound.room_key_payload();
    println!("[CHECK] room key payload index={}", room_key.index);
    pass("F6-05: room chain key remains endpoint-side; raw RoomKeyPayload is not sent to Server");

    explain_step(
        "F6-06",
        "Existing Alice↔Bob pairwise world/session từ Flow 2/3.",
        "Room sender key không được phân phối plaintext. Adapter dùng SafeMeet EC-PQ pairwise ratchet + transactional receive \
         làm one-to-one transport cho RoomKeyPayload.",
        "room_key_transport implementing OneToOneRoomKeyTransport với is_pq_protected()=true.",
        "Đây là transport boundary được F6-07/F6-08 dùng để seal/open room key cho Bob.",
        "Adapter báo PQ protection và thực sự backed bởi EC-PQ pairwise operations.",
        "is_pq_protected()=false hoặc adapter chỉ dùng plaintext HTTP/TLS mà không có pairwise SafeMeet protection => Err.",
    );

    step("F6-06", "Pairwise PQ-protected room-key transport adapter");
    info("Demo adapter uses the SafeMeet EC-PQ pairwise ratchet + transactional receive. Flow 3 separately demonstrates the outer Olm wrapper.");
    let mut room_key_transport = PairwiseInnerRoomKeyTransport::new(&mut world);
    if !safe_e2ee_core::room_key_distribution::OneToOneRoomKeyTransport::is_pq_protected(
        &room_key_transport,
    ) {
        return Err(anyhow!("room-key transport must report PQ protection"));
    }
    pass("OneToOneRoomKeyTransport is backed by actual EC-PQ ratchet operations, not plaintext HTTP/TLS");

    explain_step(
        "F6-07",
        "trust từ F6-01/F6-03 + verified room_state + PQ-protected room_key_transport + room_key từ F6-05 + expected_bob.",
        "Core chỉ share sender key nếu Bob device vừa đạt trust policy vừa là active member trong verified room state. \
         Share được bind với room_epoch/member_epoch/state_hash để chống dùng key trong room-state khác.",
        "encrypted_room_key.",
        "Đây là room-key event đã pairwise encrypt; Server chỉ có ciphertext và metadata binding, không thấy raw room key.",
        "Bob device Verified, active membership hợp lệ và seal_room_key_for_verified_room_member() thành công.",
        "Unverified/revoked/non-member device, stale room state, policy mismatch hoặc pairwise encryption fail => Err; không cấp key.",
    );

    step("F6-07", "Seal room key only for verified active Bob device");
    let encrypted_room_key = e2ee.seal_room_key_for_verified_room_member(
        &trust,
        RoomKeySharingPolicy::RequireVerified,
        &room_state,
        &mut room_key_transport,
        &room_key,
        expected_bob,
    )?;
    println!(
        "[CHECK] encrypted room-key: room_epoch={} member_epoch={} state_hash={}",
        encrypted_room_key.room_epoch,
        encrypted_room_key.member_epoch,
        short_hash(&encrypted_room_key.room_state_hash)
    );
    show_blob(
        "pairwise-protected room-key ciphertext",
        &encrypted_room_key.encrypted.ciphertext,
    );
    pass("room key share is bound to verified membership/epochs/state hash");

    explain_step(
        "F6-08",
        "encrypted_room_key từ F6-07 + Bob pairwise transport state + room_replay + current verified room_state + expected_bob.",
        "Bob mở room key qua pairwise E2EE, đồng thời kiểm tra replay và binding với room/member epochs + room_state_hash.",
        "bob_inbound = inbound room session; duplicate room-key event lần hai => Err.",
        "bob_inbound chứa sender session/key state để F6-10 decrypt group message. Replay protection đảm bảo cùng key event không được accept hai lần.",
        "Lần mở đầu thành công, session_id hợp lệ; lần mở lại cùng encrypted_room_key bị reject.",
        "Wrong room state/member, replay, tamper, wrong recipient hoặc pairwise decrypt fail => Err và không tạo/advance inbound key state.",
    );

    step(
        "F6-08",
        "Bob open room key with replay + room-state binding",
    );
    let room_replay_runtime = DemoRuntimeDir::new("flow6-room-replay")?;
    let mut room_replay = ReplayProtectionState::load_from_path(
        "flow6-bob-room-key",
        room_replay_runtime.replay_path("room-key"),
    )?;
    let mut bob_inbound = e2ee.open_room_key_for_verified_room_state(
        &mut room_key_transport,
        &mut room_replay,
        &room_state,
        &encrypted_room_key,
        expected_bob,
    )?;
    println!(
        "[CHECK] Bob inbound room session={}",
        bob_inbound.session_id
    );
    let replay_err = e2ee
        .open_room_key_for_verified_room_state(
            &mut room_key_transport,
            &mut room_replay,
            &room_state,
            &encrypted_room_key,
            expected_bob,
        )
        .expect_err("room-key replay must fail");
    expected_fail("same room-key event replay rejected", &replay_err);

    explain_step(
        "F6-09",
        "outbound sender session từ F6-04 + group_plaintext + current verified room_state.",
        "Alice chỉ được encrypt group message khi sender/session vẫn được room state hiện tại cho phép. \
         Message key được derive từ sender session, không share lại room key cho mỗi message.",
        "envelope + envelope_bytes.",
        "RoomMessageEnvelope là canonical group ciphertext mà Server có thể relay cho room members.",
        "encrypt_room_message_for_verified_room_state() thành công và canonical serialize được.",
        "Sender không còn hợp lệ, stale membership state, session/room mismatch hoặc encryption fail => Err; không relay.",
    );

    step("F6-09", "Encrypt group message for verified room state");
    let group_plaintext = b"Hello verified SafeMeet room";
    println!(
        "[ALICE GROUP SEND PLAINTEXT] {:?}",
        String::from_utf8_lossy(group_plaintext)
    );
    let envelope = e2ee.encrypt_room_message_for_verified_room_state(
        &mut outbound,
        group_plaintext,
        &room_state,
        true,
    )?;
    let envelope_bytes = envelope.to_canonical_frame_bytes()?;
    show_blob("RoomMessageEnvelope canonical bytes", &envelope_bytes);
    pass("group ciphertext generated only while sender/session is allowed by verified room state");

    explain_step(
        "F6-10",
        "envelope_bytes từ F6-09 + bob_inbound từ F6-08 + same verified room_state.",
        "Bob parse canonical envelope rồi dùng inbound sender-key session để authenticate/decrypt. \
         Duplicate envelope phải bị reject để tránh hiển thị lại cùng group message.",
        "opened plaintext ở lần đầu; duplicate decrypt => Err.",
        "opened phải byte-for-byte bằng group_plaintext Alice gửi. Duplicate rejection là expected security behavior.",
        "Lần đầu decrypt đúng plaintext; lần hai cùng parsed envelope bị reject.",
        "Wrong room/session/state, tamper hoặc duplicate vẫn trả plaintext => sai.",
    );

    step("F6-10", "Decrypt group message and reject duplicate");
    let parsed = RoomMessageEnvelope::from_canonical_frame_bytes(&envelope_bytes)?;
    let opened = e2ee.decrypt_room_message_for_verified_room_state(
        &mut bob_inbound,
        &parsed,
        &room_state,
        true,
    )?;
    println!(
        "[BOB GROUP RECEIVE PLAINTEXT] {:?}",
        String::from_utf8_lossy(&opened)
    );
    println!(
        "[CHECK] Bob plaintext == Alice original : {}",
        opened.as_slice() == group_plaintext
    );
    if opened.as_slice() != group_plaintext {
        return Err(anyhow!("group plaintext mismatch"));
    }
    let duplicate_err = e2ee
        .decrypt_room_message_for_verified_room_state(&mut bob_inbound, &parsed, &room_state, true)
        .expect_err("duplicate group message must fail");
    expected_fail("duplicate group message rejected", &duplicate_err);

    // Preserve the active verified room state for later adversarial checks even
    // though F6-11 will mutate the primary room_state by kicking Bob.
    let active_room_state_for_negative = room_state.clone();

    explain_step(
        "F6-11",
        "Pre-signed ordered kick event + current verified room_state + TrustedRoomSigners.",
        "Membership removal phải là signed ordered room-state transition. Sau apply, Bob device không còn active member.",
        "room_state mới loại Bob khỏi active membership.",
        "State mới là security input cho F6-12: rotated sender key không được redistribute cho Bob.",
        "apply_event() thành công và is_active_member_device(expected_bob)==false.",
        "Kick signature/order/epoch sai hoặc Bob vẫn active sau apply => Err.",
    );

    step("F6-11", "Kick Bob with signed membership event");
    room_state.apply_event(&signers, &kick)?;
    if room_state.is_active_member_device(expected_bob) {
        return Err(anyhow!("Bob still active after kick"));
    }
    pass("verified membership state now excludes Bob");

    explain_step(
        "F6-12",
        "old outbound sender session + room_state sau F6-11 + trust + PQ-protected room_key_transport.",
        "Sau membership change, Alice tạo sender session/key mới. Member đã bị remove không được nhận rotated RoomKeyPayload.",
        "new_outbound/new_key; share attempt cho removed Bob => Err.",
        "session_id mới chứng minh sender-key rotation; sealing new key cho Bob phải bị policy/membership gate từ chối.",
        "new session_id khác old_session_id và removed Bob không nhận được rotated key.",
        "Không rotate sender session hoặc vẫn share rotated key cho Bob sau kick => removed member có thể đọc message mới, sai security policy.",
    );

    step(
        "F6-12",
        "Rotate sender key after membership change; removed member gets no new key",
    );
    let old_session_id = outbound.session_id.clone();
    let new_outbound = RoomOutboundSession::new(ROOM_ID, ALICE_USER, ALICE_DEVICE);
    println!("[CHECK] old session={old_session_id}");
    println!("[CHECK] new session={}", new_outbound.session_id);
    if old_session_id == new_outbound.session_id {
        return Err(anyhow!("room sender session did not rotate"));
    }
    let new_key = new_outbound.room_key_payload();
    let share_removed_err = e2ee
        .seal_room_key_for_verified_room_member(
            &trust,
            RoomKeySharingPolicy::RequireVerified,
            &room_state,
            &mut room_key_transport,
            &new_key,
            expected_bob,
        )
        .expect_err("removed Bob must not receive rotated room key");
    expected_fail(
        "rotated room key withheld from removed Bob",
        &share_removed_err,
    );
    pass("new sender session exists and removed member is excluded from redistribution");

    // =====================================================================
    // F6-13 — Wrong room-key recipient / per-device isolation
    // =====================================================================

    explain_step(
        "F6-13",
        "The valid encrypted_room_key created for Bob phone + a different expected device (Bob laptop).",
        "The encrypted room-key event is recipient-bound. Even another valid device belonging to the same user must not open a key event addressed to Bob phone.",
        "open_room_key_for_verified_room_state() returns Err.",
        "Core enforces recipient/device binding before installing a sender key.",
        "Bob laptop cannot open Bob phone room-key event.",
        "If another device can open the event, per-device isolation is broken.",
    );

    step("F6-13", "Wrong room-key recipient must fail");
    let expected_bob_laptop = ExpectedDeviceIdentity::new(BOB_USER, BOB_LAPTOP);
    let mut wrong_recipient_replay = ReplayProtectionState::load_from_path(
        "flow6-wrong-recipient",
        room_replay_runtime.replay_path("wrong-recipient"),
    )?;
    let wrong_recipient_err = e2ee
        .open_room_key_for_verified_room_state(
            &mut room_key_transport,
            &mut wrong_recipient_replay,
            &active_room_state_for_negative,
            &encrypted_room_key,
            expected_bob_laptop,
        )
        .expect_err("Bob laptop must not open room-key event addressed to Bob phone");
    expected_fail("wrong room-key recipient rejected", &wrong_recipient_err);

    // =====================================================================
    // F6-14 — Non-PQ room-key transport must be rejected by Core
    // =====================================================================

    explain_step(
        "F6-14",
        "Verified trust + valid room key/context + OneToOneRoomKeyTransport reporting is_pq_protected=false.",
        "The test does not pre-check the flag in application code. It deliberately passes the non-PQ transport into SafeMeet Core and expects Core policy to reject it.",
        "seal_room_key_for_room_epoch() returns Err.",
        "This proves no silent classical-only downgrade at the room-key distribution API boundary.",
        "Core itself rejects the non-PQ transport.",
        "If application-side checks are the only protection, a caller could bypass them and downgrade security.",
    );

    step("F6-14", "Core rejects non-PQ room-key transport");
    let valid_policy_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        active_room_state_for_negative.room_epoch(),
        active_room_state_for_negative.room_epoch(),
        active_room_state_for_negative.member_epoch(),
        active_room_state_for_negative.member_epoch(),
        true,
    )
    .with_room_state_hash(active_room_state_for_negative.state_hash());
    let mut non_pq_transport = PolicyProbeTransport::non_pq();
    let non_pq_err = e2ee
        .seal_room_key_for_room_epoch(
            &trust,
            RoomKeySharingPolicy::RequireVerified,
            &mut non_pq_transport,
            &room_key,
            expected_bob,
            &valid_policy_context,
        )
        .expect_err("production room-key API must reject non-PQ transport");
    expected_fail("non-PQ room-key transport rejected by Core", &non_pq_err);

    // =====================================================================
    // F6-15 — Stale room/member epochs
    // =====================================================================

    explain_step(
        "F6-15",
        "Verified Bob + PQ-marked transport + RoomKeyShareContext with stale room_epoch or member_epoch.",
        "Numeric epoch checks prevent a room key from being redistributed using stale membership state.",
        "Both stale contexts return Err.",
        "Core compares attached epoch with current trusted epoch before sealing.",
        "Stale room_epoch and stale member_epoch are rejected.",
        "If stale epochs are accepted, removed/old membership state can authorize fresh key distribution.",
    );

    step("F6-15", "Stale room_epoch / member_epoch must fail");
    let stale_room_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        active_room_state_for_negative.room_epoch(),
        active_room_state_for_negative.room_epoch() + 1,
        active_room_state_for_negative.member_epoch(),
        active_room_state_for_negative.member_epoch(),
        true,
    );
    let mut pq_policy_transport = PolicyProbeTransport::pq();
    let stale_room_err = e2ee
        .seal_room_key_for_room_epoch(
            &trust,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_policy_transport,
            &room_key,
            expected_bob,
            &stale_room_context,
        )
        .expect_err("stale room epoch must fail");
    expected_fail("stale room_epoch rejected", &stale_room_err);

    let stale_member_context = RoomKeyShareContext::from_room_key_payload(
        &room_key,
        expected_bob,
        active_room_state_for_negative.room_epoch(),
        active_room_state_for_negative.room_epoch(),
        active_room_state_for_negative.member_epoch(),
        active_room_state_for_negative.member_epoch() + 1,
        true,
    );
    let stale_member_err = e2ee
        .seal_room_key_for_room_epoch(
            &trust,
            RoomKeySharingPolicy::RequireVerified,
            &mut pq_policy_transport,
            &room_key,
            expected_bob,
            &stale_member_context,
        )
        .expect_err("stale member epoch must fail");
    expected_fail("stale member_epoch rejected", &stale_member_err);

    // =====================================================================
    // F6-16 — Unverified member cannot receive verified-only room key
    // =====================================================================

    explain_step(
        "F6-16",
        "Active room membership + valid room key/context + TrustStore where Bob is only Unverified.",
        "Room membership and device trust are separate gates. Being an active member must not bypass RequireVerified trust policy.",
        "seal_room_key_for_room_epoch() returns Err.",
        "Core enforces TrustStore policy in addition to room membership.",
        "Unverified Bob cannot receive a RequireVerified room key.",
        "If membership alone grants the key, identity verification policy is bypassed.",
    );

    step("F6-16", "Unverified active member must not receive verified-only room key");
    let mut unverified_transport = PolicyProbeTransport::pq();
    let unverified_share_err = e2ee
        .seal_room_key_for_room_epoch(
            &unverified_trust,
            RoomKeySharingPolicy::RequireVerified,
            &mut unverified_transport,
            &room_key,
            expected_bob,
            &valid_policy_context,
        )
        .expect_err("unverified active member must fail RequireVerified room-key policy");
    expected_fail("unverified active member room-key share rejected", &unverified_share_err);

    // =====================================================================
    // F6-17 — Group out-of-order/skipped-key handling
    // =====================================================================

    explain_step(
        "F6-17",
        "Three messages from one RoomOutboundSession delivered to RoomInboundSession in order 2 -> 0 -> 1.",
        "The room ratchet keeps skipped message keys within policy so network reordering does not lose authenticated messages.",
        "All three plaintexts decrypt correctly exactly once.",
        "Receiver may consume message 2 first and still recover earlier messages 0 and 1 from skipped-key state.",
        "2 -> 0 -> 1 decrypts to the three original plaintexts.",
        "Wrong plaintext, duplicate acceptance or inability to recover allowed reorder indicates room ratchet failure.",
    );

    step("F6-17", "Group out-of-order delivery 2 -> 0 -> 1");
    let mut reorder_out = RoomOutboundSession::new("!flow6-reorder:example.org", ALICE_USER, ALICE_DEVICE);
    let reorder_key = reorder_out.room_key_payload();
    let mut reorder_in = RoomInboundSession::from_room_key_payload(reorder_key);
    let reorder_m0 = reorder_out.encrypt_next(b"room-reorder-0")?;
    let reorder_m1 = reorder_out.encrypt_next(b"room-reorder-1")?;
    let reorder_m2 = reorder_out.encrypt_next(b"room-reorder-2")?;
    if reorder_in.decrypt(&reorder_m2)?.as_slice() != b"room-reorder-2"
        || reorder_in.decrypt(&reorder_m0)?.as_slice() != b"room-reorder-0"
        || reorder_in.decrypt(&reorder_m1)?.as_slice() != b"room-reorder-1"
    {
        return Err(anyhow!("room out-of-order plaintext mismatch"));
    }
    pass("room skipped-key handling recovered 2 -> 0 -> 1 correctly");

    // =====================================================================
    // F6-18 — Room ciphertext tamper + metadata rebinding
    // =====================================================================

    explain_step(
        "F6-18",
        "Valid RoomMessageEnvelope copies modified in AEAD ciphertext, room_id, session_id or sender_device_id.",
        "Room message authentication must bind both ciphertext and routing/session metadata. Test mutates each field and calls Core decrypt.",
        "Every tampered/rebound envelope returns Err.",
        "No modified envelope yields plaintext or consumes a valid message as accepted data.",
        "AEAD tamper and metadata rebinding are rejected.",
        "If any mutated envelope decrypts, room context/AAD binding is incomplete.",
    );

    step("F6-18", "Tampered room ciphertext and metadata rebinding must fail");
    let mut bind_out = RoomOutboundSession::new("!flow6-binding:example.org", ALICE_USER, ALICE_DEVICE);
    let bind_key = bind_out.room_key_payload();
    let base_in = RoomInboundSession::from_room_key_payload(bind_key);
    let bind_msg = bind_out.encrypt_next(b"room-binding-target")?;

    let mut tampered_room = bind_msg.clone();
    if tampered_room.aead_ciphertext.is_empty() {
        return Err(anyhow!("room ciphertext unexpectedly empty"));
    }
    tampered_room.aead_ciphertext[0] ^= 0x55;
    let mut tamper_in = base_in.clone();
    let tamper_err = tamper_in
        .decrypt(&tampered_room)
        .expect_err("tampered room ciphertext must fail");
    expected_fail("room AEAD ciphertext tamper rejected", &tamper_err);

    let mut wrong_room = bind_msg.clone();
    wrong_room.room_id.push_str(":attacker");
    let mut wrong_room_in = base_in.clone();
    let wrong_room_err = wrong_room_in
        .decrypt(&wrong_room)
        .expect_err("room_id rebinding must fail");
    expected_fail("room_id rebinding rejected", &wrong_room_err);

    let mut wrong_session = bind_msg.clone();
    wrong_session.session_id.push_str(":attacker");
    let mut wrong_session_in = base_in.clone();
    let wrong_session_err = wrong_session_in
        .decrypt(&wrong_session)
        .expect_err("session_id rebinding must fail");
    expected_fail("room session_id rebinding rejected", &wrong_session_err);

    let mut wrong_sender = bind_msg.clone();
    wrong_sender.sender_device_id = BOB_LAPTOP.to_owned();
    let mut wrong_sender_in = base_in.clone();
    let wrong_sender_err = wrong_sender_in
        .decrypt(&wrong_sender)
        .expect_err("sender_device_id rebinding must fail");
    expected_fail("room sender_device_id rebinding rejected", &wrong_sender_err);

    // =====================================================================
    // F6-19 — Stale prepared inbound decrypt
    // =====================================================================

    explain_step(
        "F6-19",
        "A prepared room decrypt step created from old inbound state, followed by another operation that advances that state.",
        "Prepared transactional room receive must be state-version bound. A stale prepared step cannot commit after session state changes.",
        "stale_step.commit() returns Err.",
        "Core prevents old staged plaintext/state from overwriting newer inbound state.",
        "Stale inbound prepared decrypt is rejected.",
        "If stale commit succeeds, concurrent receive paths can fork/rollback room state.",
    );

    step("F6-19", "Stale prepared room inbound decrypt must fail");
    let mut stale_room_out = RoomOutboundSession::new("!flow6-stale:example.org", ALICE_USER, ALICE_DEVICE);
    let stale_room_key = stale_room_out.room_key_payload();
    let mut stale_inbound = RoomInboundSession::from_room_key_payload(stale_room_key);
    let stale_msg0 = stale_room_out.encrypt_next(b"stale inbound message 0")?;
    let stale_step = stale_inbound.prepare_decrypt(&stale_msg0)?;
    if stale_inbound.decrypt(&stale_msg0)?.as_slice() != b"stale inbound message 0" {
        return Err(anyhow!("stale inbound control decrypt mismatch"));
    }
    let stale_inbound_err = stale_step
        .commit(&mut stale_inbound)
        .expect_err("stale prepared inbound decrypt must fail");
    expected_fail("stale prepared room inbound decrypt rejected", &stale_inbound_err);

    // =====================================================================
    // F6-20 — Stale prepared outbound encrypt
    // =====================================================================

    explain_step(
        "F6-20",
        "A prepared room encrypt step from old outbound state, then a newer encrypt_next() advances the session.",
        "Prepared sender state must not commit after another send has advanced the chain.",
        "stale_encrypt_step.commit() returns Err.",
        "Core rejects stale concurrent sender state and prevents sender-chain forks/key reuse.",
        "Stale outbound prepared encrypt is rejected.",
        "If stale commit succeeds, two sends can commit from the same old sender state.",
    );

    step("F6-20", "Stale prepared room outbound encrypt must fail");
    let stale_encrypt_step = stale_room_out.prepare_encrypt_next(b"stale outbound pending")?;
    let _committed_msg = stale_room_out.encrypt_next(b"committed outbound")?;
    let stale_outbound_err = stale_encrypt_step
        .commit(&mut stale_room_out)
        .expect_err("stale prepared outbound encrypt must fail");
    expected_fail("stale prepared room outbound encrypt rejected", &stale_outbound_err);

    println!();
    println!("======================================================================");
    println!("[FINAL FLOW 6 DATA / SECURITY CHECK]");
    println!("======================================================================");
    println!("F6-01  Trusted room-state signers");
    println!("          ↓");
    println!("F6-02  VerifiedRoomState root");
    println!("          ↓");
    println!("F6-03  Signed Invite + Join -> Bob active");
    println!();
    println!("F6-04  RoomOutboundSession");
    println!("          ↓");
    println!("F6-05  RoomKeyPayload");
    println!("          ↓");
    println!("F6-06  Pairwise EC-PQ transport");
    println!("          ↓");
    println!("F6-07  Seal key only for verified active Bob");
    println!("          ↓");
    println!("F6-08  Bob opens key + replay rejection");
    println!();
    println!("F6-09  Alice group plaintext -> RoomMessageEnvelope");
    println!("          ↓");
    println!("F6-10  Bob decrypts exact plaintext + duplicate rejected");
    println!();
    println!("F6-11  Signed kick -> Bob inactive");
    println!("          ↓");
    println!("F6-12  Rotate sender key -> removed Bob gets no new key");
    println!("F6-13  Wrong room-key recipient -> EXPECTED Err");
    println!("F6-14  Non-PQ transport -> EXPECTED Err from Core");
    println!("F6-15  Stale room/member epoch -> EXPECTED Err");
    println!("F6-16  Unverified member -> EXPECTED Err");
    println!("F6-17  Group reorder 2 -> 0 -> 1 -> exact plaintexts");
    println!("F6-18  Tamper/metadata rebinding -> EXPECTED Err");
    println!("F6-19  Stale inbound prepared decrypt -> EXPECTED Err");
    println!("F6-20  Stale outbound prepared encrypt -> EXPECTED Err");
    println!();
    println!("[PASS] FINAL: room state changed only through trusted signed events");
    println!("[PASS] FINAL: room key traveled through PQ-protected pairwise transport");
    println!("[PASS] FINAL: Alice group plaintext == Bob authenticated plaintext");
    println!("[PASS] FINAL: room-key/group-message replay was rejected");
    println!("[PASS] FINAL: removed Bob did not receive rotated sender key");
    println!("[PASS] FINAL: room wrong-recipient/non-PQ/stale-epoch/unverified policies failed closed");
    println!("[PASS] FINAL: room reorder/tamper/metadata/stale-transaction guards passed");

    finish(6);
    Ok(())
}
