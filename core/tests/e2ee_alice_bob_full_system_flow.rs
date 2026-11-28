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

mod common;
use common::e2ee_test_world::*;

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
                allowed_async_plaintexts.contains(&plaintext.as_slice()),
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
