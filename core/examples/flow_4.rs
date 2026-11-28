//! Flow 4 - PQ refresh, offline/reorder and attack handling
//! Run: cargo run --example flow_4 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use std::num::NonZeroU64;

use anyhow::{anyhow, Result};
use safe_e2ee_core::{
    e2ee_state_transaction::{InMemoryE2eeStateTransaction, TransactionalDecryptResult},
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    general_sparse_pq::GeneralSparsePQState,
    pq_epoch_transport::SignedPQEpochKeyBatch,
    replay_protection::ReplayProtectionState,
    room_session::RoomMessageEnvelope,
};
use support::*;

fn main() -> Result<()> {
    banner(4, "PQ refresh / offline / reorder / attack handling");

    step(
        "F4-01..F4-02",
        "Out-of-order delivery: CommittedPlaintext hoặc Buffered, rồi retry pending",
    );
    let mut world = PairwiseWorld::setup(false)?;
    let messages: [&[u8]; 3] = [
        b"reorder-message-2",
        b"reorder-message-3",
        b"reorder-message-4",
    ];
    let mut envelopes = Vec::new();
    for plaintext in messages {
        let mut prepared = world.prepare_alice_inner(plaintext)?;
        envelopes.push((plaintext.to_vec(), prepared.envelope_bytes().to_vec()));
        world.commit_alice_inner(&mut prepared)?;
    }

    let mut observed = Vec::<Vec<u8>>::new();
    let mut buffered_count = 0usize;
    for index in [2usize, 1, 0] {
        let result = world.bob_open_inner_transactional(&envelopes[index].1)?;
        match result {
            TransactionalDecryptResult::CommittedPlaintext(p) => {
                println!(
                    "[CHECK] reverse delivery index={index}: committed {:?}",
                    String::from_utf8_lossy(&p)
                );
                observed.push(p);
            }
            TransactionalDecryptResult::Buffered => {
                println!("[CHECK] reverse delivery index={index}: Buffered");
                buffered_count += 1;
            }
        }
    }
    if buffered_count > 0 {
        let mut tx = InMemoryE2eeStateTransaction::new();
        let recovered = world.e2ee.try_decrypt_pending_transactional(
            &mut world.bob_ratchet,
            &mut world.bob_replay,
            &mut tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &world.hybrid_session_id,
        )?;
        println!(
            "[CHECK] retry pending recovered {} plaintext(s)",
            recovered.len()
        );
        observed.extend(recovered);
    } else {
        info("Current ratchet state handled this reorder immediately; Buffered is not required for every reorder pattern.");
    }
    for expected in messages {
        let count = observed.iter().filter(|p| p.as_slice() == expected).count();
        if count != 1 {
            return Err(anyhow!(
                "expected {:?} exactly once, got {count}",
                String::from_utf8_lossy(expected)
            ));
        }
    }
    pass("all out-of-order plaintexts authenticated/committed exactly once");

    step(
        "F4-03..F4-05",
        "Replenish local PQ keys, sign/publish generation mới, install verified peer batch",
    );
    let now = now_unix();
    let alice = create_device(ALICE_USER, ALICE_DEVICE, 30_000, now)?;
    let mut bob = create_device(BOB_USER, BOB_DEVICE, 40_000, now)?;
    let mut peer_state = GeneralSparsePQState::new_production(
        NonZeroU64::new(PQ_EPOCH_SIZE).unwrap(),
        Vec::new(),
        alice.pq_store,
    );
    let installed1 = peer_state.install_verified_peer_prekey_batch(
        &bob.pq_batch,
        BOB_USER,
        BOB_DEVICE,
        bob.bundle.ed25519_key,
        &bob.bundle.mldsa_identity_public_key_bytes,
        now,
    )?;
    println!(
        "[CHECK] installed generation=1 keys={installed1}, inventory={}",
        peer_state.peer_prekey_inventory()
    );

    let generation2_prekeys = bob
        .pq_store
        .generate_batch(2, 8, now, now + 7 * 24 * 60 * 60)?;
    let batch2 = SignedPQEpochKeyBatch::sign(
        &bob.account,
        &bob.mldsa,
        BOB_USER,
        BOB_DEVICE,
        2,
        now,
        now + 7 * 24 * 60 * 60,
        generation2_prekeys,
    )?;
    let mut server = DemoServer::new();
    server.publish_pq_batch(&batch2)?;
    let claimed2 = server
        .claim_pq_batch(BOB_USER, BOB_DEVICE)?
        .ok_or_else(|| anyhow!("missing generation-2 batch"))?;
    let parsed2 = SignedPQEpochKeyBatch::from_canonical_frame_bytes(&claimed2)?;
    let installed2 = peer_state.install_verified_peer_prekey_batch(
        &parsed2,
        BOB_USER,
        BOB_DEVICE,
        bob.bundle.ed25519_key,
        &bob.bundle.mldsa_identity_public_key_bytes,
        now,
    )?;
    println!(
        "[CHECK] installed generation={} keys={} inventory={}",
        peer_state.peer_prekey_generation(),
        installed2,
        peer_state.peer_prekey_inventory()
    );
    pass("newer signed PQ generation installed with identity/signature/monotonic checks");
    info("v0.1.1 không expose pq_state_mut từ EcPqEpochRatchetState; production host cần encapsulate refresh around GeneralSparsePQState or add a reviewed wrapper.");

    step("F4-06", "Replay attack must fail");
    let mut replay_world = PairwiseWorld::setup(false)?;
    let replay_text = b"replay-target";
    let mut prepared = replay_world.prepare_alice_inner(replay_text)?;
    let replay_inner = prepared.envelope_bytes().to_vec();
    replay_world.commit_alice_inner(&mut prepared)?;
    require_plaintext(
        replay_world.bob_open_inner_transactional(&replay_inner)?,
        replay_text,
    )?;
    let replay_err = replay_world
        .bob_open_inner_transactional(&replay_inner)
        .expect_err("duplicate envelope must fail");
    expected_fail("duplicate EC-PQ envelope rejected", &replay_err);

    step(
        "F4-07",
        "Tamper / wrong-context must fail without consuming valid state",
    );
    let mut tamper_world = PairwiseWorld::setup(false)?;
    let tamper_text = b"tamper-target";
    let mut prepared = tamper_world.prepare_alice_inner(tamper_text)?;
    let valid = prepared.envelope_bytes().to_vec();
    tamper_world.commit_alice_inner(&mut prepared)?;
    let mut tampered = valid.clone();
    let last = tampered
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow!("empty envelope"))?;
    tampered[last] ^= 0x55;
    let err = tamper_world
        .bob_open_inner_transactional(&tampered)
        .expect_err("tampered envelope must fail");
    expected_fail("tampered envelope rejected", &err);
    require_plaintext(
        tamper_world.bob_open_inner_transactional(&valid)?,
        tamper_text,
    )?;
    pass("valid original still decrypts after tamper rejection => tentative receive state was not committed");

    step("F4-08", "Stale prepared send must fail");
    let mut stale_world = PairwiseWorld::setup(false)?;
    let mut prepared_a = stale_world.prepare_alice_inner(b"prepared-A")?;
    let mut prepared_b = stale_world.prepare_alice_inner(b"prepared-B-from-same-state")?;
    stale_world.commit_alice_inner(&mut prepared_a)?;
    let stale_err = stale_world
        .commit_alice_inner(&mut prepared_b)
        .expect_err("second prepared send must be stale");
    expected_fail("stale prepared send rejected", &stale_err);

    step(
        "F4-09",
        "Storage transaction commit failure => no plaintext exposure; retry succeeds",
    );
    let mut storage_world = PairwiseWorld::setup(false)?;
    let storage_text = b"storage-failure-target";
    let mut prepared = storage_world.prepare_alice_inner(storage_text)?;
    let storage_inner = prepared.envelope_bytes().to_vec();
    storage_world.commit_alice_inner(&mut prepared)?;
    let mut failing_tx = InMemoryE2eeStateTransaction::new_failing_commit();
    let err = storage_world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut storage_world.bob_ratchet,
            &mut storage_world.bob_replay,
            &mut failing_tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &storage_world.hybrid_session_id,
            &storage_inner,
        )
        .expect_err("failing storage commit must reject receive");
    expected_fail("injected state transaction commit failure", &err);
    require_plaintext(
        storage_world.bob_open_inner_transactional(&storage_inner)?,
        storage_text,
    )?;
    pass("same authenticated message succeeds after durable transaction is available");

    step(
        "F4-10",
        "PQ exhaustion policy: explicit failure, no silent classical-only downgrade",
    );
    let exhausted_device = create_device(BOB_USER, "BOB_EXHAUST", 50_000, now)?;
    let mut exhausted_server = DemoServer::new();
    exhausted_server.publish_pq_batch(&exhausted_device.pq_batch)?;
    assert!(exhausted_server
        .claim_pq_batch(BOB_USER, "BOB_EXHAUST")?
        .is_some());
    let second_claim = exhausted_server.claim_pq_batch(BOB_USER, "BOB_EXHAUST")?;
    if second_claim.is_some() {
        return Err(anyhow!("atomic claim returned same exhausted batch twice"));
    }
    pass("second claim returns exhausted/None; caller must replenish/retry, never downgrade silently");

    step(
        "F4-11",
        "Wrong hybrid_session_id rebinding must fail inside SafeMeet Core",
    );
    let mut wrong_context_world = PairwiseWorld::setup(false)?;
    let wrong_context_text = b"wrong-hybrid-session-target";
    let mut wrong_context_prepared = wrong_context_world.prepare_alice_inner(wrong_context_text)?;
    let wrong_context_inner = wrong_context_prepared.envelope_bytes().to_vec();
    wrong_context_world.commit_alice_inner(&mut wrong_context_prepared)?;
    let wrong_hybrid_session_id = format!(
        "{}:attacker-rebound",
        wrong_context_world.hybrid_session_id
    );
    let mut wrong_context_tx = InMemoryE2eeStateTransaction::new();
    let wrong_context_err = wrong_context_world
        .e2ee
        .decrypt_ec_pq_epoch_message_transactional(
            &mut wrong_context_world.bob_ratchet,
            &mut wrong_context_world.bob_replay,
            &mut wrong_context_tx,
            BOB_USER,
            BOB_DEVICE,
            ALICE_DEVICE,
            &wrong_hybrid_session_id,
            &wrong_context_inner,
        )
        .expect_err("same ciphertext under wrong hybrid_session_id must fail");
    expected_fail("cross-session EC-PQ rebinding rejected", &wrong_context_err);

    step(
        "F4-12",
        "Malformed canonical EC-PQ/room envelopes must return Err, not panic",
    );
    let malformed_ecpq = EcPqEpochEnvelope::from_canonical_frame_bytes(&[]);
    let malformed_room = RoomMessageEnvelope::from_canonical_frame_bytes(&[]);
    if malformed_ecpq.is_ok() || malformed_room.is_ok() {
        return Err(anyhow!("malformed empty canonical frame unexpectedly parsed"));
    }
    pass("empty/truncated canonical frames rejected cleanly");

    step(
        "F4-13",
        "Replay marker staged in an uncommitted transaction must not mutate durable replay state",
    );
    let mut replay_guard_world = PairwiseWorld::setup(false)?;
    let mut replay_guard_prepared = replay_guard_world.prepare_alice_inner(b"uncommitted replay guard")?;
    let replay_guard_bytes = replay_guard_prepared.envelope_bytes().to_vec();
    replay_guard_world.commit_alice_inner(&mut replay_guard_prepared)?;
    let replay_guard = EcPqEpochEnvelope::from_canonical_frame_bytes(&replay_guard_bytes)?;

    let replay_guard_runtime = DemoRuntimeDir::new("flow4-uncommitted-replay")?;
    let mut replay_guard_state = ReplayProtectionState::load_from_path(
        "flow4-uncommitted-replay",
        replay_guard_runtime.replay_path("guard"),
    )?;
    {
        let mut replay_tx = replay_guard_state.begin_transaction();
        replay_tx.stage_ec_pq_epoch_envelope(
            ALICE_DEVICE,
            &replay_guard_world.hybrid_session_id,
            &replay_guard,
        )?;
        // deliberately drop without commit
    }
    if replay_guard_state.has_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE,
        &replay_guard_world.hybrid_session_id,
        &replay_guard,
    ) {
        return Err(anyhow!("uncommitted replay marker leaked into durable replay state"));
    }
    pass("dropping replay transaction without commit leaves durable replay state unchanged");

    finish(4);
    Ok(())
}
