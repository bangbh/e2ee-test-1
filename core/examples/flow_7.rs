//! Flow 7 - Persistence / crash recovery / rollback / backup
//! Run: cargo run --example flow_7 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, Result};
use safe_e2ee_core::{
    anti_rollback::{AntiRollbackDomain, InMemoryMonotonicVersionStore},
    backup_envelope::{BackupExportContext, BackupRecoveryKey},
    e2ee_rollback_store::RollbackProtectedStateId,
    e2ee_secret_store::{
        E2eeSecretRecord, E2eeSecretRecordKey, E2eeSecretRecordType, E2eeSecretStore,
    },
    e2ee_state_envelope::E2eeStateEnvelopeContext,
    e2ee_state_transaction::InMemoryE2eeStateTransaction,
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    replay_protection::ReplayProtectionState,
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

fn main() -> Result<()> {
    banner(7, "Persistence / crash recovery / rollback / backup");
    let e2ee = safe_e2ee_core::production::ProductionE2eeContext::new();

    explain_step(
        "F7-01",
        "E2eeSecretRecord có typed key + secret bytes + DemoSecretStore.",
        "E2eeSecretStore là boundary để host lưu private E2EE state theo namespace rõ ràng. \
         Record key bind user/device/type/logical-id/version, tránh trộn state giữa các domain.",
        "loaded_probe từ get_record().",
        "loaded_probe phải chứa đúng bytes đã put. Đây là kiểm tra persistence API contract, \
         không phải production encryption-at-rest.",
        "put_record()/get_record() round-trip byte-for-byte và đúng typed key.",
        "Không đọc lại được record, namespace/key sai hoặc bytes đổi => storage boundary lỗi; không được coi state đã persist.",
    );

    step("F7-01", "Implement E2eeSecretStore boundary");
    let store = DemoSecretStore::default();
    info("DemoSecretStore is intentionally in-memory/plain for invariant testing only; production must encrypt/authenticate records.");
    let probe = E2eeSecretRecord::new(
        E2eeSecretRecordKey::new(
            ALICE_USER,
            ALICE_DEVICE,
            E2eeSecretRecordType::TrustStore,
            "flow7/probe",
            1,
        ),
        b"probe-secret-state".as_slice(),
    );
    store.put_record(&probe)?;
    let loaded_probe = store.get_record(&probe.key)?;
    if loaded_probe.as_slice() != probe.secret.as_slice() {
        return Err(anyhow!("E2eeSecretStore read-back mismatch"));
    }
    pass("typed secret record survives put/get with canonical namespace/key/AAD");

    explain_step(
        "F7-02",
        "PairwiseWorld từ Flow 2/3 + Alice plaintext.",
        "Alice tạo valid EC-PQ message để làm đầu vào cho receive-side transaction test. \
         Bước này chỉ tạo ciphertext và commit sender state.",
        "inner EC-PQ envelope.",
        "inner là ciphertext canonical sẽ được Bob transactional decrypt ở F7-03.",
        "prepare + commit sender thành công và inner bytes tồn tại.",
        "Sender prepare/commit lỗi => không có valid receive input cho F7-03.",
    );

    step(
        "F7-02",
        "Prepare + commit valid EC-PQ message for transactional receive",
    );

    let mut world = PairwiseWorld::setup(false)?;
    let text = b"Flow 7 transactional receive";

    println!(
        "[ALICE SEND PLAINTEXT] {:?}",
        String::from_utf8_lossy(text)
    );

    let mut prepared = world.prepare_alice_inner(text)?;
    let inner = prepared.envelope_bytes().to_vec();
    world.commit_alice_inner(&mut prepared)?;

    show_blob("F7-02 prepared EC-PQ envelope", &inner);

    pass("F7-02: valid EC-PQ ciphertext prepared for receive transaction");

    explain_step(
        "F7-03",
        "inner từ F7-02 + Bob ratchet/replay state + InMemoryE2eeStateTransaction.",
        "Receive decrypt phải authenticate ciphertext và commit ratchet/replay/storage state trong cùng transaction. \
         Plaintext chỉ được trả khi transaction đã commit.",
        "TransactionalDecryptResult + closed transaction + committed state records.",
        "CommittedPlaintext là dữ liệu application có thể dùng. tx.is_closed()==true và committed_records không rỗng \
         chứng minh receive state đã commit.",
        "Decrypt thành công, plaintext đúng text, transaction closed và có committed records.",
        "AEAD/replay/context/storage commit fail hoặc plaintext xuất hiện khi tx chưa commit => sai.",
    );

    step(
        "F7-03",
        "Transactional receive + commit state before plaintext exposure",
    );

    let mut tx = InMemoryE2eeStateTransaction::new();

    let result = world.e2ee.decrypt_ec_pq_epoch_message_transactional(
        &mut world.bob_ratchet,
        &mut world.bob_replay,
        &mut tx,
        BOB_USER,
        BOB_DEVICE,
        ALICE_DEVICE,
        &world.hybrid_session_id,
        &inner,
    )?;

    if let Some(p) = result.plaintext() {
        println!(
            "[BOB RECEIVE PLAINTEXT] {:?}",
            String::from_utf8_lossy(p)
        );
    }

    require_plaintext(result, text)?;

    println!(
        "[CHECK] transaction closed={} committed_records={}",
        tx.is_closed(),
        tx.committed_records().len()
    );

    if !tx.is_closed() || tx.committed_records().is_empty() {
        return Err(anyhow!("receive transaction did not commit state markers"));
    }

    pass("F7-03: plaintext returned only after receive state transaction committed");

    explain_step(
        "F7-04",
        "Host-serialized state bytes + E2eeStateEnvelopeContext(user/device/type/logical-id/version/generation).",
        "Versioned state envelope bind payload với đúng context và version để detect wrong-domain load, corruption hoặc schema mismatch.",
        "wrapped envelope và decoded payload.",
        "wrapped là authenticated/context-bound state blob; decode phải trả đúng original payload khi context khớp.",
        "encode/decode thành công và decoded.payload() byte-for-byte bằng serialized_state.",
        "Wrong context/version/hash/corruption => decode reject; state bytes không được accept.",
    );

    step("F7-04", "Versioned state envelope");
    info("v0.1.1 exposes the envelope API but not a public serializer for EcPqEpochRatchetState; demo payload stands in for host/domain serialized ratchet bytes.");
    let serialized_state = b"host-serialized-ratchet-state-v1".to_vec();
    let context = E2eeStateEnvelopeContext::new(
        ALICE_USER,
        ALICE_DEVICE,
        E2eeSecretRecordType::RatchetState,
        "pairwise/bob/ratchet",
        1,
        1,
    );
    let wrapped = e2ee.encode_versioned_state_envelope(&context, serialized_state.clone())?;
    show_blob("versioned state envelope", wrapped.as_slice());
    let decoded = e2ee.decode_versioned_state_envelope(&context, wrapped.as_slice())?;
    if decoded.payload().as_slice() != serialized_state.as_slice() {
        return Err(anyhow!("versioned state payload mismatch"));
    }
    pass("version/context/hash checked before state bytes are accepted");

    explain_step(
        "F7-05",
        "wrapped state envelope từ F7-04 + RollbackProtectedStateId + monotonic version store.",
        "Initial save ghi state generation đầu tiên và đồng thời ghi trusted monotonic marker ở rollback-resistant backend.",
        "marker1 generation=1 và loaded1 trusted state.",
        "loaded1 phải bind state bytes với generation mà monotonic store tin cậy.",
        "Initial save thành công và load trả generation 1.",
        "State store/monotonic store lệch nhau hoặc marker/context invalid => load/save phải fail.",
    );

    step(
        "F7-05",
        "Save + load initial rollback-protected generation",
    );
    let mut monotonic = InMemoryMonotonicVersionStore::new();
    info("InMemoryMonotonicVersionStore is test-only; production needs a rollback-resistant backend independent of normal state storage.");
    let state_id = RollbackProtectedStateId::new(
        ALICE_USER,
        ALICE_DEVICE,
        E2eeSecretRecordType::RatchetState,
        "pairwise/bob/ratchet",
        AntiRollbackDomain::RatchetState,
        "pairwise-bob-ratchet",
    );
    let marker1 = e2ee.save_initial_rollback_protected_state(
        &store,
        &mut monotonic,
        &state_id,
        wrapped.as_slice(),
    )?;
    println!(
        "[CHECK] initial rollback generation={}",
        marker1.generation()
    );
    let loaded1 = e2ee.load_rollback_protected_state(&store, &monotonic, &state_id)?;
    println!(
        "[CHECK] loaded trusted generation={}",
        loaded1.marker.generation()
    );

    explain_step(
        "F7-06",
        "loaded1 trusted generation từ F7-05 + wrapped2 state version/generation mới.",
        "Host save-next phải dùng current trusted base và advance monotonic generation đúng 1 bước.",
        "marker2 generation=2 + loaded2 state.",
        "Generation 2 trở thành trusted current state và round-trip đúng wrapped2.",
        "save_next thành công, marker2.generation()==2 và loaded2 khớp wrapped2.",
        "Generation không tăng đúng, CAS fail hoặc loaded state khác bytes đã save => rollback-protected update lỗi.",
    );

    step(
        "F7-06",
        "Advance rollback-protected state to next trusted generation",
    );

    let context2 = E2eeStateEnvelopeContext::new(
        ALICE_USER,
        ALICE_DEVICE,
        E2eeSecretRecordType::RatchetState,
        "pairwise/bob/ratchet",
        2,
        2,
    );
    let wrapped2 = e2ee.encode_versioned_state_envelope(
        &context2,
        b"host-serialized-ratchet-state-v2".as_slice(),
    )?;
    let marker2 = e2ee.save_next_rollback_protected_state(
        &store,
        &mut monotonic,
        &loaded1,
        wrapped2.as_slice(),
    )?;
    println!("[CHECK] next rollback generation={}", marker2.generation());
    if marker2.generation() != 2 {
        return Err(anyhow!("expected rollback generation 2"));
    }
    let loaded2 = e2ee.load_rollback_protected_state(&store, &monotonic, &state_id)?;
    if loaded2.marker.generation() != 2 || loaded2.state.as_slice() != wrapped2.as_slice() {
        return Err(anyhow!(
            "generation-2 rollback-protected state did not round-trip"
        ));
    }
    pass("serialized host writes advance trusted rollback generation 1 -> 2 and load the current state");

    // Negative stale-writer check is deliberately isolated from the primary demo store.
    // The source contract requires the host to serialize writes for one RollbackProtectedStateId.
    // This check proves stale CAS rejection; it is not a substitute for that host-side write lock/transaction.
    explain_step(
        "F7-07",
        "Một stale_base generation cũ + monotonic store đã advance sang generation mới.",
        "Mô phỏng hai writer cùng dựa trên old trusted generation. Sau writer đầu advance, writer cũ phải bị CAS reject.",
        "stale save_next => Err.",
        "Expected failure chứng minh stale writer không thể overwrite current rollback-protected state.",
        "Stale save bị reject bởi monotonic CAS.",
        "Nếu stale writer ghi thành công => attacker/crash có thể rollback state hoặc fork generation.",
    );

    step(
        "F7-07",
        "Reject stale rollback-protected writer",
    );

    let stale_store = DemoSecretStore::default();
    let mut stale_monotonic = InMemoryMonotonicVersionStore::new();
    let stale_id = RollbackProtectedStateId::new(
        ALICE_USER,
        ALICE_DEVICE,
        E2eeSecretRecordType::RatchetState,
        "pairwise/bob/ratchet-stale-test",
        AntiRollbackDomain::RatchetState,
        "pairwise-bob-ratchet-stale-test",
    );
    e2ee.save_initial_rollback_protected_state(
        &stale_store,
        &mut stale_monotonic,
        &stale_id,
        b"state-v1".as_slice(),
    )?;
    let stale_base =
        e2ee.load_rollback_protected_state(&stale_store, &stale_monotonic, &stale_id)?;
    e2ee.save_next_rollback_protected_state(
        &stale_store,
        &mut stale_monotonic,
        &stale_base,
        b"state-v2".as_slice(),
    )?;
    let stale_err = e2ee
        .save_next_rollback_protected_state(
            &stale_store,
            &mut stale_monotonic,
            &stale_base,
            b"stale-writer-attempt".as_slice(),
        )
        .expect_err("stale generation must be rejected");
    expected_fail(
        "stale rollback-protected writer rejected by monotonic CAS",
        &stale_err,
    );
    info("Production host must serialize writes per RollbackProtectedStateId; the stale-writer check above is isolated so it does not overwrite the primary demo state.");

    explain_step(
        "F7-08",
        "High-entropy 32-byte recovery secret + BackupExportContext(user/device/backup-id/version/time).",
        "Recovery key chỉ ở client. Context bind backup với đúng owner/device/export identity.",
        "recovery_key + backup_ctx.",
        "recovery_key dùng để seal/open backup ở F7-09/F7-10; giá trị key không được log/upload.",
        "Key length hợp lệ và context tạo được.",
        "Entropy/length không hợp lệ, context sai hoặc recovery key bị gửi lên Server/log => sai.",
    );

    step(
        "F7-08",
        "Create high-entropy backup recovery key + authenticated context",
    );
    let recovery_key = BackupRecoveryKey::from_high_entropy_bytes(vec![0x42; 32])?;
    let backup_ctx =
        BackupExportContext::new(ALICE_USER, ALICE_DEVICE, "backup-flow7-demo", 1, now_unix());
    println!("[CHECK] backup context={backup_ctx:?}");
    println!(
        "[CHECK] recovery key len={} (value never printed)",
        recovery_key.as_slice().len()
    );
    pass("recovery key remains client-side and context is explicit");

    explain_step(
        "F7-09",
        "backup_ctx + recovery_key từ F7-08 + typed E2eeSecretRecord records.",
        "Backup record được mã hóa/authenticate thành một envelope trước khi upload. Server chỉ cần ciphertext bytes.",
        "backup + backup_bytes.",
        "backup_bytes là opaque encrypted BackupExportEnvelope; raw secret records không rời client.",
        "seal_backup_records() và to_bytes() thành công.",
        "Seal/serialization fail hoặc raw secret records/recovery key bị upload => sai backup boundary.",
    );

    step(
        "F7-09",
        "Seal typed records into encrypted BackupExportEnvelope",
    );
    let backup_records = vec![
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::RatchetState,
                "pairwise/bob/ratchet",
                2,
            ),
            wrapped2.as_slice(),
        ),
        E2eeSecretRecord::new(
            E2eeSecretRecordKey::new(
                ALICE_USER,
                ALICE_DEVICE,
                E2eeSecretRecordType::TrustStore,
                "trust/bob",
                1,
            ),
            b"demo-trust-record".as_slice(),
        ),
    ];
    let backup = e2ee.seal_backup_records(backup_ctx.clone(), &recovery_key, &backup_records)?;
    let backup_bytes = backup.to_bytes()?;
    show_blob("encrypted backup envelope", &backup_bytes);
    pass("backup output is ciphertext envelope; Server needs only these bytes");

    explain_step(
        "F7-10",
        "backup_bytes từ F7-09 + exact backup_ctx + correct recovery_key; negative test dùng wrong_key.",
        "Restore chỉ thành công nếu AEAD key và context đều đúng. Wrong recovery key phải cho zero restored records/Err.",
        "restored records == backup_records; wrong_key open => Err.",
        "Valid restore phải khôi phục typed records byte-for-byte; wrong key không được trả partial plaintext.",
        "Correct key/context restore exact records và wrong key bị reject.",
        "Wrong key vẫn mở được, records khác original hoặc context mismatch bị accept => sai.",
    );

    step(
        "F7-10",
        "Restore requires exact context + recovery key; wrong key rejected",
    );
    let restored = e2ee.open_backup_records(&backup_ctx, &recovery_key, &backup_bytes)?;
    println!("[CHECK] restored typed records={}", restored.len());
    if restored != backup_records {
        return Err(anyhow!("backup restore records mismatch"));
    }
    let wrong_key = BackupRecoveryKey::from_high_entropy_bytes(vec![0x99; 32])?;
    let wrong_key_err = e2ee
        .open_backup_records(&backup_ctx, &wrong_key, &backup_bytes)
        .expect_err("wrong backup key must fail");
    expected_fail("wrong backup recovery key rejected", &wrong_key_err);
    pass("valid backup restored exactly; wrong key yields no records");

    // =====================================================================
    // F7-11 — Replay transaction drop must not persist replay marker
    // =====================================================================

    explain_step(
        "F7-11",
        "A fresh EC-PQ envelope + ReplayProtectionState transaction where the replay key is staged but the transaction is deliberately dropped without commit.",
        "Transactional replay state must follow the same durability rule as ratchet state: staging alone must not mutate durable seen-state.",
        "has_seen_ec_pq_epoch_envelope() remains false after the uncommitted transaction is dropped.",
        "This protects crash/failure paths from marking a message consumed when the receive transaction never committed.",
        "Dropped transaction leaves durable replay state unchanged.",
        "If the marker becomes durable before commit, a valid retry after crash/storage failure can be rejected as a false replay.",
    );

    step("F7-11", "Uncommitted replay transaction must not mutate durable replay state");

    let mut replay_guard_world = PairwiseWorld::setup(false)?;
    let mut replay_guard_prepared = replay_guard_world.prepare_alice_inner(b"flow7-uncommitted-replay")?;
    let replay_guard_bytes = replay_guard_prepared.envelope_bytes().to_vec();
    replay_guard_world.commit_alice_inner(&mut replay_guard_prepared)?;
    let replay_guard = EcPqEpochEnvelope::from_canonical_frame_bytes(&replay_guard_bytes)?;

    let replay_runtime = DemoRuntimeDir::new("flow7-replay-transaction")?;
    let mut replay_state = ReplayProtectionState::load_from_path(
        "flow7-replay-transaction",
        replay_runtime.replay_path("guard"),
    )?;
    {
        let mut replay_tx = replay_state.begin_transaction();
        replay_tx.stage_ec_pq_epoch_envelope(
            ALICE_DEVICE,
            &replay_guard_world.hybrid_session_id,
            &replay_guard,
        )?;
        // No commit: simulate crash/abort after staging.
    }
    if replay_state.has_seen_ec_pq_epoch_envelope(
        ALICE_DEVICE,
        &replay_guard_world.hybrid_session_id,
        &replay_guard,
    ) {
        return Err(anyhow!("uncommitted replay transaction mutated durable state"));
    }
    pass("F7-11: staged replay marker disappeared when transaction was not committed");

    // =====================================================================
    // F7-12 — Versioned-state wrong context / tamper negative checks
    // =====================================================================

    explain_step(
        "F7-12",
        "The valid versioned state envelope from F7-04, then either a wrong logical context or modified envelope bytes.",
        "State envelope authentication must bind payload to user/device/type/logical-id/version/generation and detect corruption.",
        "decode_versioned_state_envelope() returns Err for wrong context and tampered bytes.",
        "Core rejects state substitution/corruption before state bytes are accepted by the host.",
        "Both negative vectors fail closed.",
        "If either opens, persisted state can be rebound across domains or modified undetected.",
    );

    step("F7-12", "Wrong-context and tampered versioned state envelopes must fail");

    let wrong_context = E2eeStateEnvelopeContext::new(
        ALICE_USER,
        ALICE_DEVICE,
        E2eeSecretRecordType::RatchetState,
        "pairwise/other-peer/ratchet",
        1,
        1,
    );
    let wrong_context_err = e2ee
        .decode_versioned_state_envelope(&wrong_context, wrapped.as_slice())
        .expect_err("state envelope must not decode under another logical context");
    expected_fail("versioned state wrong-context rebinding rejected", &wrong_context_err);

    let mut tampered_wrapped = wrapped.as_slice().to_vec();
    let last = tampered_wrapped
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow!("empty versioned state envelope"))?;
    tampered_wrapped[last] ^= 0x01;
    let tampered_state_err = e2ee
        .decode_versioned_state_envelope(&context, &tampered_wrapped)
        .expect_err("tampered versioned state envelope must fail");
    expected_fail("versioned state tamper rejected", &tampered_state_err);

    // =====================================================================
    // F7-13 — Backup wrong context in addition to wrong key
    // =====================================================================

    explain_step(
        "F7-13",
        "Valid encrypted backup bytes + correct recovery key but a different BackupExportContext.",
        "Backup AEAD must authenticate export context as well as the recovery key. Correct key alone must not open a backup under another backup id/version/device context.",
        "open_backup_records() returns Err.",
        "The backup cannot be rebound to a different authenticated export context.",
        "Wrong context is rejected even with the right key.",
        "If it opens, backup metadata/context integrity is not enforced.",
    );

    step("F7-13", "Backup restore with wrong authenticated context must fail");
    let wrong_backup_ctx = BackupExportContext::new(
        ALICE_USER,
        ALICE_DEVICE,
        "backup-flow7-other-context",
        1,
        now_unix(),
    );
    let wrong_context_backup_err = e2ee
        .open_backup_records(&wrong_backup_ctx, &recovery_key, &backup_bytes)
        .expect_err("backup must reject wrong authenticated context");
    expected_fail("backup wrong-context restore rejected", &wrong_context_backup_err);

    println!();
    println!("======================================================================");
    println!("[FINAL FLOW 7 DATA / SECURITY CHECK]");
    println!("======================================================================");
    println!("F7-01  Typed secret-store put/get");
    println!("F7-02  Prepare valid EC-PQ message");
    println!("F7-03  Transactional receive -> commit before plaintext");
    println!("F7-04  Version/context/hash-bound state envelope");
    println!("F7-05  Initial rollback-protected generation");
    println!("F7-06  Advance trusted generation 1 -> 2");
    println!("F7-07  Stale writer -> EXPECTED Err");
    println!("F7-08  Client-side backup recovery key + context");
    println!("F7-09  Encrypted backup envelope");
    println!("F7-10  Exact restore; wrong key -> EXPECTED Err");
    println!("F7-11  Uncommitted replay marker -> NOT durable");
    println!("F7-12  Wrong-context/tampered state envelope -> EXPECTED Err");
    println!("F7-13  Backup wrong authenticated context -> EXPECTED Err");
    println!();
    println!("[PASS] FINAL: receive plaintext exposed only after transaction commit");
    println!("[PASS] FINAL: state envelope round-trip/context check succeeded");
    println!("[PASS] FINAL: rollback generation advanced and stale writer was rejected");
    println!("[PASS] FINAL: encrypted backup restored exactly with correct key");
    println!("[PASS] FINAL: wrong backup key was rejected");
    println!("[PASS] FINAL: replay/state-envelope/backup-context negative guards passed");

    finish(7);
    Ok(())
}
