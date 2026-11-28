//! Flow 3 - Alice <-> Bob 1:1 messaging
//! Run: cargo run --example flow_3 --no-default-features --features production

#![cfg(feature = "mlkem-pqcrypto")]

mod support;

use anyhow::{anyhow, Result};
use safe_e2ee_core::e2ee_state_transaction::TransactionalDecryptResult;
use support::*;

fn main() -> Result<()> {
    banner(3, "Alice ↔ Bob 1:1 messaging");
    let mut world = PairwiseWorld::setup(false)?;
    info(format!(
        "Flow 2 prerequisite OK, hybrid_session_id={}",
        world.hybrid_session_id
    ));

    let plaintext = b"Flow 3 message from Alice to Bob";

    step(
        "F3-01",
        "Prepare outbound message without advancing sender state",
    );
    let mut prepared = world.prepare_alice_inner(plaintext)?;
    println!(
        "[CHECK] prepared.message_number={}",
        prepared.message_number()
    );
    show_blob("prepared EC-PQ envelope", prepared.envelope_bytes());
    let inner = prepared.envelope_bytes().to_vec();
    pass("ciphertext prepared; ratchet commit chưa được gọi");

    step("F3-02", "Durable-stage outbound intent/ciphertext");
    let mut journal = DemoOutboundJournal::default();
    journal.stage(&inner);
    println!("[CHECK] durable-demo journal count={}", journal.len());
    pass("outbound bytes đã được stage trước ratchet commit");

    step("F3-03", "Commit sender ratchet");
    world.commit_alice_inner(&mut prepared)?;
    pass("commit_ec_pq_epoch_message thành công");

    step(
        "F3-04..F3-05",
        "Outer Olm encrypt và Server relay opaque ciphertext",
    );
    let outer = world.alice_session.encrypt(&inner)?;
    world.server.relay_olm(outer.clone());
    let delivered = world.server.pop_olm()?;
    pass("Server chỉ relay OlmMessage; không có plaintext/ratchet state");

    step("F3-06", "Bob outer Olm decrypt");
    let received_inner = world.bob_session.decrypt(&delivered)?;
    show_blob("Bob recovered inner EC-PQ envelope", &received_inner);
    if received_inner != inner {
        return Err(anyhow!(
            "outer Olm decrypt did not recover original inner bytes"
        ));
    }
    pass("outer decrypt recovered exact canonical inner envelope");

    step("F3-07", "Transactional EC-PQ decrypt");
    let result = world.bob_open_inner_transactional(&received_inner)?;
    match &result {
        TransactionalDecryptResult::CommittedPlaintext(p) => {
            println!("[CHECK] plaintext={:?}", String::from_utf8_lossy(p));
        }
        TransactionalDecryptResult::Buffered => println!("[CHECK] result=Buffered"),
    }
    require_plaintext(result, plaintext)?;
    pass("plaintext được trả ra sau authenticated transactional commit");

    step("F3-08", "Expose plaintext cho UI sau commit");
    println!("[UI] {}", String::from_utf8_lossy(plaintext));
    pass("UI exposure nằm sau CommittedPlaintext");

    step("F3-09", "Replay exact outer Olm ciphertext must fail");
    info("Negative test: gửi lại chính OlmMessage đã được Bob xử lý. Core/Olm layer phải reject hoặc E2EE replay layer phải reject inner envelope.");

    let outer_replay_rejected = match world.bob_session.decrypt(&delivered) {
        Err(err) => {
            expected_fail("outer Olm replay rejected at Olm/session layer", &err);
            true
        }
        Ok(replayed_inner) => {
            match world.bob_open_inner_transactional(&replayed_inner) {
                Err(err) => {
                    expected_fail("outer replay reached E2EE layer and was rejected as duplicate", &err);
                    true
                }
                Ok(TransactionalDecryptResult::CommittedPlaintext(_)) => false,
                Ok(TransactionalDecryptResult::Buffered) => false,
            }
        }
    };

    if !outer_replay_rejected {
        return Err(anyhow!("exact outer Olm replay was not rejected"));
    }
    pass("exact 1:1 ciphertext replay did not expose plaintext twice");

    step("F3-BIDI", "Bob reply trên cùng hybrid session");
    let reply = b"Flow 3 reply from Bob to Alice";
    let bob_outer = world.bob_send_olm(reply)?;
    let result = world.alice_receive_olm(&bob_outer)?;
    require_plaintext(result, reply)?;
    pass("bidirectional 1:1 messaging hoạt động trên cùng hybrid_session_id");

    finish(3);
    Ok(())
}
