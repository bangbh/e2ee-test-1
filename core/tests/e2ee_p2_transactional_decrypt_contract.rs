use anyhow::Result;
use safe_e2ee_core::e2ee_state_transaction::{
    commit_transaction_or_zeroize_plaintext, commit_transaction_or_zeroize_plaintexts,
    stage_production_receive_commit_markers, E2eeStateTransaction, InMemoryE2eeStateTransaction,
};
use safe_e2ee_core::room_session::{RoomInboundSession, RoomOutboundSession};

fn is_zeroized(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

#[test]
fn failing_receive_state_commit_zeroizes_plaintext_and_publishes_no_records() -> Result<()> {
    let mut tx = InMemoryE2eeStateTransaction::new_failing_commit();

    stage_production_receive_commit_markers(
        &mut tx,
        "@bob:example.org",
        "BOB_PHONE",
        "ALICE_PHONE",
        "olm-session-1",
    )?;

    assert_eq!(tx.staged_records().len(), 3);
    assert!(tx.committed_records().is_empty());

    let mut plaintext = b"this plaintext must never be delivered after commit failure".to_vec();
    let commit_result = commit_transaction_or_zeroize_plaintext(&mut tx, &mut plaintext);

    assert!(commit_result.is_err());
    assert!(is_zeroized(&plaintext));
    assert!(tx.committed_records().is_empty());
    assert_eq!(tx.staged_records().len(), 3);
    assert!(!tx.is_closed());

    tx.rollback()?;
    assert!(tx.is_closed());
    assert!(tx.staged_records().is_empty());
    assert!(tx.committed_records().is_empty());

    Ok(())
}

#[test]
fn failing_receive_state_commit_zeroizes_plaintext_batch() -> Result<()> {
    let mut tx = InMemoryE2eeStateTransaction::new_failing_commit();

    stage_production_receive_commit_markers(
        &mut tx,
        "@bob:example.org",
        "BOB_PHONE",
        "ALICE_PHONE",
        "olm-session-1",
    )?;

    let mut plaintexts = vec![
        b"pending plaintext 1".to_vec(),
        b"pending plaintext 2".to_vec(),
    ];
    let commit_result = commit_transaction_or_zeroize_plaintexts(&mut tx, &mut plaintexts);

    assert!(commit_result.is_err());
    assert!(plaintexts.iter().all(|plaintext| is_zeroized(plaintext)));
    assert!(tx.committed_records().is_empty());

    Ok(())
}

#[test]
fn successful_receive_state_commit_allows_plaintext_release() -> Result<()> {
    let mut tx = InMemoryE2eeStateTransaction::new();

    stage_production_receive_commit_markers(
        &mut tx,
        "@bob:example.org",
        "BOB_PHONE",
        "ALICE_PHONE",
        "olm-session-1",
    )?;

    let mut plaintext = b"deliver only after commit".to_vec();

    commit_transaction_or_zeroize_plaintext(&mut tx, &mut plaintext)?;

    assert_eq!(plaintext.as_slice(), b"deliver only after commit");
    assert!(tx.is_closed());
    assert!(tx.staged_records().is_empty());
    assert_eq!(tx.committed_records().len(), 3);

    Ok(())
}

#[test]
fn room_prepare_decrypt_does_not_mutate_until_commit() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(
        "!transactional-room:example.org",
        "@alice:example.org",
        "ALICE_PHONE",
    );
    let room_key = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);

    let message = outbound.encrypt_next(b"hello after commit")?;
    let before_index = inbound.current_index;
    let before_chain_key = inbound.chain_key;

    let prepared = inbound.prepare_decrypt(&message)?;

    assert_eq!(inbound.current_index, before_index);
    assert_eq!(inbound.chain_key, before_chain_key);
    assert_eq!(prepared.staged_session().current_index, before_index + 1);

    let plaintext = prepared.commit(&mut inbound)?;

    assert_eq!(plaintext.as_slice(), b"hello after commit");
    assert_eq!(inbound.current_index, before_index + 1);
    assert_ne!(inbound.chain_key, before_chain_key);

    Ok(())
}

#[test]
fn stale_room_decrypt_step_cannot_commit_after_state_advanced() -> Result<()> {
    let mut outbound = RoomOutboundSession::new(
        "!transactional-room:example.org",
        "@alice:example.org",
        "ALICE_PHONE",
    );
    let room_key = outbound.room_key_payload();
    let mut inbound = RoomInboundSession::from_room_key_payload(room_key);

    let message_0 = outbound.encrypt_next(b"message-0")?;
    let message_1 = outbound.encrypt_next(b"message-1")?;

    let prepared_for_message_0 = inbound.prepare_decrypt(&message_0)?;

    let plaintext_1 = inbound.decrypt(&message_1)?;
    assert_eq!(plaintext_1.as_slice(), b"message-1");

    let stale_commit = prepared_for_message_0.commit(&mut inbound);
    assert!(stale_commit.is_err());

    Ok(())
}
