#![cfg(feature = "mlkem-pqcrypto")]

use safe_e2ee_core::e2ee_state_transaction::{
    stage_production_receive_state_batch, verify_production_receive_state_batch,
    E2eeStateTransaction, InMemoryE2eeStateTransaction,
};

#[test]
fn failing_commit_never_publishes_partial_receive_batch() {
    for version in 1u64..=128 {
        let mut tx = InMemoryE2eeStateTransaction::new_failing_commit();
        stage_production_receive_state_batch(
            &mut tx,
            "@alice:example.org",
            "ALICE_DEVICE",
            "BOB_DEVICE",
            "session-1",
            version,
            format!("ratchet-state-{version}").into_bytes(),
            format!("replay-state-{version}").into_bytes(),
        )
        .unwrap();

        assert_eq!(tx.staged_records().len(), 3);
        assert!(tx.commit().is_err());
        assert!(tx.committed_records().is_empty());
    }
}

#[test]
fn committed_receive_batch_is_digest_bound_and_self_consistent() {
    for version in 1u64..=128 {
        let mut tx = InMemoryE2eeStateTransaction::new();
        stage_production_receive_state_batch(
            &mut tx,
            "@alice:example.org",
            "ALICE_DEVICE",
            "BOB_DEVICE",
            "session-1",
            version,
            vec![version as u8; 64],
            vec![(version as u8).wrapping_mul(3); 48],
        )
        .unwrap();
        tx.commit().unwrap();
        verify_production_receive_state_batch(tx.committed_records()).unwrap();
    }
}
