#![cfg(feature = "mlkem-pqcrypto")]

mod common;
use common::e2ee_test_world::*;

/// Regression for the P0 crossed-send issue found during static review.
/// Both endpoints create a valid message before either side receives the peer
/// message. Each receiver must authenticate the message using its bounded
/// retained EC receiving-key history.
#[test]
fn sprint1_crossed_send_roundtrips_in_both_directions() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    let alice_plaintext = b"Sprint 1 crossed send: Alice to Bob";
    let bob_plaintext = b"Sprint 1 crossed send: Bob to Alice";

    let (_alice_envelope, alice_olm) = world.alice_encrypt_to_bob(alice_plaintext)?;
    let (_bob_envelope, bob_olm) = world.bob_encrypt_to_alice(bob_plaintext)?;

    let bob_result = world.bob_receive_from_alice(&alice_olm)?;
    let alice_result = world.alice_receive_from_bob(&bob_olm)?;

    expect_plaintext(bob_result, alice_plaintext);
    expect_plaintext(alice_result, bob_plaintext);

    Ok(())
}

/// A second crossed-send round verifies that receiving the first pair updates
/// peer EC state without discarding the local keys still needed by the next
/// bidirectional exchange.
#[test]
fn sprint1_repeated_crossed_sends_remain_synchronized() -> Result<()> {
    let mut world = AliceBobWorld::setup()?;

    for round in 0..4u8 {
        let alice_plaintext = vec![b'A', round];
        let bob_plaintext = vec![b'B', round];

        let (_, alice_olm) = world.alice_encrypt_to_bob(&alice_plaintext)?;
        let (_, bob_olm) = world.bob_encrypt_to_alice(&bob_plaintext)?;

        let bob_result = world.bob_receive_from_alice(&alice_olm)?;
        let alice_result = world.alice_receive_from_bob(&bob_olm)?;

        expect_plaintext(bob_result, &alice_plaintext);
        expect_plaintext(alice_result, &bob_plaintext);
    }

    Ok(())
}
