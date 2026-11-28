use crate::device_bundle::{DevicePublicBundle, ExpectedDeviceIdentity};
use crate::mldsa_identity::MLDSAIdentityKeyPair;
use crate::pq::PQKeyPair;
use crate::trust_store::TrustStore;

use vodozemac::olm::Account;

pub fn verify_and_pin_true_bundles(
    alice_public_bundle: &DevicePublicBundle,
    bob_public_bundle: &DevicePublicBundle,
    downloaded_alice_bundle: &DevicePublicBundle,
    downloaded_bob_bundle: &DevicePublicBundle,
) -> anyhow::Result<(TrustStore, TrustStore)> {
    let mut alice_trust_store = TrustStore::load("alice")?;
    let mut bob_trust_store = TrustStore::load("bob")?;

    // Alice expected to talk to Bob's known user/device identity.
    // The expected identity is taken from Alice's conversation/device-list context,
    // not from the downloaded bundle itself.
    alice_trust_store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(&bob_public_bundle.user_id, &bob_public_bundle.device_id),
        downloaded_bob_bundle,
    )?;

    // Bob expected to talk to Alice's known user/device identity.
    bob_trust_store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(&alice_public_bundle.user_id, &alice_public_bundle.device_id),
        downloaded_alice_bundle,
    )?;

    let alice_view_safety_number =
        TrustStore::safety_number(alice_public_bundle, downloaded_bob_bundle);

    let bob_view_safety_number =
        TrustStore::safety_number(downloaded_alice_bundle, bob_public_bundle);

    println!();
    println!("Alice downloaded, dual-verified, and TOFU-pinned Bob DevicePublicBundle");
    println!("Bob downloaded, dual-verified, and TOFU-pinned Alice DevicePublicBundle");
    println!("Each bundle was verified with Ed25519 + ML-DSA signatures");
    println!("Each bundle carries a signed ML-KEM-768 public key");
    println!("Alice safety number: {}", alice_view_safety_number);
    println!("Bob safety number:   {}", bob_view_safety_number);

    if alice_view_safety_number != bob_view_safety_number {
        anyhow::bail!(
            "Safety number mismatch. Alice and Bob do not see the same identity material."
        );
    }

    println!("Safety numbers match");

    Ok((alice_trust_store, bob_trust_store))
}

pub fn run_malicious_bob_replacement_test(
    alice_trust_store: &mut TrustStore,
    bob_user_id: &str,
    bob_device_id: &str,
) -> anyhow::Result<()> {
    println!();
    println!("================ Negative test: TOFU detects identity replacement ================");

    let mut mallory_as_bob = Account::new();
    let mallory_mldsa_identity = MLDSAIdentityKeyPair::new();

    mallory_as_bob.generate_one_time_keys(1);

    let mallory_bob_one_time_key = *mallory_as_bob
        .one_time_keys()
        .values()
        .next()
        .expect("Mallory-as-Bob must have one-time key");

    let mallory_bob_pq_for_bundle = PQKeyPair::new();

    let malicious_bob_bundle = DevicePublicBundle::create(
        bob_user_id,
        bob_device_id,
        &mallory_as_bob,
        &mallory_mldsa_identity,
        mallory_bob_one_time_key,
        &mallory_bob_pq_for_bundle.pk,
    )?;

    // This only proves the malicious bundle is internally valid.
    // It does not prove that Alice should trust this as Bob.
    malicious_bob_bundle
        .verify_expected(ExpectedDeviceIdentity::new(bob_user_id, bob_device_id))?;

    println!("Malicious Bob bundle is internally dual-signature valid");

    match alice_trust_store.verify_or_pin_expected_bundle(
        ExpectedDeviceIdentity::new(bob_user_id, bob_device_id),
        &malicious_bob_bundle,
    ) {
        Ok(()) => {
            anyhow::bail!("TOFU FAILURE: malicious Bob replacement was accepted");
        }
        Err(error) => {
            println!("TOFU correctly rejected malicious Bob replacement");
            println!("Detected error: {}", error);
        }
    }

    println!("Negative TOFU test passed");

    Ok(())
}
