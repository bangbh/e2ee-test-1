//! Extra compatibility smoke tests for upstream vodozemac 0.11.2.
//! The E2EE application protocol and its canonical frames are not changed here.

use vodozemac::{Ed25519PublicKey, Ed25519SecretKey};

#[test]
fn malformed_ed25519_key_lengths_are_rejected_without_panic() {
    // Both inputs decode successfully as base64 but contain 31/33 bytes, not 32.
    // vodozemac 0.11.2 explicitly fixes a panic for these cases.
    let malformed_keys = ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"];
    for bad in malformed_keys {
        let public_result = std::panic::catch_unwind(|| Ed25519PublicKey::from_base64(bad));
        assert!(matches!(public_result, Ok(Err(_))), "invalid public key must return Err, not panic");
        let secret_result = std::panic::catch_unwind(|| Ed25519SecretKey::from_base64(bad));
        assert!(matches!(secret_result, Ok(Err(_))), "invalid secret key must return Err, not panic");
    }
}

#[test]
fn ed25519_sign_verify_still_works() {
    let secret_key = Ed25519SecretKey::new();
    let message = b"SafeMeet dependency upgrade signing API smoke";
    let signature = secret_key.sign(message);
    let public_key = secret_key.public_key();
    public_key.verify(message, &signature).expect("signature must verify");
    assert!(public_key.verify(b"different message", &signature).is_err());
}
