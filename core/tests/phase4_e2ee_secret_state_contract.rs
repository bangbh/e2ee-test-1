use safe_e2ee_core::e2ee_secret_store::{
    e2ee_secret_aad_v2, e2ee_secret_key, e2ee_secret_namespace, E2eeSecretRecord,
    E2eeSecretRecordKey, E2eeSecretRecordType, SecretBytes,
};

#[test]
fn phase4_secret_record_key_derives_canonical_namespace_key_and_aad() {
    let key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RoomSession,
        "room/!room:example.org/session-1",
        9,
    );

    assert_eq!(
        key.namespace(),
        e2ee_secret_namespace("@alice:example.org", "ALICE_DEVICE")
    );
    assert_eq!(
        key.storage_key(),
        e2ee_secret_key(
            E2eeSecretRecordType::RoomSession,
            "room/!room:example.org/session-1"
        )
    );
    assert_eq!(
        key.aad(),
        e2ee_secret_aad_v2(
            E2eeSecretRecordType::RoomSession,
            "@alice:example.org",
            "ALICE_DEVICE",
            "room/!room:example.org/session-1",
            9,
        )
    );
}

#[test]
fn phase4_aad_changes_when_security_scope_changes() {
    let base = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE/olm-session",
        1,
    );
    let different_user = E2eeSecretRecordKey::new(
        "@mallory:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE/olm-session",
        1,
    );
    let different_device = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_LAPTOP",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE/olm-session",
        1,
    );
    let different_record = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RatchetState,
        "session/@carol:example.org/CAROL_PHONE/olm-session",
        1,
    );
    let different_version = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RatchetState,
        "session/@bob:example.org/BOB_PHONE/olm-session",
        2,
    );

    assert_ne!(base.aad(), different_user.aad());
    assert_ne!(base.aad(), different_device.aad());
    assert_ne!(base.aad(), different_record.aad());
    assert_ne!(base.aad(), different_version.aad());
}

#[test]
fn phase4_secret_debug_redacts_plaintext() {
    let secret = SecretBytes::from(b"do-not-log-this-room-key".as_slice());
    let rendered = format!("{secret:?}");

    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("do-not-log-this-room-key"));
}

#[test]
fn phase4_record_debug_redacts_secret_payload() {
    let key = E2eeSecretRecordKey::new(
        "@alice:example.org",
        "ALICE_DEVICE",
        E2eeSecretRecordType::RoomMessageKey,
        "room/!room:example.org/message-key-1",
        1,
    );
    let record = E2eeSecretRecord::new(key, b"room-message-key-secret".as_slice());
    let rendered = format!("{record:?}");

    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("room-message-key-secret"));
}

#[test]
fn phase4_high_sensitivity_classification_marks_key_material() {
    assert!(E2eeSecretRecordType::MlKemIdentitySecret.is_highly_sensitive());
    assert!(E2eeSecretRecordType::RoomMessageKey.is_highly_sensitive());
    assert!(E2eeSecretRecordType::RatchetState.is_highly_sensitive());

    assert!(!E2eeSecretRecordType::ReplayState.is_highly_sensitive());
    assert!(!E2eeSecretRecordType::DeviceListState.is_highly_sensitive());
}
