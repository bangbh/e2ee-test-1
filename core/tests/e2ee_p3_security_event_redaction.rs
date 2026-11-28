use safe_e2ee_core::e2ee_security_event::{E2eeSecurityEvent, E2eeSecurityEventKind};
use safe_e2ee_core::production::prelude::ProductionE2eeContext;

#[test]
fn p3_security_event_debug_redacts_raw_identifiers() {
    let event = E2eeSecurityEvent::new(
        E2eeSecurityEventKind::RoomKeyReceiveRejectedStateHashMismatch,
        "state hash mismatch",
    )
    .with_room("!secret-room:example.org")
    .with_user("@alice:example.org")
    .with_device("ALICE_PHONE")
    .with_session("SESSION_SECRET_ID");

    let debug = format!("{event:?}");

    assert!(debug.contains("room_key_receive_rejected_state_hash_mismatch"));
    assert!(debug.contains("room#"));
    assert!(debug.contains("user#"));
    assert!(debug.contains("device#"));
    assert!(debug.contains("session#"));

    assert!(!debug.contains("!secret-room:example.org"));
    assert!(!debug.contains("@alice:example.org"));
    assert!(!debug.contains("ALICE_PHONE"));
    assert!(!debug.contains("SESSION_SECRET_ID"));
}

#[test]
fn p3_production_context_constructs_redacted_security_events() {
    let e2ee = ProductionE2eeContext::new();
    let event = e2ee
        .security_event(
            E2eeSecurityEventKind::RollbackMarkerMismatch,
            "monotonic marker mismatch",
        )
        .with_user("@alice:example.org");

    assert_eq!(event.metric_key(), "rollback_marker_mismatch");
    let debug = format!("{event:?}");
    assert!(!debug.contains("@alice:example.org"));
    assert!(debug.contains("user#"));
}
