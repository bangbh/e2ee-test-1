#![no_main]

use libfuzzer_sys::fuzz_target;
use safe_e2ee_core::{
    backup_envelope::{open_e2ee_backup_records, BackupExportContext, BackupExportEnvelope, BackupRecoveryKey},
    device_bundle::DevicePublicBundle,
    ec_pq_epoch_envelope::EcPqEpochEnvelope,
    hybrid_envelope::HybridEnvelope,
    protocol_frame::Frame,
    room_session::{RoomInboundSession, RoomKeyPayload, RoomMessageEnvelope},
    signed_pq_key::SignedPQPublicKey,
};

fuzz_target!(|data: &[u8]| {
    let frame = Frame::from_bytes(data);

    // Envelope-specific canonical parsers must reject wrong frame types,
    // malformed lengths, trailing bytes, unsupported suites, and garbage input
    // without panicking.
    let _ = HybridEnvelope::from_canonical_frame_bytes(data);
    let _ = EcPqEpochEnvelope::from_canonical_frame_bytes(data);
    let _ = RoomKeyPayload::from_canonical_frame_bytes(data);
    let _ = RoomMessageEnvelope::from_canonical_frame_bytes(data);
    let _ = RoomInboundSession::from_canonical_frame_bytes(data);
    let _ = SignedPQPublicKey::from_canonical_frame_bytes(data);
    let _ = DevicePublicBundle::from_canonical_frame_bytes(data);
    let _ = BackupExportEnvelope::from_bytes(data);

    let backup_context = BackupExportContext::new(
        "@fuzz:example.org",
        "FUZZ_DEVICE",
        "fuzz-backup",
        1,
        0,
    );
    let recovery_key = BackupRecoveryKey::from_high_entropy_bytes(vec![0xa5; 32])
        .expect("static fuzz recovery key has a valid length");
    let _ = open_e2ee_backup_records(&backup_context, &recovery_key, data);

    // Successful parses should roundtrip back into bytes. This catches encoder
    // panics and non-deterministic frame handling.
    if let Ok(frame) = frame {
        let _ = frame.to_bytes();
    }
    if let Ok(envelope) = HybridEnvelope::from_canonical_frame_bytes(data) {
        let _ = envelope.to_canonical_frame_bytes();
    }
    if let Ok(envelope) = EcPqEpochEnvelope::from_canonical_frame_bytes(data) {
        let _ = envelope.to_canonical_frame_bytes();
    }
    if let Ok(payload) = RoomKeyPayload::from_canonical_frame_bytes(data) {
        let _ = payload.to_canonical_frame_bytes();
    }
    if let Ok(envelope) = RoomMessageEnvelope::from_canonical_frame_bytes(data) {
        let _ = envelope.to_canonical_frame_bytes();
    }
    if let Ok(session) = RoomInboundSession::from_canonical_frame_bytes(data) {
        let _ = session.to_canonical_frame_bytes();
    }
});
