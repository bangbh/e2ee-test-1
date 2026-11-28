#![no_main]

use libfuzzer_sys::fuzz_target;
use safe_e2ee_core::backup_envelope::{
    open_e2ee_backup_records, BackupExportContext, BackupExportEnvelope, BackupRecoveryKey,
};

fuzz_target!(|data: &[u8]| {
    // Parse-only path: malformed envelopes must fail closed without panic.
    let parsed = BackupExportEnvelope::from_bytes(data);

    let context = BackupExportContext::new(
        "@fuzz:example.org",
        "FUZZ_DEVICE",
        "fuzz-backup",
        1,
        0,
    );
    let recovery_key = BackupRecoveryKey::from_high_entropy_bytes(vec![0xa5; 32])
        .expect("static fuzz recovery key has a valid length");

    // Authenticated open path: arbitrary bytes must never import partial records
    // or bypass backup AAD validation.
    let _ = open_e2ee_backup_records(&context, &recovery_key, data);

    // If parsing succeeds, serialization should remain deterministic and the
    // authenticated open with the fixed context may still fail safely.
    if let Ok(envelope) = parsed {
        let _ = envelope.to_bytes();
    }
});
