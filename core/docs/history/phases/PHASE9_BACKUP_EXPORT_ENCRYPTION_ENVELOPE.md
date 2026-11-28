# Phase 9 — Backup / Export Encryption Envelope

Phase 9 defines the E2EE-side cryptographic envelope for exporting or backing up local E2EE secret/state records.

## Boundary

### CLIENT E2EE does

- Accept typed `E2eeSecretRecord` values from the local client state layer.
- Require a high-entropy `BackupRecoveryKey` supplied by the host app.
- Derive an export encryption key using HKDF-SHA256 with per-backup salt.
- Encrypt records using XChaCha20-Poly1305.
- Bind public backup metadata as AEAD AAD:
  - owner user id
  - owner device id
  - backup id
  - backup version
  - schema version
  - created timestamp
  - salt
  - nonce
- Reject wrong recovery key, wrong expected context, tampering, malformed envelope, and records from another owner device.

### SYSTEM / APP / SERVER does

- Generate or derive the recovery key from user UX.
- Use a memory-hard KDF such as Argon2/scrypt if the key comes from a human password.
- Upload/download/store backup envelope bytes.
- Own cloud backup, restore UX, account recovery, retention policy, and anti-rollback strategy.
- Never send recovery key or plaintext records to the server.

## Main API

```rust
use safe_e2ee_core::backup_envelope::{
    BackupExportContext,
    BackupRecoveryKey,
    seal_e2ee_backup_records,
    open_e2ee_backup_records,
};

let context = BackupExportContext::new(
    "@alice:example.org",
    "ALICE_PHONE",
    "alice-backup-1",
    1,
    1_780_000_000,
);
let recovery_key = BackupRecoveryKey::from_high_entropy_bytes(vec![7u8; 32])?;
let envelope = seal_e2ee_backup_records(context.clone(), &recovery_key, &records)?;
let envelope_bytes = envelope.to_bytes()?;

// Server/cloud stores only envelope_bytes.

let restored = open_e2ee_backup_records(&context, &recovery_key, &envelope_bytes)?;
```

Production apps may also call the wrapper methods on `ProductionE2eeContext`:

```rust
let e2ee = ProductionE2eeContext::new();
let envelope = e2ee.seal_backup_records(context.clone(), &recovery_key, &records)?;
let restored = e2ee.open_backup_records(&context, &recovery_key, &envelope.to_bytes()?)?;
```

## Tests

Run:

```powershell
cargo test --no-default-features --features production --test phase9_backup_export_encryption_envelope
```

The test covers:

- roundtrip backup encrypt/restore
- opaque server-stored ciphertext does not contain plaintext secret strings
- wrong recovery key rejection
- wrong user/device context rejection
- wrong backup version rejection
- tamper rejection
- cross-owner record rejection
- minimum recovery key length
- AAD changes when context changes
