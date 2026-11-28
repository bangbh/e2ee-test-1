# P1 Audit Evidence Guide

Provide the following artifacts for security review.

## Commands

Run the P1 suite:

```bash
FEATURES="production mlkem-pqcrypto" ./scripts/regression/run_p1_e2ee_hardening.sh
```

PowerShell:

```powershell
$env:FEATURES="production mlkem-pqcrypto"
./scripts/regression/run_p1_e2ee_hardening.ps1
```

Optional fuzzing with `cargo-fuzz`:

```bash
cargo install cargo-fuzz
cargo fuzz run protocol_frame_fuzz -- -max_total_time=300
cargo fuzz run backup_envelope_fuzz -- -max_total_time=300
```

## Evidence to save

- Test logs from P0 and P1.
- Fuzzing run duration, corpus path, and crash artifacts if any.
- Platform CryptoStore design: OS keystore/SQLCipher/key-wrapping boundary, AAD binding, and rollback/versioning story.
- Backup/recovery design: recovery key generation, passphrase KDF if used, cloud retention, restore anti-rollback, and UX constraints.
- Key Transparency design: log implementation, signed tree head verification, freshness policy, consistency proof policy, and fork/gossip handling.
- Logging/redaction policy showing that plaintext, room keys, recovery keys, and private keys are never logged.

## Known boundaries

Passing these P1 files does not prove that the host app has a secure production
CryptoStore, anti-rollback backend, account recovery UX, KT log, rate limits, or
metadata privacy. Those are system/backend/app responsibilities and must be
reviewed with deployment-specific evidence.
