# Safe E2EE Core

Production-candidate client-side E2EE core extracted from the original playground package.

This repository intentionally separates:

- **E2EE core**: identity verification, PQ/classical session setup, ratchets, replay protection, room-key encryption, secret/state contracts.
- **System/backend/app responsibilities**: authentication, device registry, message relay, production secure storage, rollback protection, push, admin, and deployment.

The server must relay ciphertext and public state only. It must not hold private keys, room keys, ratchet state, replay state, or plaintext.

## Production validation

```powershell
cargo fmt
cargo check --no-default-features --features production
cargo test --no-default-features --features production
```

The following combinations must fail:

```powershell
cargo check --no-default-features --features "production test-support"
cargo check --no-default-features --features "production legacy-migration"
cargo check --no-default-features --features "production kyber-legacy"
cargo check --no-default-features --features "production post-quantum-all"
cargo check --no-default-features --features "production mlkem-rustcrypto"
```

## Production entrypoint

Application code should use:

```rust
use safe_e2ee_core::production::prelude::*;

let e2ee = ProductionE2eeContext::new();
```

Do not call compatibility or legacy parsing helpers from production application code.

## Removed from production package

The following original playground artifacts were removed from this production-candidate package:

- interactive demo modules
- generated key material folders
- local store snapshots
- `.bak` files
- serialized demo artifact folders
- Git metadata from the uploaded zip

Test-support modules are still available only for tests and are not compiled into the production build.

## Phase 7 — Parser / Envelope Negative Vectors

Phase 7 adds deterministic negative-vector tests for the E2EE wire-format boundary. It checks malformed MPQFRAME headers, length-prefix corruption, trailing bytes, frame-type confusion, legacy downgrade attempts, and parser mutation smoke cases.

Run:

```powershell
cargo test --no-default-features --features production --test phase7_parser_envelope_negative_vectors
```


## Phase 8 — Key Transparency / Cross-Signing Verification Interface

Phase 8 adds `identity_verification`, an E2EE-side interface for evaluating
identity evidence supplied by app/system layers. It does not implement a real
key-transparency backend. Instead it defines fail-closed verification result
objects and traits for cross-signing and key-transparency proof verification.

Run the Phase 8 test:

```powershell
cargo test --no-default-features --features production --test phase8_key_transparency_cross_signing_interface
```

For the full Phase 1–8 production check on Windows, either run the commands in
`test_phase8.ps1` manually or run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\test_phase8.ps1
```

## Phase 9 — Backup / Export Encryption Envelope

Phase 9 adds `backup_envelope`, an E2EE-side encrypted backup/export envelope for typed `E2eeSecretRecord` values. The server/cloud stores only opaque encrypted bytes. Recovery keys and plaintext secret records remain on the client side.

Run:

```powershell
cargo test --no-default-features --features production --test phase9_backup_export_encryption_envelope
```

See `PHASE9_BACKUP_EXPORT_ENCRYPTION_ENVELOPE.md` for the boundary and usage details.

## Phase 10 — Release Hygiene / Audit Prep

Phase 10 adds production-candidate release hygiene, audit preparation, CI
example files, and a machine-checkable packaging test.

Run:

```powershell
cargo test --no-default-features --features production --test phase10_release_hygiene_audit_prep
python .\scripts\check_release_hygiene.py
```

For all checks:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\run_production_checks.ps1
```

On Linux/macOS:

```bash
./scripts/run_production_checks.sh
```

See `PHASE10_RELEASE_HYGIENE_AUDIT_PREP.md`, `RELEASE_CHECKLIST.md`,
`SECURITY.md`, and `AUDIT_PREP.md` before pushing to GitLab.
