# P3 E2EE Productionization

P3 assumes P0, P1, and P2 are already applied.

P3 is not a new cryptographic primitive. It adds operational hardening around the E2EE core so production deployments can migrate, persist, test, observe, and audit state safely.

## Added in P3

- `src/e2ee_state_envelope.rs`
  - Canonical `MPQSTATE` state envelope.
  - Stable version number.
  - Record type, record id, owner user/device, logical version, rollback generation.
  - SHA-256 payload hash.
  - Decode requires expected context in production paths.

- `src/e2ee_security_event.rs`
  - Redacted security event vocabulary.
  - Safe `Debug` output for logs/counters.
  - No plaintext, keys, ciphertext blobs, or raw identifiers.

- Production wrappers
  - `ProductionE2eeContext::encode_versioned_state_envelope(...)`
  - `ProductionE2eeContext::decode_versioned_state_envelope(...)`
  - `ProductionE2eeContext::inspect_versioned_state_envelope(...)`
  - `ProductionE2eeContext::security_event(...)`

- Tests
  - `tests/e2ee_p3_versioned_state_envelope.rs`
  - `tests/e2ee_p3_security_event_redaction.rs`

- Test vector
  - `docs/test_vectors/e2ee_state_envelope_v1.json`

- Gate scripts
  - `scripts/run_p3_e2ee_productionization.ps1`
  - `scripts/run_p3_e2ee_productionization.sh`

## How to run

```powershell
cargo fmt
cargo test --features mlkem-pqcrypto e2ee_p3_versioned_state_envelope
cargo test --features mlkem-pqcrypto e2ee_p3_security_event_redaction
cargo test --features "production mlkem-pqcrypto"
.\scripts\run_p3_e2ee_productionization.ps1 -ProjectRoot .
```

## How to use the state envelope

Before storing rollback-protected state, wrap serialized state bytes:

```rust
let context = E2eeStateEnvelopeContext::new(
    "@alice:example.org",
    "ALICE_PHONE",
    E2eeSecretRecordType::VerifiedRoomState,
    "room/!room:example.org/verified_state",
    record_version,
    rollback_generation,
);

let envelope = ProductionE2eeContext::new()
    .encode_versioned_state_envelope(&context, serialized_state)?;
```

Then store `envelope` through the P1 rollback-protected store. On load, decode with the expected context:

```rust
let opened = ProductionE2eeContext::new()
    .decode_versioned_state_envelope(&context, loaded_bytes.as_slice())?;
```

## Production rule

Use `inspect_versioned_state_envelope(...)` only for migration or diagnostics. Normal production load paths should use `decode_versioned_state_envelope(...)` with an expected context.

## Remaining post-P3 work

- Real platform secure-store adapters.
- Crash-injection integration tests against the real storage backend.
- Full migration tool from legacy persisted states to `MPQSTATE` envelopes.
- External cryptographic audit.
