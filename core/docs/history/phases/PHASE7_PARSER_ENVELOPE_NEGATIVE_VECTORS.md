# Phase 7 — Parser / Envelope Fuzzing & Negative Vectors

Phase 7 hardens the E2EE core at the wire-format boundary.

This phase does not add a server and does not change the cryptographic primitives. It adds deterministic CI tests that exercise malformed canonical frames, envelope type confusion, legacy downgrade attempts, length-prefix corruption, and mutation-based parser smoke checks.

## Boundary

- **Server/system responsibility:** relay bytes, store ciphertext, expose public metadata, and never decrypt.
- **Client E2EE responsibility:** reject malformed/corrupted/legacy/downgraded frames before plaintext is exposed or state is committed.

## What is tested

`tests/phase7_parser_envelope_negative_vectors.rs` covers:

1. Truncated MPQFRAME inputs.
2. Bad frame magic.
3. Unknown protocol version.
4. Unknown cipher suite.
5. Unknown frame type.
6. Non-zero reserved field.
7. Trailing bytes after frame payload.
8. Global payload length mismatch.
9. Envelope-internal length mismatch.
10. Frame-type confusion across parser classes.
11. Legacy payload rejection on production canonical paths.
12. Production `E2eePolicy::ensure_canonical_frame` boundary.
13. Deterministic mutation smoke test to ensure parsers do not panic.
14. Canonical roundtrip sanity checks to ensure valid messages still parse.

## Why this matters

E2EE protocol security is not only about primitives such as ML-KEM, ML-DSA, X25519, HKDF, or AEAD. Production failures often happen at the parser and encoding boundary:

- accepting a legacy payload in production;
- parsing a message under the wrong frame type;
- accepting trailing bytes;
- trusting a malformed length prefix;
- panicking on hostile network input;
- allowing server-driven downgrade paths.

Phase 7 makes these failure modes explicit in CI.

## How to run

```powershell
cargo fmt
cargo check --no-default-features --features production
cargo test --no-default-features --features production --test phase7_parser_envelope_negative_vectors
```

Or run the full phase script:

```powershell
.\test_phase7.ps1
```

## Not a replacement for real fuzzing

The deterministic mutation test is useful for CI and regression prevention, but it is not a full replacement for `cargo-fuzz` or an external security audit. A future hardening phase should add libFuzzer/AFL harnesses for:

- `Frame::from_bytes`
- `HybridEnvelope::from_canonical_frame_bytes`
- `GeneralSparseTripleEnvelope::from_canonical_frame_bytes`
- `RoomKeyPayload::from_canonical_frame_bytes`
- `RoomInboundSession::from_canonical_frame_bytes`
- `RoomMessageEnvelope::from_canonical_frame_bytes`
- `DevicePublicBundle::from_canonical_frame_bytes`
