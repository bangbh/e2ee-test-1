# Protocol Security Specification

This document summarizes the production security model implemented by `safe-e2ee-core`. It is intended for reviewers and auditors. It is not a full formal proof.

## High-level design

`safe-e2ee-core` is a client-side E2EE core. It encrypts, decrypts, verifies identity material, manages ratchet/replay state, packages room keys, and defines secret-state storage contracts. The server is expected to store and relay public state and ciphertext only.

## Production entry point

Production callers should use:

```rust
safe_e2ee_core::production::prelude::ProductionE2eeContext
```

Production builds enforce:

- no `test-support` feature;
- no `legacy-migration` feature;
- no `kyber-legacy` feature;
- no `post-quantum-all` feature;
- no experimental `mlkem-rustcrypto` backend;
- `production` requires `mlkem-pqcrypto`.

## Canonical wire framing

Production protocol messages use canonical `MPQFRAME` framing through `src/protocol/protocol_frame.rs`.

Canonical frame fields are validated for:

- magic prefix;
- protocol version;
- cipher suite;
- frame type;
- reserved field;
- payload length;
- no trailing bytes.

Production policy rejects legacy/non-canonical frames.

## Identity and device verification

Device bundles are verified against expected identity:

- expected `user_id`;
- expected `device_id`;
- signed public key material;
- PQ key material availability;
- trust-store state.

The implementation intentionally avoids trusting a bundle only because it self-identifies as a particular user/device.

## Session setup

Initial one-to-one setup uses hybrid classical/PQ material through the SafeMeet Olm-ML-KEM Session Binding-style flow in `src/session/hybrid_olm_mlkem.rs`. Production setup requires expected identities and PQ material.

## Message encryption and receive order

EC-PQ epoch ratchet message handling is implemented in `src/ratchet/ec_pq_epoch_ratchet.rs`. Production receive should use replay-aware and transactional APIs through `ProductionE2eeContext`.

The receive invariant is:

```text
AEAD authentication succeeds
→ stage ratchet/replay state
→ commit persistence transaction
→ expose plaintext
```

Plaintext must not be considered committed if state persistence fails.

## Replay protection

Replay state is handled by `src/state/replay_protection.rs` and the transactional receive contract in `src/state/e2ee_state_transaction.rs`.

Messages that are buffered because dependencies are missing must not be recorded as replayed messages.

## Room/group key distribution

Room/group messaging currently follows:

```text
sender-key group encryption
+ PQ-protected one-to-one room-key distribution
```

This is not claimed to be a full PQ group agreement or MLS replacement.

Room-key sharing is checked by `src/group/room_group_policy.rs` and trust state in `src/trust/trust_store.rs`.

Checks include:

- recipient membership;
- current room epoch;
- current member/device epoch;
- sender binding;
- recipient binding;
- room/session binding;
- trust eligibility;
- PQ-protected transport.

## Secret-state storage contract

`src/state/e2ee_secret_store.rs` defines the E2EE-side contract for secret/state records. It does not implement production storage.

Production storage remains a system/app responsibility.

## Backup/export envelope

`src/backup/backup_envelope.rs` defines a client-side encrypted export envelope for E2EE secret records.

The envelope authenticates backup metadata through AAD and rejects:

- wrong recovery key;
- wrong user/device context;
- wrong backup version;
- tampering;
- records that belong to a different owner/device.

Cloud backup upload/download and recovery UX are not implemented by the E2EE core.
