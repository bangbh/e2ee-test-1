# Group E2EE Core Upgrade G1-G5

This package upgrades the E2EE core boundary for production group chat without implementing or replacing the chat server.

The server/app layer remains responsible for the source of truth for room membership, device lists, room epochs, member epochs, fan-out delivery, push, rate limiting, and storage backends. The E2EE core now receives those facts as explicit context structs and fails closed when they say a room key/message/session is not allowed.

## Files to copy

```text
src/room_group_policy.rs
src/production.rs
tests/e2ee_group_core_upgrade_flow.rs
GROUP_CORE_UPGRADE_G1_G5_README.md
```

## What changed

### G1 — Inbound room-key receive policy

Added:

```rust
RoomKeyReceiveContext
ensure_room_key_receive_allowed(...)
open_room_key_for_room_epoch(...)
ProductionE2eeContext::open_room_key_for_room_epoch(...)
```

This checks current room/member epochs, sender membership, recipient membership, sender device eligibility, sender/recipient binding, room/session binding, and room-key replay before installing a room key.

### G2 — Room message receive policy

Added:

```rust
RoomMessageReceiveContext
ensure_room_message_receive_allowed(...)
decrypt_room_message_with_policy(...)
ProductionE2eeContext::decrypt_room_message_with_policy(...)
```

This rejects messages when the caller-supplied group state says the sender is removed, the sender device is not allowed, the session is retired/not allowed, or room/member epochs are stale.

### G3 — Epoch-bound group context

The current wire format is kept compatible. Epoch enforcement is added through:

```rust
EpochBoundEncryptedRoomKeyForDevice
RoomKeyReceiveContext
RoomMessageReceiveContext
RoomOutboundEncryptContext
```

This avoids silently changing existing room-message ciphertext format while still making production wrappers reject stale/mismatched epochs before open/decrypt/encrypt. If you later want epoch fields inside the serialized room-message envelope itself, introduce a `RoomMessageEnvelopeV2` migration rather than breaking the current format.

### G4 — Retired session / no-encrypt guard

Added:

```rust
RoomOutboundEncryptContext
ensure_room_outbound_encrypt_allowed(...)
encrypt_room_message_with_policy(...)
ProductionE2eeContext::encrypt_room_message_with_policy(...)
```

Production code can mark a session inactive/retired after membership or device epoch changes. The core refuses to encrypt with a retired session through the production wrapper.

### G5 — Key request / forwarded-key fail-closed hooks

Added:

```rust
reject_room_key_request_unsupported()
reject_forwarded_room_key_unsupported()
ProductionE2eeContext::reject_room_key_request_unsupported()
ProductionE2eeContext::reject_forwarded_room_key_unsupported()
```

Until a full requester/forwarder verification policy exists, the core gives explicit fail-closed APIs instead of allowing ad-hoc plaintext key forwarding.

## Run

```powershell
cargo fmt
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_group_core_upgrade_flow
cargo test --no-default-features --features "production mlkem-pqcrypto" --tests
cargo clippy --no-default-features --features "production mlkem-pqcrypto" --all-targets -- -D warnings
```

## Important boundary

This upgrade does **not** implement:

- membership backend
- signed room state
- fan-out workers
- server delivery
- Key Transparency backend
- global rate limiting
- platform secure storage

Those systems provide facts to the E2EE core. The E2EE core enforces those facts cryptographically/policy-wise and fails closed.
