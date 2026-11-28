# Step 4 — Core E2EE hardening, not only tests

This package continues Step 1/2/3 and adds production code to the E2EE core.

## What changed in `src/`

### `src/replay_protection.rs`

Added room-key event replay protection:

- `ReplayProtectionState::reject_if_seen_room_key_event(...)`
- `ReplayProtectionState::record_room_key_event(...)`
- `ReplayProtectionState::has_seen_room_key_event(...)`
- `ReplayProtectionTransaction::reject_if_seen_room_key_event(...)`
- `ReplayProtectionTransaction::stage_room_key_event(...)`

The replay key is domain-separated and hashes sender, recipient, room id, session id, and ciphertext bytes. This prevents accepting the same encrypted room-key to-device event twice.

### `src/production.rs`

Added production-safe receiver:

- `ProductionE2eeContext::open_room_key_from_device_replay_protected(...)`

This method:

1. checks whether the encrypted room-key event was already processed;
2. opens and authenticates the room-key event with production policy;
3. records the room-key event durably;
4. returns the installable `RoomInboundSession` only after replay state is committed.

Why this matters: accepting the same room-key event twice can let an application reinstall/reset a room inbound session and accidentally allow old room messages to decrypt again.

## What changed in `tests/`

### `tests/e2ee_p0_room_key_policy.rs`

Added:

- `replayed_room_key_event_is_rejected_before_session_reinstall`

This test proves the new production API rejects a replayed encrypted room-key event before it can reinstall the room session.

## Run

```bash
cargo test --no-default-features --features production --test e2ee_p0_room_key_policy
cargo test --no-default-features --features production --test e2ee_p0_room_epoch_policy
cargo test --no-default-features --features production --test e2ee_alice_bob_full_system_flow
```

If your local feature setup requires explicit PQ feature:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_room_key_policy
```

## Note

The current ChatGPT container does not have `cargo`/`rustc`, so this package was patched statically and not compiled in-container.
