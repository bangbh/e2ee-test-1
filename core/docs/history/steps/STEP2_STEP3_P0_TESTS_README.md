# Step 2 + Step 3 P0 E2EE Tests

This package extends the Step 1 test-helper refactor with two P0 test files:

- `tests/e2ee_p0_room_key_policy.rs`
- `tests/e2ee_p0_room_epoch_policy.rs`

## What Step 2 covers

Room-key policy invariants:

- verified device can receive and use a room key;
- unverified device cannot receive a room key under `RequireVerified`;
- blocked/revoked/removed devices cannot receive room keys;
- a room key encrypted for Bob's phone cannot be opened by another user or another device;
- non-PQ transport cannot seal a room key when policy requires PQ protection.

## What Step 3 covers

Room/member epoch invariants:

- room-key share is allowed only when room epoch and member/device epoch match the sender's current trusted state;
- stale room epoch is rejected;
- stale member/device epoch is rejected;
- non-member recipient is rejected even if the device is verified;
- future/mismatched epochs are rejected.

## Run

```bash
cargo test --no-default-features --features production --test e2ee_p0_room_key_policy
cargo test --no-default-features --features production --test e2ee_p0_room_epoch_policy
```

If your local feature setup requires explicit PQ feature:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_room_key_policy
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_room_epoch_policy
```

Also re-run the Step 1 tests:

```bash
cargo test --no-default-features --features production --test e2ee_alice_bob_full_system_flow
cargo test --no-default-features --features production --test e2ee_p0_common_smoke
```

## Note

This environment did not have `cargo`, so these tests were prepared as source files but not compiled here. If a type inference error appears around `room_key` helper return types, inline the helper body directly inside the test or replace `_` with the concrete `RoomKeyPayload` type exported by your `room_session` module.
