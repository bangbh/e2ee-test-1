# Phase 6 — Room / Group Key Hardening

Phase 6 hardens the E2EE-side room-key distribution policy without adding a real
chat server. The server remains ciphertext-only: it may maintain room membership
metadata and relay encrypted room-key events, but it must not generate room keys,
inspect plaintext, or override client-side E2EE withholding decisions.

## What Phase 6 adds

- `src/room_group_policy.rs`
  - `RoomKeyShareContext`
  - `RoomKeyWithheldReason`
  - `RoomKeyShareDecision`
  - `EpochBoundEncryptedRoomKeyForDevice`
  - `decide_room_key_share(...)`
  - `ensure_room_key_share_allowed(...)`
  - `seal_room_key_for_room_epoch(...)`
- `ProductionE2eeContext::seal_room_key_for_room_epoch(...)`
- `tests/phase6_room_group_key_hardening.rs`

## Security goal

A room key may be shared only when all of these are true:

1. The one-to-one transport is PQ-protected.
2. The recipient device is a current room member.
3. The room-key share is for the current room epoch.
4. The room-key share is for the current membership/device epoch.
5. The room/session/sender context matches the `RoomKeyPayload`.
6. The recipient identity matches the caller-supplied expected recipient.
7. The local trust store allows the recipient device to receive a room key.

If any check fails, the key is withheld and a structured reason is available.

## Client/server boundary

### Client E2EE owns

- room-key generation;
- room-key encryption;
- trust-store decision;
- epoch/membership eligibility enforcement;
- withholding reason;
- PQ transport requirement.

### Server owns later integration work

- authenticated room membership API;
- room/member epoch distribution;
- encrypted event relay;
- sync and delivery;
- room metadata storage.

The server must not create or decrypt room keys.

## Production API

Prefer this API for production room-key sharing:

```rust
ProductionE2eeContext::new().seal_room_key_for_room_epoch(
    &trust_store,
    RoomKeySharingPolicy::RequireVerified,
    &mut transport,
    &room_key_payload,
    ExpectedDeviceIdentity::new("@bob:example.org", "BOB_PHONE"),
    &room_key_share_context,
)?;
```

The older Phase 5 API `seal_room_key_for_trusted_device(...)` remains for
backward compatibility, but it does not bind room/member epochs. New production
integrations should use the Phase 6 API.

## Test command

```powershell
cargo test --no-default-features --features production --test phase6_room_group_key_hardening
```

