# P3 Migration Guide

## Goal

Move E2EE state persistence from unversioned opaque blobs to versioned `MPQSTATE` envelopes protected by P1 rollback markers and the host encrypted store.

## Migration plan

1. Read legacy state using the previous storage key.
2. Validate the legacy state with existing parser/checksum rules if available.
3. Build an `E2eeStateEnvelopeContext` for the new logical record.
4. Encode with `encode_versioned_state_envelope`.
5. Save through `save_initial_rollback_protected_state` or `save_next_rollback_protected_state`.
6. Re-load and decode using the expected context.
7. Only after successful re-load, delete the legacy record.

## Fail-closed rules

- If legacy decode fails, do not write new state.
- If rollback marker write fails, do not delete legacy state.
- If new envelope decode fails, do not delete legacy state.
- If crash occurs before legacy deletion, repeat migration idempotently.
- If both legacy and new state exist, prefer the newer rollback-protected generation after validating the envelope context.

## API migration

Application production code should prefer:

- `seal_room_key_for_verified_room_member`
- `open_room_key_for_verified_room_state`
- `encrypt_room_message_for_verified_room_state`
- `decrypt_room_message_for_verified_room_state`
- `encode_versioned_state_envelope`
- `decode_versioned_state_envelope`

Low-level/manual context APIs should remain in `production::advanced` only.
