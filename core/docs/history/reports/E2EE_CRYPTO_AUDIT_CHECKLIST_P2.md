# E2EE Crypto Audit Checklist, P2

Use this checklist before commissioning an external audit or promoting the E2EE core beyond limited production.

## API surface

- [ ] Production app imports use `production::prelude`, not low-level modules.
- [ ] New app code does not manually construct `RoomKeyShareContext`.
- [ ] Room-key sharing goes through `VerifiedRoomState` wrappers.
- [ ] Receiver-side room-key acceptance checks `room_state_hash`.
- [ ] Forwarded room keys and room-key requests remain fail-closed unless audited.

## Verified membership

- [ ] RoomCreate is signed by the creator device.
- [ ] Invite/Kick require active admin/creator device.
- [ ] Join/Leave require target device signature.
- [ ] Event IDs are replay-protected.
- [ ] `prev_event_id` linear chain invariant is enforced.
- [ ] `member_epoch` increments exactly by one.
- [ ] State hash changes when membership changes.
- [ ] Limitations of linear chain are documented.

## Storage/rollback

- [ ] `VerifiedRoomState` is persisted through rollback-protected storage.
- [ ] Replay state is persisted through rollback-protected storage.
- [ ] Ratchet/session state is persisted through rollback-protected storage.
- [ ] Trust-store state is persisted through rollback-protected storage.
- [ ] Monotonic store is platform-backed, not in-memory for production.
- [ ] Restore path fails closed on stale marker/version.

## Parser/envelope

- [ ] Canonical frame parser rejects trailing bytes, bad magic/version/type/suite, and length mismatches.
- [ ] Backup envelope rejects wrong AAD/context/key/tampering.
- [ ] Fuzz targets are run in CI or nightly.

## Dependencies

- [ ] `cargo deny check` passes.
- [ ] `Cargo.lock` is committed and reviewed.
- [ ] path dependencies are pinned or vendored for release.
- [ ] dependency updates require security review.

## Claims

- [ ] Do not claim DMLS/MLS-level metadata privacy.
- [ ] Do not claim key-transparency protection without a real KT backend.
- [ ] Do not claim rollback resistance without platform monotonic storage.
- [ ] State clearly that compromised endpoints remain out of scope.
