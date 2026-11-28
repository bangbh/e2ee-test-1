# P0 + P1 Consolidated Hotfix

This patch is intended to be applied after the earlier P0/P1 attempts, or directly on top of the current E2EE core tree.

It fixes the errors reported in `cargo test --features "production mlkem-pqcrypto"`:

- `examples/integration_snippet.rs` had no `fn main()` and was compiled by Cargo as a binary example.
- `safe_e2ee_core::e2ee_rollback_store` was not visible, because `src/lib.rs` had not been updated/copied.
- `ProductionE2eeContext` did not have rollback-state helper methods, because `src/production.rs` had not been updated/copied.

## Files included

- `src/lib.rs`
- `src/production.rs`
- `src/room_group_policy.rs`
- `src/verified_room_state.rs`
- `src/e2ee_rollback_store.rs`
- `src/e2ee_secret_store.rs`
- `src/anti_rollback.rs`
- `tests/e2ee_p0_verified_room_state_production_wrappers.rs`
- `tests/e2ee_p1_rollback_protected_state_store.rs`
- `examples/integration_snippet.rs`

## Apply

```powershell
Expand-Archive .\e2ee-p0-p1-consolidated-hotfix.zip -DestinationPath .\_p0_p1_hotfix -Force
.\_p0_p1_hotfix\e2ee-p0-p1-consolidated-hotfix\apply_p0_p1_hotfix.ps1 -ProjectRoot .
```

## Test

```powershell
cargo fmt
cargo test --features mlkem-pqcrypto e2ee_p0_verified_room_state_production_wrappers
cargo test --features mlkem-pqcrypto e2ee_p1_rollback_protected_state_store
cargo test --features "production mlkem-pqcrypto"
```

## Production intent

P0 adds production-safe group wrappers that derive room-key send/receive contexts from `VerifiedRoomState` and bind `room_state_hash` to room-key events.

P1 adds rollback-aware E2EE state persistence helpers. These helpers still require the host app to provide a real rollback-resistant `MonotonicVersionStore`. A normal file/database store is not rollback-resistant by itself.
