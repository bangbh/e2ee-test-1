# Step 6 — P0 Storage Rollback Tests

This package adds:

```text
tests/e2ee_p0_storage_rollback.rs
```

## Run

```bash
cargo test --no-default-features --features production --test e2ee_p0_storage_rollback
```

If your local feature matrix requires explicit PQ support:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_storage_rollback
```

## What runs by default

The default tests cover guards that should pass with the current staged-state design:

- uncommitted replay transactions do not mutate replay state;
- stale inbound room decrypt steps cannot overwrite newer state;
- stale outbound room encrypt steps cannot overwrite newer state;
- replay-protected room-key event open rejects the same event when storage has not rolled back.

## Security-target tests

The file also includes ignored tests:

```bash
cargo test --no-default-features --features production --test e2ee_p0_storage_rollback -- --ignored
```

These are expected to require a real production anti-rollback backend, such as a secure monotonic counter, storage generation marker, transparency-backed state version, or platform secure storage support. They intentionally model rollback of replay logs, room inbound session snapshots, and trust-store files.

