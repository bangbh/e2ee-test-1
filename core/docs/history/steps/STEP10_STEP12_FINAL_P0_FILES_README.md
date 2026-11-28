# Step 10-12 final P0 files

Copy these files into your project root using the same paths:

```text
tests/e2ee_p0_concurrency_race.rs
src/anti_rollback.rs
tests/e2ee_p0_anti_rollback_marker.rs
scripts/run_p0_e2ee_regression.sh
scripts/run_p0_e2ee_regression.ps1
patches/add_anti_rollback_to_lib_rs.diff
```

## One required source wiring change

To expose the anti-rollback contract as production crate code, add this line to
`src/lib.rs`:

```rust
pub mod anti_rollback;
```

You can apply the included patch:

```bash
git apply patches/add_anti_rollback_to_lib_rs.diff
```

The test `tests/e2ee_p0_anti_rollback_marker.rs` also imports
`src/anti_rollback.rs` directly with `#[path = "../src/anti_rollback.rs"]`, so you
can run the test before wiring the module into `src/lib.rs`. Production code
should still add the `pub mod anti_rollback;` line.

## Step 10: concurrency/race-shaped tests

Run:

```bash
cargo test --no-default-features --features production --test e2ee_p0_concurrency_race
```

This locks these invariants:

- the same 1:1 ciphertext is exposed at most once;
- two room inbound decrypt steps prepared from the same state cannot both commit;
- two room outbound encrypt steps prepared from the same state cannot both commit;
- the same encrypted room-key event cannot reinstall/reset an inbound room session.

## Step 11: production anti-rollback marker contract

Run:

```bash
cargo test --no-default-features --features production --test e2ee_p0_anti_rollback_marker
```

This adds a storage-agnostic contract in `src/anti_rollback.rs`:

- `AntiRollbackScope` binds marker identity to owner user, owner device, security domain, and scope;
- `AntiRollbackMarker` is persisted next to encrypted state bytes;
- `MonotonicVersionStore` is the production boundary that must be backed by rollback-resistant storage;
- `InMemoryMonotonicVersionStore` is only for tests/local checks.

Important: this file does not magically make local files rollback-proof. A real
app must back `MonotonicVersionStore` with a trusted counter, secure storage,
server-side generation, append-only log, or equivalent.

## Step 12: full P0 regression

Linux/macOS:

```bash
chmod +x scripts/run_p0_e2ee_regression.sh
./scripts/run_p0_e2ee_regression.sh
```

PowerShell:

```powershell
./scripts/run_p0_e2ee_regression.ps1
```

If your local build needs explicit PQ feature selection:

```bash
FEATURES="production mlkem-pqcrypto" ./scripts/run_p0_e2ee_regression.sh
```

PowerShell:

```powershell
$env:FEATURES="production mlkem-pqcrypto"
./scripts/run_p0_e2ee_regression.ps1
```
