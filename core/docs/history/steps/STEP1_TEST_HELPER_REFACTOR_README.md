# Step 1 — Test helper refactor ready to run

This package applies the Step 1 refactor:

- Adds `tests/common/mod.rs`
- Adds `tests/common/e2ee_test_world.rs`
- Moves shared E2EE test helpers out of `tests/e2ee_alice_bob_full_system_flow.rs`
- Keeps the original full-system test as a walkthrough
- Adds `tests/e2ee_p0_common_smoke.rs` to verify the common helper can bootstrap `AliceBobWorld::setup()`

## Run

From the project root:

```bash
cargo test --no-default-features --features production --test e2ee_alice_bob_full_system_flow
cargo test --no-default-features --features production --test e2ee_p0_common_smoke
```

If your local build requires the PQ feature explicitly, use:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_alice_bob_full_system_flow
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_common_smoke
```

## Changed files

```text
tests/common/mod.rs
tests/common/e2ee_test_world.rs
tests/e2ee_alice_bob_full_system_flow.rs
tests/e2ee_p0_common_smoke.rs
```

## Note

No `src/` production code was intentionally changed in this refactor.
