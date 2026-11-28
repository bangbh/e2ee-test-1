# Step 5 — P0 Cross-Context Replay Tests

This step adds the missing integration-test target:

```text
tests/e2ee_p0_cross_context_replay.rs
```

It covers the P0 invariant:

```text
A ciphertext or room-key event created for one E2EE context must not be valid in another context.
```

Covered cases:

- Room A message cannot decrypt in Room B session.
- Room-message envelope metadata rebinding is rejected: room id, session id, sender user id, sender device id.
- Encrypted room-key event header rebinding is rejected: room id, session id, sender user id, sender device id.
- Sparse-triple ciphertext cannot decrypt under a different hybrid session id.
- 1:1 Olm/triple ciphertext from one Alice/Bob world cannot decrypt in an independent Alice/Bob session context.

Run:

```bash
cargo test --no-default-features --features production --test e2ee_p0_cross_context_replay
```

Or run all integration tests:

```bash
cargo test --no-default-features --features production --tests
```

If your local setup requires explicit PQ features:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_cross_context_replay
cargo test --no-default-features --features "production mlkem-pqcrypto" --tests
```
