# Step 7 — P0 Parser Negative Vectors

This step adds a dedicated P0 integration test target:

```text
tests/e2ee_p0_parser_negative_vectors.rs
```

## What this covers

- Empty/truncated canonical sparse-triple frames are rejected.
- Legacy sparse-triple payloads are rejected on production receive paths.
- Bit-flipped sparse-triple frames do not panic and do not expose plaintext.
- Empty/truncated/legacy room-message frames are rejected.
- Bit-flipped room-message canonical frames do not panic and do not authenticate.
- Canonical frame type confusion is rejected by parser-specific header checks.
- Garbage byte inputs do not panic.

## Run

```bash
cargo test --no-default-features --features production --test e2ee_p0_parser_negative_vectors
```

If your local feature matrix requires explicit PQ feature selection:

```bash
cargo test --no-default-features --features "production mlkem-pqcrypto" --test e2ee_p0_parser_negative_vectors
```

Run all integration tests:

```bash
cargo test --no-default-features --features production --tests
```

## Security invariant

Malformed, legacy, truncated, type-confused, or bit-flipped E2EE envelopes must fail closed:

```text
no panic
no plaintext exposure
no successful decrypt
no valid state commit
```
