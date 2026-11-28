# API Surface Review

## Production API

Production callers should enter through:

```rust
safe_e2ee_core::production::prelude::*
```

The central wrapper is:

```rust
ProductionE2eeContext
```

It exposes production-oriented helpers for:

- SafeMeet Olm-ML-KEM Session Binding setup and initial payload handling;
- replay-aware decrypt;
- transactional decrypt;
- trust-gated room-key sharing;
- room-epoch-bound key sharing;
- identity evidence evaluation;
- backup record sealing/opening.

## Restricted paths

Legacy/demo/test-support paths must not be available in production builds.

Reviewers should grep for these patterns in production code paths:

- `from_canonical_or_legacy_bytes`
- `legacy_migration`
- `test_file_key_store`
- `public_key_directory`
- `InMemoryPublicKeyDirectory`
- `InMemoryTestSecretStore`
- `allow_legacy_frames = true`

If these appear in production runtime paths, investigate.

## Feature gates

`src/lib.rs` contains production compile guards. The negative feature gate tests must remain part of CI.
