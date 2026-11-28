# Production-candidate cleanup report

## Goal

Remove demo/playground artifacts from the E2EE package and make the remaining code look like a production-oriented client-side E2EE core.

## Changes

1. Removed generated/local artifacts: `demo_key_material/`, `store/`, serialized demo folders, `.bak` files, and uploaded Git metadata.
2. Removed interactive demo modules from the production source tree.
3. Replaced demo feature naming with `test-support`.
4. Renamed the mock key server to `public_key_directory` / `InMemoryPublicKeyDirectory`.
5. Renamed the filesystem helper to `test_file_key_store`; it is available only under `cfg(test)` or the explicit `test-support` feature.
6. Renamed in-memory secret-store helper to `test_support::InMemoryTestSecretStore`.
7. Replaced `test_key_material` as the test-only local folder name.
8. Replaced the binary main with a production-oriented informational entrypoint instead of running an interactive demo.

## Boundary

This package still does not implement production secure storage, server-side device registry, anti-rollback storage, or key-transparency backend. Those remain system/backend/app responsibilities.

## Expected result

A production build exposes the E2EE core and `ProductionE2eeContext`, but not test-support file stores or in-memory directory helpers.
