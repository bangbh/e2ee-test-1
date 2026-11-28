# Sprint 1 Change Log

## Security fixes

- Added bounded retention of prior local EC receiving keypairs.
- Added newest-first candidate derivation for crossed/simultaneous sends.
- Triple-ratchet AEAD open now selects and stages only the EC candidate that authenticates.
- Production initial payload opening now requires `ReplayProtectionState` and peer device identity.
- Initial replay identifier is committed only after successful cryptographic authentication.
- Plaintext is zeroized if replay staging or commit fails.

## Tests

- Added direct EC crossed-send candidate test.
- Added retained-key-history bound test.
- Added full two-party crossed-send tests over the existing Olm + sparse PQ flow.
- Updated initial-handshake negative tests to use the mandatory replay-protected API.
- Added production API-surface assertion for mandatory initial replay handling.

## Deferred

- Atomic persistence of actual ratchet and replay state.
- Hybrid combiner replacement.
- Scalable replay database.
- Stateful fuzzing and formal model.
- Independent audit.
