# Phase 5 — Identity / Trust / Device-State Hardening

This phase keeps the project inside the **client-side E2EE core** boundary. It does not implement a real chat server, key-transparency backend, or production CryptoStore.

## Goal

Phase 5 makes device trust decisions explicit before room keys are shared. A server may return public device bundles and route ciphertext, but the E2EE client decides whether a device is eligible for room-key distribution.

## New / hardened concepts

### Device trust-state machine

`VerificationState` now models these states:

- `Unverified`: a cryptographically valid bundle was observed, but not yet trusted for E2EE room-key sharing.
- `TofuPinned`: the exact identity was trust-on-first-use pinned.
- `Verified`: the identity was confirmed by a safety-number or equivalent verification flow.
- `Blocked`: user-local block; normal verification must not silently unblock it.
- `Revoked`: revoked device; ordinary flows must not re-authorize it.
- `Removed`: tombstone for removed devices to prevent stale server data from re-authorizing it.

### Room-key sharing policies

`RoomKeySharingPolicy` exposes two product choices:

- `AllowTofuPinned`: compatibility mode; allows `TofuPinned` or `Verified` devices.
- `RequireVerified`: stricter mode; only allows `Verified` devices.

Production integrations should prefer `RequireVerified` for sensitive rooms.

### Server/device-list boundary

`TrustStore::observe_unverified_expected_bundle(...)` lets a client record a server-provided public bundle without authorizing it to receive room keys.

### Terminal negative states

`Blocked`, `Revoked`, and `Removed` are terminal negative states for normal E2EE flows. They cannot be silently promoted back to `Verified` or `TofuPinned` by ordinary bundle refreshes.

### Production wrapper room-key gate

`ProductionE2eeContext::seal_room_key_for_trusted_device(...)` checks the trust store before sealing a room key and still enforces PQ-protected transport.

## What remains system/app work

- Real signed/versioned device-list sync.
- Real server-side revoke propagation.
- Cross-signing UX.
- Key transparency backend.
- Production CryptoStore / OS keystore integration.

## Tests

Run:

```powershell
cargo test --no-default-features --features production --test phase5_identity_trust_device_state
```

The tests cover:

- unverified bundle observation without room-key eligibility;
- explicit TOFU vs verified-only room-key policies;
- blocked/revoked/removed terminal states;
- identity replacement after observation;
- production wrapper refusing to seal room keys for ineligible devices.
