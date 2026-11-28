# E2EE Production Threat Model, P2 Baseline

## In scope

The E2EE core must protect message content and room keys against:

- malicious or compromised chat servers that fabricate membership rows;
- malicious servers that replay/reorder/drop signed room-state events;
- stale room-key events from older epochs;
- accidental downgrade to non-PQ room-key transport;
- malformed canonical frames/envelopes;
- local storage rollback when a monotonic version store is integrated;
- API misuse by application code where production-safe wrappers are available.

## Out of scope

The E2EE core does not by itself solve:

- spam/moderation/abuse control;
- server availability or message delivery guarantees;
- metadata privacy at Signal/DMLS level;
- compromised endpoint devices;
- private key exfiltration from the OS;
- a real key-transparency log backend;
- a full decentralized DAG merge/state-resolution protocol.

## Required production path

Application production code should use:

```rust
use safe_e2ee_core::production::prelude::*;
```

and prefer:

- `ProductionE2eeContext::seal_room_key_for_verified_room_member(...)`;
- `ProductionE2eeContext::open_room_key_for_verified_room_state(...)`;
- `ProductionE2eeContext::encrypt_room_message_for_verified_room_state(...)`;
- `ProductionE2eeContext::decrypt_room_message_for_verified_room_state(...)`;
- rollback-protected state persistence wrappers for verified room state and replay/session/trust state.

Low-level context constructors belong in `production::advanced` and should be treated as compatibility or audited integration APIs.

## Release blocker checklist

A release must not be promoted to broad production unless:

- P0 tests pass;
- P1 rollback-storage tests pass;
- P2 invariant tests pass;
- full `cargo test --features "production mlkem-pqcrypto"` passes;
- clippy passes with `-D warnings`;
- fuzz smoke runs pass or are explicitly waived;
- dependency/advisory check passes or has signed-off exceptions;
- all secret material is stored through an audited `E2eeSecretStore` implementation;
- rollback markers are backed by a monotonic store suitable for the target platform.
