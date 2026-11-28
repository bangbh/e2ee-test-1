# Recommended implementation audit scope

## Objective

Determine whether the frozen SafeMeet Rust implementation faithfully implements the normative specification and preserves its stated state-machine invariants under malformed input, adversarial scheduling, concurrency, persistence failure, restart and feature/build variation.

## Workstream A — Protocol correspondence

- Verify every KDF salt/IKM/info field and field order.
- Verify all domain-separation labels and compatibility identifiers.
- Verify exact signed transcripts and ExpectedDeviceIdentity binding.
- Verify all AAD fields and canonical MPQFRAME version/type/suite requirements.
- Recompute published known-answer vectors independently.

## Workstream B — Ratchet state machine

- Trace EC/PQ send and receive transitions against specification tables.
- Verify authentication failure cannot mutate long-lived state.
- Verify pending epoch objects are not committed as replayed.
- Verify PQ decapsulation prekey consumption only occurs at authenticated commit.
- Analyze crossed sends, reordering, future epochs and bound exhaustion.

## Workstream C — Replay/concurrency

- Check at-most-once plaintext exposure with concurrent writers/processes.
- Check replay commit lock behavior, stale lock handling and compaction.
- Check logical session linearizability beyond the replay-file lock.

## Workstream D — Persistence/crash/rollback

- Fault-inject between every write/sync/rename/commit stage.
- Confirm plaintext is not returned on required persistence failure.
- Review actual integration of ratchet and replay durable bytes.
- Review outbound crash/retry behavior for key/nonce/state reuse.
- Review monotonic rollback-store integration when rollback resistance is claimed.

## Workstream E — Secret lifecycle and side channels

- Review secret-bearing Debug/log/error behavior.
- Inspect zeroization boundaries and opaque pqcrypto secret allocations.
- Review retained EC/PQ key lifetime and key deletion semantics.
- Review constant-time behavior at integration boundaries where practical.

## Workstream F — Dependency/build boundary

- Pin and inspect exact vodozemac source and local patches.
- Verify classical session-ID semantics and reachable Olm versions.
- Review ML-KEM/ML-DSA backend versions/advisories.
- Verify production feature closure and absence of legacy/test-support fallbacks.

## Deliverables

- Findings report with severity, exploit preconditions and affected claim.
- Protocol-correspondence matrix.
- Reproduction tests/PoCs for findings where possible.
- Remediation review after fixes.
- Explicit residual-risk statement and audit limitations.
