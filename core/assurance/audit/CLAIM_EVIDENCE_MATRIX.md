# Claim-to-evidence matrix

| Claim | Code/test evidence | Formal evidence | Independent evidence | Current wording |
|---|---|---|---|---|
| Authenticated message tamper/context transplantation fails | AEAD/AAD implementation + negative tests | Ratchet model authentication/commit rules | Audit pending | SUPPORTED |
| Wrong expected user/device bundle is rejected | `device_bundle.rs`, signed PQ key, negative tests | Initial-binding subject facts (abstract) | Audit pending | SUPPORTED, first-contact qualified |
| Authentication failure does not advance receive state | staged EC/PQ receive + tests | `auth_failure_does_not_commit` query | Formal run + audit pending | SUPPORTED / FORMAL-PENDING |
| Replay exposes authenticated object plaintext at most once | replay-aware production API + journal tests | linear replay accept-right abstraction | Persistence/concurrency audit pending | SUPPORTED with qualification |
| Final key remains secure if EC branch alone is compromised | HKDF V2 combiner + KAT | stronger secrecy model still needed | Specialist cryptographic review required | QUALIFIED / OPEN-PROOF |
| Final key remains secure if PQ branch alone is compromised | HKDF V2 combiner + KAT | stronger secrecy model still needed | Specialist cryptographic review required | QUALIFIED / OPEN-PROOF |
| Forward secrecy | fresh EC + bounded retained receive keys | compromise-window model needs refinement | Peer review required | QUALIFIED |
| Post-compromise recovery after fresh PQ epoch | sparse PQ update implementation | combined PCS model incomplete | Peer review required | QUALIFIED for passive; OPEN for active selective drop |
| PQ private prekey is consumed only after authenticated commit | staged PQ receive + removal at commit | `pq_prekey_consumed_only_with_commit` query | Audit pending | SUPPORTED / FORMAL-PENDING |
| Crash-safe receive persistence | atomic batch primitives + tests | storage abstracted as commit/fail | fault-injection + implementation audit | PARTIAL |
| Crash-safe send persistence | insufficient top-level staged send | not modeled as proved property | audit should treat as P0 | OPEN |
| First-contact server substitution resistance | TOFU + evidence interfaces only | outside first model | production KT/cross-signing evidence required | HOST-DEPENDENT |
