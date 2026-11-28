# Threat Model Traceability

This document maps major threat classes to implementation controls and tests.

| Threat | Control | Primary files | Test coverage |
|---|---|---|---|
| Legacy downgrade | Production policy + canonical frame enforcement | `src/runtime/e2ee_policy.rs`, `src/protocol/protocol_frame.rs` | `phase1`, `phase7` |
| Missing PQ material fallback | Production policy requires PQ | `src/runtime/e2ee_policy.rs`, `src/session/hybrid_olm_mlkem.rs` | `phase1`, post-quantum hardening tests |
| Server key substitution | Expected identity, trust store, KT/cross-signing evidence interface | `src/identity/device_bundle.rs`, `src/trust/trust_store.rs`, `src/identity/identity_verification.rs` | `phase5`, `phase8` |
| Replay attack | Replay protection + transactional receive | `src/state/replay_protection.rs`, `src/state/e2ee_state_transaction.rs` | `phase3` |
| State poisoning before AEAD | Commit-after-authentication ordering | `src/ratchet/ec_pq_epoch_ratchet.rs`, `src/runtime/production.rs` | `phase3` |
| Malformed frame/parser confusion | Strict canonical parser + negative vectors | `src/protocol/protocol_frame.rs`, envelope modules | `phase7` |
| Revoked device receives room key | Trust-state eligibility + room policy | `src/trust/trust_store.rs`, `src/group/room_group_policy.rs` | `phase5`, `phase6` |
| Room-key misdelivery | Room/session/sender/recipient/epoch binding | `src/group/room_group_policy.rs`, `src/group/room_key_distribution.rs` | `phase6` |
| Secret storage misuse | E2EE secret-state contract | `src/state/e2ee_secret_store.rs` | `phase4` |
| Backup tampering | AEAD backup envelope + AAD binding | `src/backup/backup_envelope.rs` | `phase9` |
| Demo material in release | Hygiene tests and scanner | `scripts/ci/check_release_hygiene.py` | `phase10` |

## Boundaries

Controls above are client/E2EE controls. They do not replace backend controls such as authenticated device registration, atomic prekey claim, transparency log operation, rate limiting, or production secure storage.
