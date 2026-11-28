# Auditor Review Guide

This guide is for a reviewer evaluating `safe-e2ee-core` as an E2EE core production candidate.

## Recommended review order

1. Read `README.md` and `SECURITY.md`.
2. Read `docs/audit/CRYPTO_BOUNDARY_MAP.md` to understand what this crate does and does not own.
3. Read `docs/audit/PROTOCOL_SECURITY_SPEC.md`.
4. Read `docs/audit/SECURITY_INVARIANTS.md`.
5. Review the source modules listed in `docs/audit/TEST_AND_NEGATIVE_VECTOR_INDEX.md`.
6. Run the production tests and negative gates.
7. Review `docs/audit/KNOWN_LIMITATIONS_AND_RISK_REGISTER.md` before assessing production claims.

## Questions to answer during review

- Can a production caller accidentally use a legacy parser path?
- Can expected identity verification be bypassed?
- Can a server-provided bundle self-authenticate without being checked against expected user/device?
- Can a replay be recorded before AEAD authentication?
- Can plaintext be exposed before state commit?
- Can a revoked or removed device receive a room key?
- Can a room key be misdelivered across room/session/sender/recipient boundaries?
- Can backup records be restored under the wrong user/device context?
- Are any demo/test-support modules exported in production?

## Non-goals for this review

This crate does not implement:

- production chat server;
- production secure storage;
- hardware or server-assisted anti-rollback;
- Key Transparency backend;
- full MLS/PQ-MLS group agreement;
- product UX for safety numbers or backup recovery.

These must be reviewed separately when implemented.
