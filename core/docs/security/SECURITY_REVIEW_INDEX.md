# Security Review Index

This index is the entry point for reviewing the SAFE E2EE core security posture.

## Documents

| Document | Purpose |
|---|---|
| `SECURITY_ARCHITECTURE_OVERVIEW.md` | High-level map of cryptographic boundaries, client/server responsibilities, and protocol layers. |
| `THREAT_MODEL.md` | Assets, attackers, trust boundaries, assumptions, and out-of-scope risks. |
| `SECURITY_TEST_MATRIX.md` | Mapping from security invariants to P0/P1 tests. |
| `KNOWN_LIMITATIONS.md` | Explicit limitations and non-overclaiming notes. |
| `docs/security/RELEASE_CHECKLIST.md` | Required checks before release or audit handoff. |
| `AUDIT_EVIDENCE.md` | Place to record actual command outputs, commit hash, and reviewer sign-off. |
| `P0_P1_TEST_RESULTS_TEMPLATE.md` | Fillable result table for P0/P1 test execution. |

## Review order

1. Read `SECURITY_ARCHITECTURE_OVERVIEW.md`.
2. Review `THREAT_MODEL.md`.
3. Compare threat model against `SECURITY_TEST_MATRIX.md`.
4. Inspect `KNOWN_LIMITATIONS.md` for unimplemented or backend-dependent guarantees.
5. Run the commands in `docs/security/RELEASE_CHECKLIST.md`.
6. Store outputs in `AUDIT_EVIDENCE.md` and `docs/security/evidence/`.

## Core review questions

- Are private keys, room keys, recovery keys, and plaintext kept client-side only?
- Does the server ever need secret material to route messages?
- Is every production decrypt path identity-bound, context-bound, replay-checked, and transactionally committed before plaintext is exposed?
- Are legacy/canonical parsers separated from production policy?
- Are room key shares gated by trust state, membership, room epoch, member/device epoch, and PQ-protected transport?
- Are rollback guarantees clearly separated between what code can enforce and what storage/backend must enforce?
