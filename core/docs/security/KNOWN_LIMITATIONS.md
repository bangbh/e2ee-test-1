# Known Limitations

This document records known limitations and backend-dependent guarantees. Do not remove an item until the implementation and tests prove it is fully addressed.

## 1. Production anti-rollback depends on backend/storage support

The core can define a monotonic anti-rollback marker contract, but true rollback resistance requires one of:

- platform secure storage with rollback protection;
- server-side monotonic counters;
- append-only authenticated storage;
- hardware-backed monotonic counters;
- another audited monotonic version source.

Current acceptable claim:

```text
The code has transactional commit and stale-state guard tests. Full rollback protection is backend-dependent unless a monotonic production store is configured and tested.
```

Do not claim:

```text
The core alone prevents all local disk rollback attacks.
```

## 2. Key Transparency backend may be a policy/interface unless production backend exists

If Key Transparency evidence is tested with static/mock evidence only, the claim should be limited to policy enforcement and subject-binding checks.

Current acceptable claim:

```text
Identity evidence policy rejects wrong/stale/weak evidence in tests. Full KT equivocation resistance requires a production transparency log/backend.
```

## 3. Metadata privacy is limited unless separately implemented

The core primarily protects content and secret material. The server may still observe:

- sender/recipient routing metadata;
- room id or event routing metadata;
- message timing;
- approximate message size;
- device ids;
- prekey claim patterns;
- push-notification metadata if integrated.

Do not claim full metadata hiding unless specific padding, routing, and notification protections are implemented and tested.

## 4. Authorized endpoint compromise remains out of scope

If malware or an attacker controls an authorized client after decrypt, it can read plaintext from memory or UI. This is out of scope for protocol-level E2EE.

## 5. Parser/fuzz coverage is not a substitute for long-running fuzzing

Negative vector tests are useful but do not replace:

- long-running cargo-fuzz campaigns;
- corpus minimization;
- sanitizer runs;
- coverage-guided fuzzing across canonical and legacy parsers.

## 6. Test transports may not represent production transports

Some test transports intentionally copy plaintext or use identity transforms to isolate policy behavior. Production transport must be authenticated, PQ-protected where required, and reviewed separately.

## 7. Recovery UX and account reset flows require product-level review

Backup/recovery primitives can be secure while UX still creates unsafe recovery flows. Review separately:

- lost device recovery;
- account reset;
- device re-verification;
- key rotation;
- backup key storage;
- recovery phrase handling.

## 8. External audit still recommended

Internal tests and documentation reduce risk but do not replace an independent security review.
