# Phase 11 — Security Review / Audit Package

Phase 11 prepares `safe-e2ee-core` for external security review. It does not change the cryptographic protocol, key schedule, wire format, or production runtime behavior. Its purpose is to make the implementation reviewable by collecting protocol documentation, invariants, threat-model traceability, known limitations, and an audit checklist in one place.

## Scope

Phase 11 is still E2EE-core focused.

In scope:

- protocol and module documentation for reviewers;
- security invariants that tests and reviewers should validate;
- test-vector and negative-vector index;
- threat-model traceability from implementation to security claims;
- known limitations and risk register;
- audit manifest generation;
- release/audit package tests.

Out of scope:

- production chat server;
- production CryptoStore implementation;
- hardware anti-rollback;
- real Key Transparency backend;
- formal verification;
- external third-party audit.

## New files

- `docs/audit/PROTOCOL_SECURITY_SPEC.md`
- `docs/audit/SECURITY_INVARIANTS.md`
- `docs/audit/THREAT_MODEL_TRACEABILITY.md`
- `docs/audit/TEST_AND_NEGATIVE_VECTOR_INDEX.md`
- `docs/audit/AUDITOR_REVIEW_GUIDE.md`
- `docs/audit/KNOWN_LIMITATIONS_AND_RISK_REGISTER.md`
- `docs/audit/API_SURFACE_REVIEW.md`
- `docs/audit/CRYPTO_BOUNDARY_MAP.md`
- `scripts/generate_audit_manifest.py`
- `scripts/run_audit_package_checks.ps1`
- `scripts/run_audit_package_checks.sh`
- `tests/phase11_audit_package.rs`

## How to run

```powershell
cargo fmt --check
cargo check --no-default-features --features production
cargo test --no-default-features --features production --test phase11_audit_package
python .\scripts\check_release_hygiene.py
python .\scripts\generate_audit_manifest.py
```

Or:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\run_audit_package_checks.ps1
```

## Definition of done

Phase 11 is complete when:

1. all production tests pass;
2. release hygiene passes;
3. the audit package test passes;
4. the audit manifest is generated;
5. the known limitations document clearly says which parts remain system/backend responsibilities;
6. no new production runtime crypto behavior was introduced by Phase 11.
