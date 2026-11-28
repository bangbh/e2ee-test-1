# Phase 10 — Release Hygiene / Production Build Gate / Audit Prep

Phase 10 prepares `safe-e2ee-core` for GitLab publication and external review.
It does **not** change cryptographic primitives or protocol behavior. It adds
release hygiene checks, CI templates, audit documentation, and machine-checkable
production gates.

## Scope

Phase 10 is still limited to the E2EE repository. It does not implement a real
chat server, production CryptoStore, rollback-resistant storage, or a key
transparency backend.

## What Phase 10 enforces

- No playground/demo key-material folders in the source package.
- No `.bak` backup files in the release tree.
- Test vectors are retained because they are deterministic public protocol
  fixtures, not secrets.
- Production feature combinations remain fail-closed.
- Test-support modules are not compiled into production builds.
- Production checks are captured in repeatable PowerShell, Bash, and Python
  scripts.
- GitLab CI is provided as a template.
- Security boundary, audit scope, and known limitations are documented.

## Production validation

Run:

```powershell
cargo fmt --check
cargo check --no-default-features --features production
cargo test --no-default-features --features production
cargo test --no-default-features --features production --test phase10_release_hygiene_audit_prep
python .\scripts\check_release_hygiene.py
```

Negative feature gates must fail:

```powershell
cargo check --no-default-features --features "production test-support"
cargo check --no-default-features --features "production legacy-migration"
cargo check --no-default-features --features "production kyber-legacy"
cargo check --no-default-features --features "production post-quantum-all"
cargo check --no-default-features --features "production mlkem-rustcrypto"
```

## Boundary reminder

E2EE core owns:

- protocol parsing and canonical frame checks;
- identity verification and trust evidence evaluation;
- ratchet/replay state transitions;
- room-key policy and recipient eligibility;
- secret/state record contracts;
- encrypted backup/export envelope.

System/app/backend owns:

- authentication and account lifecycle;
- device registry and public key directory persistence;
- ciphertext relay and sync;
- production secure storage implementation;
- rollback-resistant storage;
- key-transparency log infrastructure;
- backup upload/download and account recovery UX;
- deployment, monitoring, rate limiting, and abuse controls.
