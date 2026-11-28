# Release Checklist

Use this checklist before releasing or handing the project to an external auditor.

## Repository hygiene

- [ ] `git status` reviewed.
- [ ] No private keys, room keys, backup keys, plaintext logs, `.env`, runtime stores, or `test_key_material` committed.
- [ ] `target/` is not tracked by git.
- [ ] Generated test/runtime artifacts are ignored or stored outside the repository.
- [ ] Security docs in `docs/security/` are present and have no placeholder markers.

## Formatting and linting

- [ ] `cargo fmt --check` passes.
- [ ] `cargo clippy --no-default-features --features production --all-targets -- -D warnings` passes.
- [ ] Any `#[allow(...)]` or `#[expect(...)]` has an explicit security/compatibility reason.
- [ ] Deprecated legacy APIs are not used from production receive paths except explicitly documented migration paths.

## Test execution

- [ ] Full system flow test passes.
- [ ] P0 test suite passes.
- [ ] P1 hardening tests pass.
- [ ] Full integration tests pass.
- [ ] Full crate test suite passes.
- [ ] Ignored tests have documented reasons and tracking issues.

## Security invariants

- [ ] Device bundle verification uses `ExpectedDeviceIdentity`.
- [ ] Server key substitution is rejected.
- [ ] TOFU replacement is rejected or requires explicit verified rotation.
- [ ] Blocked/revoked/removed devices cannot receive room keys.
- [ ] Room-key sharing requires correct recipient, trust state, membership, room epoch, member/device epoch, and PQ-protected transport where required.
- [ ] Room-key replay/reinstall is rejected or idempotently safe without state regression.
- [ ] Room messages reject replay and tamper.
- [ ] Cross-room and cross-recipient ciphertext replay fails.
- [ ] Initial SafeMeet Olm-ML-KEM Session Binding replay fails.
- [ ] Missing/wrong PQ material does not silently downgrade to classical-only.
- [ ] Production parser rejects malformed or non-canonical frames.
- [ ] Transaction commit failure does not expose plaintext.
- [ ] Anti-rollback limitations are documented if backend support is incomplete.

## Backup/recovery

- [ ] Backup encryption binds owner, device, backup id, version, and ciphertext.
- [ ] Wrong recovery key fails.
- [ ] Wrong context fails.
- [ ] Tampered backup fails.
- [ ] Foreign owner/device records are not exported under the wrong context.
- [ ] Recovery UX limitations are documented.

## Identity evidence

- [ ] Safety number verification requires exact match.
- [ ] Cross-signing evidence is subject-bound and fresh.
- [ ] Key Transparency evidence is subject-bound, fresh, and complete.
- [ ] Mock/static evidence is not overclaimed as a production backend.

## Final sign-off

- [ ] `AUDIT_EVIDENCE.md` filled with command outputs and commit hash.
- [ ] `KNOWN_LIMITATIONS.md` reviewed and accepted by release owner.
- [ ] Release owner signs off.
- [ ] Security reviewer signs off, if applicable.
