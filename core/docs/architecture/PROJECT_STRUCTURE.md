# SafeMeet Core E2EE project structure

This layout groups implementation files by security responsibility while preserving the existing public Rust module paths through `#[path]` declarations in `src/lib.rs`. The restructuring does not intentionally change protocol behavior, wire formats, KDF inputs, domain-separation strings, or test vectors.

- `src/crypto/` — cryptographic primitive wrappers and KDF/AEAD helpers.
- `src/protocol/` — canonical encoding and wire envelopes.
- `src/identity/` — device identity and signed public-key binding.
- `src/session/` — initial Olm–ML-KEM session binding.
- `src/ratchet/` — EC and sparse-PQ ratchet state machines.
- `src/state/` — replay, persistence, secret-store, and rollback contracts.
- `src/trust/` — trust state and verified room-state logic.
- `src/group/` — sender-key room cryptography and room-key distribution.
- `src/backup/` — encrypted backup/export envelope.
- `src/runtime/` — production policy, high-level context, events, and shared runtime types.
- `src/test_support/` — test-only support modules and behavior-vector tests.
- `src/legacy/` — inactive source files retained for historical/reference purposes.
- `tests/` — integration and protocol-vector tests.
- `assurance/` — formal models, security analysis, and review material.
- `docs/audit/`, `docs/security/` — current review/security documentation.
- `docs/history/` — historical phase/sprint/step/change reports.
- `scripts/ci/`, `scripts/audit/`, `scripts/regression/`, `scripts/maintenance/` — automation grouped by purpose.
- `patches/history/` — retained historical patches.
