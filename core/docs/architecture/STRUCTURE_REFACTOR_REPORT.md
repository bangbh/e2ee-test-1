# Structure refactor report

## Scope

This change reorganizes the repository without intentionally changing E2EE protocol behavior.

The refactor does **not** intentionally change:

- cryptographic algorithms;
- KDF inputs or HKDF construction;
- domain-separation strings;
- AEAD AAD fields;
- wire formats, frame identifiers, or protocol versions;
- replay-identity construction;
- canonical test-vector contents;
- existing public Rust module names.

## Repository cleanup

- Root regular files reduced from 54 to 6: `Cargo.toml`, `Cargo.lock`, `README.md`, `SECURITY.md`, `.gitignore`, and `.gitlab-ci.example.yml`.
- Rust implementation files are grouped by responsibility under `src/crypto`, `src/protocol`, `src/identity`, `src/session`, `src/ratchet`, `src/state`, `src/trust`, `src/group`, `src/backup`, `src/runtime`, and `src/test_support`.
- Three Rust files that were present but not declared by `src/lib.rs` are retained under `src/legacy/`; they remain outside the active module graph.
- Historical phase/sprint/step reports are retained under `docs/history/` rather than mixed with source code.
- Automation is grouped under `scripts/ci`, `scripts/audit`, `scripts/regression`, and `scripts/maintenance`.
- Historical patch files are retained under `patches/history/`.
- Duplicate documentation/script copies formerly stored inside `src/` were removed.

## Public API preservation

`src/lib.rs` keeps the existing public module names and points them to their new physical files with `#[path = "..."]` attributes. For example, code using `safe_e2ee_core::room_session` or `safe_e2ee_core::production` does not need to switch to directory-qualified module paths.

## Integrity checks performed

- Every active `#[path]` declaration in `src/lib.rs` resolves to an existing file.
- Every active Rust source file outside `src/legacy/` is declared exactly once by `src/lib.rs`, excluding `lib.rs` and `main.rs` themselves.
- After moving files, SHA-256 values for all Rust source files except the intentionally edited `src/lib.rs` remained identical to the input archive.
- Canonical files under `tests/test_vectors/` remained byte-identical to the input archive.
- Removing only the new `#[path]` attributes from the restructured `src/lib.rs` reproduces the original `src/lib.rs` byte-for-byte.
- Current audit/security/assurance documentation was updated to reference the new physical source paths.
- `scripts/ci/check_release_hygiene.py` executes successfully against the restructured tree.
- `scripts/audit/generate_audit_manifest.py` executes successfully and regenerates the structured audit manifest.
- All Bash scripts pass `bash -n` syntax checking.

## Build limitation of this packaging environment

This environment does not provide `cargo`/`rustc`, and the project depends on a sibling `../vodozemac` path dependency. Therefore Rust compilation and the full Cargo test suite must be run on the project build machine after extraction.
