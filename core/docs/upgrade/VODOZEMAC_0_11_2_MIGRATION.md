# SafeMeet E2EE Core v0.1.1 — vodozemac 0.11.2 migration

## Baseline and goal

- Source baseline: user-supplied `safe-e2ee-core-production(8).zip` (SHA-256: `d7197e2823f4797f2b3debdee743d90bc2646bf47d34b0fc1a4f8ca108887cc0`).
- Original dependency: sibling path `../vodozemac`, Cargo.lock vodozemac 0.10.0.
- Upgraded dependency: `vodozemac = { version = "=0.11.2" }` from crates.io (official upstream version).
- The SafeMeet application protocol version, all existing Rust core/source modules, and canonical wire formats are unchanged.
- The existing Cargo.lock was copied to `docs/history/dependency_baseline/Cargo.lock.vodozemac-0.10.0.txt` to avoid falsely presenting a stale 0.10.0 lockfile as suitable for 0.11.2.

## Why is there no Cargo.lock in the initial upgrade archive?

The packaging environment lacks Rust/Cargo and registry access. A correct `Cargo.lock` for vodozemac 0.11.2 cannot be fabricated safely. **Generate the new lockfile before any `--locked` command**, once, on an online development machine. Retain the generated lockfile when committing/deploying the project. Do not copy the old lockfile back.

Windows PowerShell from the source directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\upgrade\prepare_lock_0_11_2.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\upgrade\run_validation_0_11_2.ps1
```

Or run manually:

```powershell
cargo generate-lockfile
cargo fetch --locked
cargo tree --locked -i vodozemac
cargo test --locked --no-default-features --features mlkem-pqcrypto --all-targets
cargo test --locked --no-default-features --features mlkem-pqcrypto --release --all-targets
cargo check --locked --no-default-features --features production --lib
cargo test --locked --no-default-features --features production --lib
```

**Important:** The original source still contains integration test helpers behind `#[cfg(any(test, not(feature = "production")))]`. `cargo test --features production --all-targets` is known to fail compilation even with vodozemac 0.10.0; this upgrade intentionally does not remove those guards or silently change their semantics. Production library build/test and baseline integration tests are checked separately. This is a remaining production-test coverage gap, **not proof that server integration is ready**.

## API assessment and risks

- Published vodozemac 0.11.2 documentation still exposes `olm::Account`, `olm::Session`, `olm::SessionConfig`, `Ed25519PublicKey`, and `Ed25519Signature` APIs used by SafeMeet.
- Changes across 0.10 to 0.11 include new cryptographic dependency versions and base64 decode errors. vodozemac 0.11.2 fixes Ed25519 malformed-input panics and secret-zeroization issues.
- Added two smoke tests: malformed Ed25519 base64 key lengths (31/33 bytes) must error without panic, and sign/verify behavior.
- No change to PQ ratchet, on-wire data, or SafeMeet encryption policy was made. Real crypto, full tests, and persisted Olm state upgrade have **NOT** been verified in the packaging environment.
- After all flow tests pass, perform binary-state/pickle migration testing with backup copies of actual data under version 0.10.0 and 0.11.2, concurrency/replay tests, two-client/two-server tests, crash recovery, and external audit before production rollout.

## Build and reproducibility instructions

- Rust 1.89 or later is required by upstream vodozemac 0.11.2; use a current stable Rust toolchain compatible with all resolved dependencies (Rust 1.95+ recommended here).
- Cargo now reads upstream crate from crates.io, not the sibling folder. Keep the old 0.10.0 `../vodozemac` copy separately for rollbacks; it will not be used by this project.
- For CI and deployment, commit the generated `Cargo.lock` and keep using `--locked` to avoid unnoticed dependency drift.
- The `run_validation` scripts generate the new Cargo.lock if necessary, verify `cargo tree`, then execute the tests; they stop on failure.
- Run `cargo fmt --check` separately. The original source may contain existing formatting differences; use `cargo fmt` only if you accept purely formatting changes.

## Authentic upstream sources

- Release: https://github.com/matrix-org/vodozemac/releases/tag/0.11.2
- Cargo crate docs: https://docs.rs/vodozemac/0.11.2/vodozemac/
- Vulnerabilities patched: RUSTSEC-2026-0445, RUSTSEC-2026-0451.

## Verification status at package creation

| Check | Status |
|---|---|
| Complete original source preserved | Static file-by-file verification PASS |
| Upstream version exact pin | Static `Cargo.toml` check PASS |
| Core and canonical frame logic unchanged | Static byte-comparison PASS |
| New test input validity | Python base64 length check PASS |
| Cargo.lock regenerated | NOT RUN — Rust/Cargo unavailable here |
| Rust compiler / unit / integration test | NOT RUN — Rust/Cargo unavailable here |
| 8 demo flows with 0.11.2 | NOT RUN — Rust/Cargo unavailable here |
| Persisted state upgrade / backend federation | NOT VERIFIED |
| External cryptographic audit | NOT PERFORMED |
