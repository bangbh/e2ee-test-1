# P1 Security Hardening Checklist

This checklist extends the P0 E2EE invariants into production-readiness checks.
It is intentionally scoped to client-side E2EE core and its integration
contracts. Backend, OS keystore, account recovery, and key transparency services
must provide their own deployment evidence.

## Backup / export recovery envelope

- [ ] Backup recovery keys are high-entropy or derived by a memory-hard KDF outside this crate.
- [ ] Backup ciphertext is authenticated with owner user id, owner device id, backup id, version, schema, salt, and nonce.
- [ ] Wrong recovery key is rejected.
- [ ] Wrong expected backup context is rejected.
- [ ] Tampered ciphertext is rejected.
- [ ] Tampered public header/AAD is rejected.
- [ ] Records from another user or device cannot be sealed under this backup context.
- [ ] Debug output redacts recovery keys and backup ciphertext.

## Identity evidence / Key Transparency / Cross-Signing

- [ ] Existing verified devices cannot silently downgrade to TOFU.
- [ ] Terminal trust states remain terminal even when new proof material is supplied.
- [ ] Key-transparency proof must be fresh, inclusion-verified, consistency-verified, non-empty tree, and subject-bound.
- [ ] Cross-signing proof must be verified and subject/fingerprint-bound.
- [ ] Safety-number evidence cannot satisfy cross-signing or KT requirements.
- [ ] Wrong subject or wrong fingerprint is rejected.

## Secret storage / CryptoStore contract

- [ ] Production storage authenticates canonical AAD from `E2eeSecretRecordKey::aad()`.
- [ ] Production storage binds namespace to local owner user/device.
- [ ] Production storage does not store plaintext secrets.
- [ ] Production storage implements rollback/CAS semantics or documents an explicit platform-backed anti-rollback boundary.
- [ ] Default `compare_and_swap_record` fails closed when a backend does not implement versioning.
- [ ] Debug output for `SecretBytes` and `E2eeSecretRecord` redacts secret material.

## Fuzzing / parser hardening

- [ ] `cargo fuzz run protocol_frame_fuzz` has been run for protocol frames and message/session envelopes.
- [ ] `cargo fuzz run backup_envelope_fuzz` has been run for backup envelope parsing/decryption boundary.
- [ ] Corpus includes canonical valid frames, truncated frames, legacy frames, random bytes, and mutated production ciphertext.
- [ ] Parser failures do not panic and do not mutate replay/ratchet/session state.

## Release / audit evidence

- [ ] P0 suite passes.
- [ ] P1 tests pass.
- [ ] Production feature gates pass and unsafe combinations fail.
- [ ] Local secret/runtime artifact directories are not committed.
- [ ] Audit docs and test matrix are present.
- [ ] Known limitations are explicit: production CryptoStore, rollback-resistant storage, KT backend, metadata privacy, and account recovery UX.
