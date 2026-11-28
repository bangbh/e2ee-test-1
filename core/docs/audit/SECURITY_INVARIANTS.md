# Security Invariants

This file lists invariants that must remain true across future refactors.

## Production build invariants

1. `production + test-support` must fail to compile.
2. `production + legacy-migration` must fail to compile.
3. `production + kyber-legacy` must fail to compile.
4. `production + post-quantum-all` must fail to compile.
5. `production + mlkem-rustcrypto` must fail to compile.
6. Production builds must use the ML-KEM backend selected by `mlkem-pqcrypto`.

## Frame/parser invariants

1. Production accepts canonical `MPQFRAME` only.
2. Bad magic is rejected.
3. Unknown version is rejected.
4. Unknown cipher suite is rejected.
5. Unknown frame type is rejected.
6. Non-zero reserved field is rejected.
7. Trailing bytes are rejected.
8. Truncated length fields are rejected.
9. Internal length mismatches are rejected.
10. Parser mutation tests must not panic.

## Identity invariants

1. Production verification requires expected `user_id` and `device_id`.
2. A server-returned bundle must not be trusted solely by self-identification.
3. Identity changes fail closed under production policy.
4. Blocked, revoked, and removed devices cannot be silently re-authorized by normal bundle refresh.
5. Cross-signing and Key Transparency proofs must bind to the expected user/device and fingerprint.
6. Verified identity must not silently downgrade to TOFU-only.

## Ratchet/replay invariants

1. Replay state is not recorded before AEAD authentication succeeds.
2. Buffered messages are not recorded as replayed.
3. Ratchet state is committed only after successful authentication.
4. Plaintext is exposed only after the persistence transaction commits.
5. Commit failure must prevent plaintext exposure.

## Room/group invariants

1. Room keys are never distributed over non-PQ-protected transport in production.
2. Non-members must not receive room keys.
3. Devices from stale room epochs must not receive current keys.
4. Devices from stale member/device epochs must not receive current keys.
5. Wrong room, sender, recipient, or session binding must be rejected.
6. Revoked/blocked/removed devices must not receive room keys.

## Secret-state invariants

1. Secret record AAD must bind user, device, record type, scope, and version.
2. Secret debug output must be redacted.
3. Secret buffers should zeroize when dropped.
4. Compare-and-swap/version hooks must fail closed unless implemented by the system store.
5. Production storage implementation is not part of this crate.

## Backup/export invariants

1. Server-side backup storage sees opaque ciphertext only.
2. Recovery key is never stored in backup envelope.
3. Backup AAD binds user, device, backup id, schema, version, salt, and nonce.
4. Wrong recovery key must fail.
5. Tampered ciphertext must fail.
6. Cross-owner or cross-device records must be rejected before export.
