# P1 Test Matrix

| Area | Test target | Security invariant |
|---|---|---|
| Backup envelope | `e2ee_p1_backup_export_recovery` | Backup/export decrypts only with correct recovery key and exact authenticated context. |
| Backup envelope | `e2ee_p1_backup_export_recovery` | Tampered ciphertext/header is rejected and backup debug output is redacted. |
| Backup ownership | `e2ee_p1_backup_export_recovery` | Records from another owner/device cannot be sealed into this device backup. |
| Identity evidence | `e2ee_p1_identity_evidence_kt_cross_signing` | KT/cross-signing proof must be subject-bound and fingerprint-bound. |
| Identity downgrade | `e2ee_p1_identity_evidence_kt_cross_signing` | Verified devices cannot downgrade to TOFU; terminal negative states remain terminal. |
| Secret storage | `e2ee_p1_secret_store_redaction_contract` | Storage AAD binds user, device, record type, record id, and version. |
| Secret storage | `e2ee_p1_secret_store_redaction_contract` | Default CAS/version update fails closed until backend implements rollback protection. |
| Release hygiene | `e2ee_p1_release_audit_gate` | P1 docs exist and local secret/runtime artifacts are absent. |
| Fuzzing | `fuzz/fuzz_targets/protocol_frame_fuzz.rs` | Parser accepts/rejects arbitrary input without panic or state mutation. |
| Fuzzing | `fuzz/fuzz_targets/backup_envelope_fuzz.rs` | Backup envelope parser/decrypt boundary rejects malformed bytes without panic. |
