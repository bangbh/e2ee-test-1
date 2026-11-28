# Protocol naming and provenance remediation

This snapshot removes SafeMeet's use of **PQXDH** as the name of its initial hybrid construction and removes **General Sparse Triple Ratchet** as the public/source name of its one-to-one ratchet.

Current names:

- **SafeMeet Olm-ML-KEM Session Binding**: SafeMeet-specific binding of verified ML-KEM-768 material to an already-established authenticated Olm session context. It is **not** Signal PQXDH and no Signal PQXDH proof is claimed to transfer.
- **SafeMeet EC-PQ Epoch Ratchet**: SafeMeet-specific composition of the EC per-message ratchet, sparse ML-KEM epoch contribution, HKDF-SHA256 final combiner, and XChaCha20-Poly1305. It is **not** Signal Triple Ratchet/SPQR and no proof is claimed to transfer.

The initial-session clean break also changes the SafeMeet-specific KDF/AAD/replay domains to a `safemeet-core-olm-mlkem-*` v2 namespace, changes the session-id prefix to `safemeet-olm-mlkem768-v2:`, and requires MPQFRAME V2 for `HybridEnvelope`. The HybridEnvelope structural payload remains version 1. Production does not automatically fall back to the old V1 profile.

The EC-PQ Epoch Ratchet keeps its existing cryptographic domain labels and MPQFRAME V2 wire profile to avoid an unrelated message-ratchet KDF change. Those domain strings are compatibility identifiers only; current source/API/documentation uses the SafeMeet EC-PQ Epoch Ratchet name.

Historical evidence logs under `docs/security/evidence/` and historical sprint/changelog documents are intentionally not rewritten. They describe earlier source snapshots and must remain immutable audit evidence.
