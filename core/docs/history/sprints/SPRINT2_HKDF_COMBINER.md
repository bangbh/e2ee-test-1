# Sprint 2 — HKDF hybrid message-key combiner

## Scope

Sprint 2 replaces the custom final SHA-256 message-key hash in the General Sparse Triple Ratchet with an explicit HKDF-SHA-256 extract-and-expand construction.

## Versioning

- `GeneralSparseTripleEnvelope` keeps structural payload version `1`.
- Its canonical `MPQFRAME` changes from protocol version `V1` to `V2`.
- A V1 canonical triple frame is rejected by the V2 parser.

Keeping the payload layout stable preserves the existing structural parser vectors. The outer frame version separates ciphertext generated under the former SHA-256 combiner from ciphertext generated under the HKDF combiner.

## Combiner

The input keying material is:

```text
LP(EC message key) || LP(PQ message key)
```

The extract salt is the SHA-256 hash of a dedicated V2 domain and the length-prefixed public message context. HKDF expand uses a second dedicated V2 domain and the same context. The output is 32 bytes.

The context binds:

- Olm session identifier;
- message number;
- PQ epoch identifier;
- epoch message index;
- sender EC public key;
- optional PQ epoch update metadata and ciphertext.

AAD uses a separate V2 domain and authenticates the same public message context.

## Compatibility

This is a cryptographic protocol change. Existing V1 canonical triple messages are intentionally rejected. Test and development legacy payload parsers remain available under their existing feature gates, but production receive paths require V2 canonical framing.

## Evidence

- Unit known-answer vector in `src/general_sparse_triple.rs`;
- published JSON vector in `tests/test_vectors/current/general_sparse_triple_kdf_aad_current.json`;
- end-to-end V2 frame test in `tests/e2ee_sprint2_hkdf_combiner.rs`;
- regression coverage for the unchanged payload version in `current_behavior_vector_tests`.
