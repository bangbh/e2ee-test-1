# Sprint 2 changelog

- Replaced the final custom SHA-256 hybrid message-key combiner with HKDF-SHA-256 extract/expand.
- Added separate V2 domains for HKDF extract salt, expand info, and AEAD AAD.
- Bound session, message, epoch, sender EC key, and optional PQ update context into the combiner.
- Zeroized the temporary IKM buffer after derivation.
- Changed canonical GeneralSparseTripleEnvelope framing from protocol V1 to V2.
- Preserved structural payload version 1 and its existing parser behavior vectors.
- Added a known-answer vector and context-binding tests.
- Added end-to-end V2 framing and V1-frame rejection tests.
- Updated parser-confusion tests to exercise the correct V2 protocol header for triple envelopes.
