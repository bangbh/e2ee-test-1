# Current behavior test vectors

These vectors freeze the byte-level behavior described in `docs/protocol-current.vi.md`.

They are intentionally named `current`, not `v1`, because they describe the implementation as it exists now, including legacy quirks.

## Included vectors

- `hybrid_envelope_v1.json` — `HybridEnvelope` structural encode/decode and parser rejects.
- `ec_pq_epoch_envelope_v1.json` — `EcPqEpochEnvelope` structural encode/decode and parser rejects.
- `room_key_payload_legacy.json` — current room-key payload format with no magic/version.
- `room_inbound_session_store_v1_empty.json` — deterministic empty room inbound-session storage entry.
- `room_kdf_aad_current.json` — room session ID/salt/message-key/next-chain-key/AAD derivations.
- `hybrid_aead_aad_v1.json` — `hybrid_aead::build_aad` raw-concat behavior.
- `replay_keys_current.json` — initial SafeMeet Olm-ML-KEM Session Binding and EC-PQ Epoch replay key strings/hashes.
- `ec_pq_epoch_ratchet_kdf_aad_current.json` — HKDF-SHA-256 v2 hybrid message-key combiner, V2 frame binding, and AAD formula.
- `signed_pq_key_payload_v2_wire_only.json` — signing-payload/wire-layout vector; intentionally not a verifying crypto vector.
- `device_bundle_payload_v2_wire_only.json` — signing-payload/wire-layout vector; intentionally not a verifying crypto vector.

## Important limits

These are deterministic vectors.

They do not attempt to freeze outputs generated with `OsRng`, such as:

- ML-KEM encapsulation
- keypair generation
- `encrypt_payload` nonces

For those flows, add implementation-level generator tests that capture keys/nonces explicitly or expose test-only deterministic hooks.